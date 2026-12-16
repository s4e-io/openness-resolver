package appvuln

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// AdvisoriesFormat is the format of the advisories file the Openness backend publishes
// in its data mirror (source "advisories"): security advisories written by Openness for
// products of the application catalog (application and software entries), used while the
// NVD has not analyzed their CVEs.
const AdvisoriesFormat = "openness-advisories/1"

// Advisory states. Only active advisories produce findings; a withdrawn one is kept in the
// file so a consumer can tell it apart from one it never saw.
const (
	AdvisoryActive    = "active"
	AdvisoryWithdrawn = "withdrawn"
)

// MaxAdvisoriesSize bounds the advisories file, uncompressed.
const MaxAdvisoriesSize = 16 << 20

// Advisory is one Openness advisory: the CVEs of one catalog product with their affected
// version ranges, in the mapper's range form.
type Advisory struct {
	// ID is the advisory's address on the website ("7-zip-before-26-06").
	ID        string `json:"id"`
	Title     string `json:"title,omitempty"`
	URL       string `json:"url,omitempty"`
	ProductID string `json:"product_id"`
	Status    string `json:"status"`
	// Vulns are the CVEs with their ranges; Severity is the advisory's rating of each.
	Vulns     []Vuln `json:"vulns"`
	Published string `json:"published_at,omitempty"`
	Updated   string `json:"updated_at,omitempty"`
}

// Advisories is the advisories file.
type Advisories struct {
	Format     string     `json:"format"`
	Version    string     `json:"version"`
	Advisories []Advisory `json:"advisories"`
}

// LoadAdvisoriesFile reads an advisories file (JSON or gzip JSON).
func LoadAdvisoriesFile(path string) (*Advisories, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("advisories: %w", err)
	}
	defer f.Close()
	a, err := LoadAdvisories(f)
	if err != nil {
		return nil, fmt.Errorf("advisories %s: %w", path, err)
	}
	return a, nil
}

// LoadAdvisories reads an advisories file from r and checks it: the format, and that every
// advisory names a product and has CVEs with at least one bounded range.
func LoadAdvisories(r io.Reader) (*Advisories, error) {
	br := bufio.NewReader(r)
	var src io.Reader = br
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		src = zr
	}
	cr := &capReader{r: src, max: MaxAdvisoriesSize}
	var a Advisories
	err := json.NewDecoder(cr).Decode(&a)
	if cr.exceeded {
		return nil, fmt.Errorf("larger than %d MB uncompressed; refused", MaxAdvisoriesSize>>20)
	}
	if err != nil {
		return nil, err
	}
	if a.Format != AdvisoriesFormat {
		return nil, fmt.Errorf("format %q, want %q", a.Format, AdvisoriesFormat)
	}
	for i := range a.Advisories {
		adv := &a.Advisories[i]
		if strings.TrimSpace(adv.ID) == "" || strings.TrimSpace(adv.ProductID) == "" {
			return nil, fmt.Errorf("advisory %d: id and product_id are required", i)
		}
		if adv.Status == "" {
			adv.Status = AdvisoryActive
		}
	}
	return &a, nil
}

// SetAdvisories attaches the advisories to the mapper data: their CVEs are reported for the
// catalog products they name, unless the NVD data already reports the same CVE for that
// application (the NVD then covers it). Nil removes them.
func (d *Data) SetAdvisories(a *Advisories) {
	d.advisories = map[string][]*Advisory{}
	d.AdvisoriesVersion = ""
	if a == nil {
		return
	}
	d.AdvisoriesVersion = a.Version
	for i := range a.Advisories {
		adv := &a.Advisories[i]
		if adv.Status != AdvisoryActive {
			continue
		}
		d.advisories[adv.ProductID] = append(d.advisories[adv.ProductID], adv)
	}
}

// advisoryVulns adds the findings of the active advisories of entry p at version ver, for
// the CVEs the NVD does not list for the product (seen). A CVE named by several advisories is one finding:
// every range of every advisory counts, the highest fixed version among the ranges the
// version is in and the highest severity win, and the finding names each advisory. It
// returns the CVEs and finding ids it added as vulnerable; a software entry's possible
// findings (software.go, gap is the base-release-only case) are added but not returned.
func (d *Data) advisoryVulns(p *Product, ver, scope string, gap bool, seen map[string]bool, out *[]Finding) (cves, ids []string, worst, fixed string) {
	type hit struct {
		advs     []*Advisory
		fix, sev string
		cvss     float64
		why      string
		older    bool
	}
	hits := map[string]*hit{}
	var order []string
	for _, adv := range d.advisories[p.ID] {
		for _, v := range adv.Vulns {
			if seen[v.CVE] {
				continue
			}
			var fix, why string
			var ok, older bool
			if !gap {
				fix, ok = affectedMax(ver, v.Ranges)
			}
			if !ok && p.isSoftware() {
				if why, older = p.possible(ver, v.Ranges, gap); why != "" {
					ok = true
				}
			}
			if !ok {
				continue
			}
			h := hits[v.CVE]
			if h == nil {
				h = &hit{why: why, older: older}
				hits[v.CVE] = h
				order = append(order, v.CVE)
			} else if why == "" {
				h.why, h.older = "", false // one advisory's range holds the version: vulnerable
			}
			h.advs = append(h.advs, adv)
			if fix != "" && Compare(fix, h.fix) > 0 {
				h.fix = fix
			}
			if sev := strings.ToLower(v.Severity); sevRank[sev] > sevRank[h.sev] || h.sev == "" {
				h.sev = sev
			}
			if v.CVSS > h.cvss {
				h.cvss = v.CVSS
			}
		}
	}
	prefix, what := "app:", "application"
	if p.isSoftware() {
		prefix, what = "software:", "software"
	}
	for _, cve := range order {
		h := hits[cve]
		seen[cve] = true
		sev := h.sev
		if sev == "" {
			sev = "unknown"
		}
		names := make([]string, 0, len(h.advs))
		for _, a := range h.advs {
			names = append(names, a.ID)
		}
		first := h.advs[0]
		f := Finding{
			FindingID: prefix + p.ID + ":" + ver + ":" + cve, Scope: scope, State: "vulnerable", Severity: sev,
			CVEID: cve, AdvisoryIDs: names, BinaryPackage: p.Name, SourcePackage: p.ID,
			InstalledVersion: ver, FixedVersion: h.fix, Verified: p.Verified,
			Advisory: first.ID, AdvisoryURL: first.URL,
			Reasons: []string{fmt.Sprintf("%s %s is in an affected range of Openness advisory %s; the NVD has not analyzed this CVE for the product yet",
				p.Name, ver, strings.Join(names, ", "))},
		}
		if h.why != "" {
			f.State, f.FixedVersion, f.olderLine = statePossible, "", h.older
			f.Reasons = []string{fmt.Sprintf("%s %s may be affected by Openness advisory %s: %s", p.Name, ver, strings.Join(names, ", "), h.why)}
		}
		if h.cvss > 0 {
			score := h.cvss
			f.CVSSScore = &score
		}
		if !p.Verified {
			f.Reasons = append(f.Reasons, what+" matched to the catalog automatically, not reviewed yet")
		}
		*out = append(*out, f)
		if f.State != "vulnerable" {
			continue
		}
		cves = append(cves, cve)
		ids = append(ids, f.FindingID)
		if sevRank[sev] > sevRank[worst] {
			worst = sev
		}
		if h.fix != "" && Compare(h.fix, fixed) > 0 {
			fixed = h.fix
		}
	}
	return cves, ids, worst, fixed
}

// affectedMax is affected over every range: whether version v is in one, and the highest
// fixed version among those it is in, so overlapping ranges never promise an early fix.
func affectedMax(v string, rs []Range) (string, bool) {
	fix, any := "", false
	for _, r := range rs {
		f, ok := affected(v, []Range{r}, false)
		if !ok {
			continue
		}
		any = true
		if f == "" {
			// A range without a fixed version: no update is known to fix it.
			return "", true
		}
		if Compare(f, fix) > 0 {
			fix = f
		}
	}
	return fix, any
}

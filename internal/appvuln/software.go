package appvuln

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Server software the collector finds through its software_inventory catalog (Oracle
// Database, PostgreSQL, nginx, OpenSSL and the like) is matched by a catalog entry of kind
// "software". Such an entry has no match keys of its own: it matches an instance whose
// product_key is the entry's id ("oracle-database"), or whose cpe_prefix names one of the
// entry's NVD products ("cpe:2.3:a:oracle:database_server"). The version is the one the
// collector read; the CVEs and their ranges come from the same vulnerability database and
// the same Openness advisories as those of applications, compared the same way.
//
// Two cases are reported as possibly affected (potentially_vulnerable) instead of being
// judged clean:
//
//   - the collector read only the base release (gap "update_level_unknown", Oracle's
//     "19.0.0.0.0"): every CVE with a range on that release line may apply;
//   - an entry with exact_up_to (the vendor lists only the releases it still supports) on
//     a release line older than every line a CVE names (Oracle Database 12.2 against a CVE
//     for 19, 21 and 23): the vendor did not assess that release, which is unsupported.

// KindSoftware is a catalog entry for server software found by the collector's
// software_inventory catalog.
const KindSoftware = "software"

// GapUpdateLevelUnknown is the collector's gap for a version that is real but holds only
// the base release, not the update level.
const GapUpdateLevelUnknown = "update_level_unknown"

func (p *Product) isSoftware() bool { return p.Kind == KindSoftware }

func (p *Product) compileSoftware() error {
	m := p.Match
	if m.Name != "" || m.Publisher != "" || m.NotName != "" || m.SysObjectID != "" || m.SysDescr != "" || m.Model != "" || m.Vendor != "" {
		return fmt.Errorf("catalog %s: a software entry matches on its id and cpe, not on match keys", p.ID)
	}
	if len(p.CPE) == 0 {
		return fmt.Errorf("catalog %s: a software entry needs at least one cpe", p.ID)
	}
	if p.Version.From != "" && p.Version.From != "version" {
		return fmt.Errorf("catalog %s: version from %q, a software entry reads the collector's version", p.ID, p.Version.From)
	}
	if p.Version.Format != "" && p.Version.Regex == "" {
		return fmt.Errorf("catalog %s: version format without a regex", p.ID)
	}
	if p.Version.Regex != "" {
		re, err := regexp.Compile(p.Version.Regex)
		if err != nil {
			return fmt.Errorf("catalog %s: version: %v", p.ID, err)
		}
		p.version = re
	}
	return nil
}

// SoftwareInstance is what the matcher needs of one collector software_instance.
type SoftwareInstance struct {
	ProductKey string
	CPEPrefix  string
	Vendor     string
	Product    string
	Version    string
	Gap        string
}

// cpeKey is the instance's NVD product, "vendor:product".
func (s SoftwareInstance) cpeKey() string {
	if f := strings.Split(s.CPEPrefix, ":"); len(f) >= 5 && f[0] == "cpe" {
		return strings.ToLower(f[3] + ":" + f[4])
	}
	if s.Vendor != "" && s.Product != "" {
		return strings.ToLower(s.Vendor + ":" + s.Product)
	}
	return ""
}

func (p *Product) matchesSoftware(s SoftwareInstance) bool {
	if s.ProductKey != "" && strings.EqualFold(p.ID, s.ProductKey) {
		return true
	}
	key := s.cpeKey()
	for _, c := range p.CPE {
		if key != "" && strings.EqualFold(c, key) {
			return true
		}
	}
	return false
}

// softwareVersion applies the entry's version regex, format and parts to the collector's
// version; "" when the regex finds none.
func (p *Product) softwareVersion(v string) string {
	if p.version != nil {
		m := p.version.FindStringSubmatchIndex(v)
		if m == nil {
			return ""
		}
		switch {
		case p.Version.Format != "":
			v = string(p.version.ExpandString(nil, p.Version.Format, v, m))
		case len(m) > 2 && m[2] >= 0:
			v = v[m[2]:m[3]]
		default:
			v = v[m[0]:m[1]]
		}
	}
	return p.cut(v)
}

// SoftwareResult is what the catalog made of one software instance.
type SoftwareResult struct {
	// Product is the matched software entry; nil when none matched.
	Product *Product
	// Skipped is an unreviewed entry that matched while those are off (Options.Unverified).
	Skipped *Product
	// Version is the version compared; "" when it could not be read.
	Version string
	// Rules is how many CVE records the database and the advisories hold for the entry.
	Rules int
	// Possible counts the potentially_vulnerable findings; OlderLine says some of them come
	// from a release line older than every line the CVE names (an unsupported release).
	Possible  int
	OlderLine bool
	// UpdateLevelUnknown: the collector read only the base release.
	UpdateLevelUnknown bool
	Findings           []Finding
	Remediations       []Remediation
}

// EvaluateSoftware matches one software instance against the software entries of the
// catalog and finds its CVEs. The first entry that matches wins.
func (d *Data) EvaluateSoftware(s SoftwareInstance, opt Options) SoftwareResult {
	var res SoftwareResult
	for i := range d.Catalog {
		p := &d.Catalog[i]
		if !p.isSoftware() || !p.matchesSoftware(s) {
			continue
		}
		if !p.Verified && !opt.Unverified {
			if res.Skipped == nil {
				res.Skipped = p
			}
			continue
		}
		res.Product = p
		break
	}
	p := res.Product
	if p == nil {
		return res
	}
	for _, c := range p.CPE {
		res.Rules += len(d.DB.Products[c])
	}
	for _, a := range d.advisories[p.ID] {
		res.Rules += len(a.Vulns)
	}
	if res.Version = p.softwareVersion(strings.TrimSpace(s.Version)); res.Version == "" {
		return res
	}
	res.UpdateLevelUnknown = s.Gap == GapUpdateLevelUnknown
	start := len(res.Findings)
	d.vulnsGap(p, res.Version, "host", res.UpdateLevelUnknown, &res.Findings, &res.Remediations)
	for _, f := range res.Findings[start:] {
		if f.State == statePossible {
			res.Possible++
			if f.olderLine {
				res.OlderLine = true
			}
		}
	}
	return res
}

const statePossible = "potentially_vulnerable"

// possible says why version v may be affected by a CVE with ranges rs although no range
// holds it, "" when nothing says so. Only software entries use it: with gap, any range on
// v's release line; with exact_up_to, a line older than every line the CVE names. older
// tells the second case.
func (p *Product) possible(v string, rs []Range, gap bool) (why string, older bool) {
	line, ok := lineNumber(v)
	if !ok || len(rs) == 0 {
		return "", false
	}
	lowest := -1
	for _, r := range rs {
		bound := r.Exact
		for _, b := range []string{r.EndIncl, r.EndExcl, r.StartIncl, r.StartExcl} {
			if bound == "" {
				bound = b
			}
		}
		n, ok := lineNumber(bound)
		if !ok {
			return "", false // a range without a readable line says nothing about lines
		}
		if gap && n == line {
			return fmt.Sprintf("only the base release %s was read, not its update level, and this CVE affects updates of the %d release line; "+
				"read the applied update level (for Oracle Database: opatch lspatches) or apply the latest update", v, line), false
		}
		if lowest < 0 || n < lowest {
			lowest = n
		}
	}
	if p.ExactUpTo && lowest > line {
		return fmt.Sprintf("release line %d is older than every line this CVE names (lowest %d); the vendor lists only the releases it still supports, "+
			"so an unsupported release is likely affected; upgrade to a supported release", line, lowest), true
	}
	return "", false
}

// lineNumber is the first numeric part of a version: its release line.
func lineNumber(v string) (int, bool) {
	p := splitVer.FindString(v)
	n, err := strconv.Atoi(p)
	return n, err == nil
}

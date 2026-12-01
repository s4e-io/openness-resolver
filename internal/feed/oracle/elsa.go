// Package oracle parses the Oracle Linux security advisories (ELSA) that
// Oracle publishes as OVAL, one document per major release:
//
//	https://linux.oracle.com/security/oval/com.oracle.elsa-ol<major>.xml.bz2
//
// Document shape (OVAL 5.11, rpminfo tests only for the parts read here):
//
//	definition (class=patch)
//	  metadata: title, reference source=elsa (ELSA id), advisory/severity,
//	            advisory/issued, advisory/cve (CVE ids)
//	  criteria AND
//	    criterion "Oracle Linux 9 is installed"   oraclelinux-release, version ^9
//	    criteria OR
//	      criteria AND
//	        criterion "Oracle Linux arch is aarch64"  oraclelinux-release, arch aarch64
//	        criteria OR
//	          criteria AND
//	            criterion "frr is earlier than 0:8.5.3-16.el9_9.1"  frr, evr less than
//	            criterion "frr is signed with the Oracle Linux 9 key"
//
// Every package test is a binary package at its fixed EVR. A document is
// not limited to its own release: UEK advisories carry branches for older
// releases too, so each package test is kept only when the release test on
// its path names the release being parsed.
//
// Further gates found on the path of a package test:
//
//   - version pattern next to the EVR (UEK: "5.15.0", module streams:
//     "^1\.20\."): the fix is for that kernel or stream line only. It becomes
//     the rule's IntroducedVersion, so an older line is not matched against
//     the newer line's fix.
//   - release pattern ("openssl is ksplice-based", "gnutls is fips
//     patched"): the Ksplice userspace and FIPS builds. They carry their own
//     epoch (2 and 10), which becomes the first affected version, so a
//     standard build is never compared with a variant fix.
//   - textfilecontent54 "Module x:y is enabled": not evaluated; RHEL family
//     modular fixes are kept on their own stream by the rpm evaluator.
//   - signature_keyid ("signed with the Oracle Linux key"): not evaluated;
//     package origin is reported separately from the RPM vendor.
package oracle

import (
	"bufio"
	"compress/bzip2"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/s4e-io/openness-resolver/internal/feed"
	"github.com/s4e-io/openness-resolver/internal/rules"
)

// ParserVersion is recorded in feed metadata for traceability.
const ParserVersion = "oracle-elsa-oval/1.0.0"

// Vendor is the rule store directory and rule distribution id.
const Vendor = "oracle"

// Releases are the Oracle Linux major releases with an ELSA OVAL source.
// Oracle Linux 7 is in Extended Support and still gets ELSAs (170 in 2026);
// Oracle Linux 6 gets almost none any more and is not wired.
var Releases = []string{"7", "8", "9", "10"}

// releaseObject is the package the release and architecture tests read.
const releaseObject = "oraclelinux-release"

type ovalDefinition struct {
	ID       string `xml:"id,attr"`
	Class    string `xml:"class,attr"`
	Metadata struct {
		Title      string `xml:"title"`
		References []struct {
			Source string `xml:"source,attr"`
			RefID  string `xml:"ref_id,attr"`
			RefURL string `xml:"ref_url,attr"`
		} `xml:"reference"`
		Advisory struct {
			Severity string `xml:"severity"`
			Issued   struct {
				Date string `xml:"date,attr"`
			} `xml:"issued"`
			CVEs []struct {
				Text string `xml:",chardata"`
			} `xml:"cve"`
			CPEs []string `xml:"affected_cpe_list>cpe"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria ovalCriteria `xml:"criteria"`
}

type ovalCriteria struct {
	Operator   string          `xml:"operator,attr"`
	Negate     string          `xml:"negate,attr"`
	Criteria   []ovalCriteria  `xml:"criteria"`
	Criterions []ovalCriterion `xml:"criterion"`
}

type ovalCriterion struct {
	TestRef string `xml:"test_ref,attr"`
	Negate  string `xml:"negate,attr"`
	Comment string `xml:"comment,attr"`
}

type rpminfoTest struct {
	ID        string `xml:"id,attr"`
	ObjectRef struct {
		Ref string `xml:"object_ref,attr"`
	} `xml:"object"`
	StateRef struct {
		Ref string `xml:"state_ref,attr"`
	} `xml:"state"`
}

type rpminfoObject struct {
	ID   string `xml:"id,attr"`
	Name string `xml:"name"`
}

type stateField struct {
	Operation string `xml:"operation,attr"`
	Value     string `xml:",chardata"`
}

type rpminfoState struct {
	ID        string      `xml:"id,attr"`
	EVR       *stateField `xml:"evr"`
	Version   *stateField `xml:"version"`
	Release   *stateField `xml:"release"`
	Arch      *stateField `xml:"arch"`
	Signature *stateField `xml:"signature_keyid"`
}

// ParseResult carries normalized rules plus ingestion metrics.
type ParseResult struct {
	Release string
	Rules   []rules.PackageVulnerabilityRule
	Metrics feed.Metrics
}

// testKind classifies an rpminfo test by what its state checks.
type testKind int

const (
	kindOther     testKind = iota
	kindRelease            // oraclelinux-release version ^N
	kindArch               // oraclelinux-release arch
	kindPackage            // <package> evr less than
	kindVariant            // <package> release pattern (ksplice, fips)
	kindSignature          // <package> signature_keyid
)

type testInfo struct {
	kind       testKind
	pkg        string
	release    string   // kindRelease: the major release
	arches     []string // kindArch
	fixed      string   // kindPackage: EVR without a zero epoch
	introduced string   // kindPackage: first version of the line the fix is for
	variant    string   // kindVariant: the release pattern (ksplice, fips)
	bad        string   // reject reason when the test cannot be interpreted
}

// pathContext is what the criteria above a package test establish.
type pathContext struct {
	release string
	arches  []string
	variant string
}

// fix is one package test reached under the target release. src is set
// (and pkg empty) once foldSourceFamilies turned it into a source rule.
type fix struct {
	pkg, src, arch, fixed, introduced, variant string
}

// sourceFamilies are binary name prefixes that all come from one source
// RPM. A UEK advisory lists twenty or more kernel-uek subpackages
// (kernel-uek-core, -modules, -devel, -debug, kernel-uek64k, ...) for
// hundreds of CVEs; one source rule per CVE replaces them and still
// matches every installed subpackage through its SOURCERPM, which keeps
// the rule store of a release about a third smaller.
var sourceFamilies = []struct{ prefix, source string }{
	{"kernel-uek", "kernel-uek"},
}

// foldSourceFamilies turns the fixes of a source family into one source
// rule per (arch, fixed, introduced) and keeps every other fix as is.
func foldSourceFamilies(fixes []fix) []fix {
	var out []fix
	seen := map[fix]bool{}
	for _, f := range fixes {
		for _, fam := range sourceFamilies {
			if strings.HasPrefix(f.pkg, fam.prefix) {
				f = fix{src: fam.source, arch: f.arch, fixed: f.fixed, introduced: f.introduced, variant: f.variant}
				break
			}
		}
		if seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	// A source rule for one architecture adds nothing next to the arch-free
	// one with the same fix (kernel-uek64k exists on aarch64 only, while the
	// rest of kernel-uek is published for both).
	kept := out[:0]
	for _, f := range out {
		if f.src != "" && f.arch != "" {
			free := f
			free.arch = ""
			if seen[free] {
				continue
			}
		}
		kept = append(kept, f)
	}
	return kept
}

// Parse reads an ELSA OVAL document (plain or bzip2) and returns the rules
// of one release.
func Parse(r io.Reader, release string, meta rules.FeedSourceMetadata) (*ParseResult, error) {
	if !supported(release) {
		return nil, fmt.Errorf("oracle: unsupported release %q", release)
	}
	br, err := maybeBunzip(r)
	if err != nil {
		return nil, err
	}
	var (
		definitions []ovalDefinition
		tests       = map[string]rpminfoTest{}
		objects     = map[string]string{}
		states      = map[string]rpminfoState{}
	)
	dec := xml.NewDecoder(br)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("oracle oval: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "definition":
			var d ovalDefinition
			if err := dec.DecodeElement(&d, &se); err != nil {
				return nil, fmt.Errorf("oracle oval definition: %w", err)
			}
			definitions = append(definitions, d)
		case "rpminfo_test":
			var t rpminfoTest
			if err := dec.DecodeElement(&t, &se); err != nil {
				return nil, fmt.Errorf("oracle oval test: %w", err)
			}
			tests[t.ID] = t
		case "rpminfo_object":
			var o rpminfoObject
			if err := dec.DecodeElement(&o, &se); err != nil {
				return nil, fmt.Errorf("oracle oval object: %w", err)
			}
			objects[o.ID] = strings.TrimSpace(o.Name)
		case "rpminfo_state":
			var s rpminfoState
			if err := dec.DecodeElement(&s, &se); err != nil {
				return nil, fmt.Errorf("oracle oval state: %w", err)
			}
			states[s.ID] = s
		}
	}
	if len(definitions) == 0 {
		return nil, fmt.Errorf("oracle oval: no definitions (not an ELSA OVAL document?)")
	}

	info := map[string]testInfo{}
	classify := func(id string) testInfo {
		if ti, ok := info[id]; ok {
			return ti
		}
		ti := classifyTest(id, tests, objects, states)
		info[id] = ti
		return ti
	}

	res := &ParseResult{Release: release}
	type advisory struct {
		def        *ovalDefinition
		elsa, url  string
		cves       []string
		fixes      []fix
		rejected   map[string]bool
		otherFound bool
	}
	var advisories []advisory
	for i := range definitions {
		d := &definitions[i]
		res.Metrics.RecordsDownloaded++
		res.Metrics.RecordsParsed++
		if d.Class != "patch" {
			res.Metrics.Reject("non_patch_definition")
			continue
		}
		elsa, elsaURL := advisoryID(*d)
		if elsa == "" {
			res.Metrics.Reject("definition_without_advisory_id")
			continue
		}
		cves := cveIDs(*d)
		if len(cves) == 0 {
			res.Metrics.Reject("advisory_without_cve")
			continue
		}
		var (
			fixes    []fix
			rejected = map[string]bool{}
			other    bool // a release other than the target was seen
		)
		var walk func(c ovalCriteria, ctx pathContext)
		walk = func(c ovalCriteria, ctx pathContext) {
			if isTrue(c.Negate) {
				rejected["negated_criteria"] = true
				return
			}
			and := !strings.EqualFold(c.Operator, "OR")
			if and {
				// Gates in an AND group constrain every package test below it.
				for _, cr := range c.Criterions {
					ti := classify(cr.TestRef)
					switch ti.kind {
					case kindRelease:
						ctx.release = ti.release
					case kindArch:
						ctx.arches = ti.arches
					case kindVariant:
						ctx.variant = ti.variant
					}
				}
			}
			for _, cr := range c.Criterions {
				ti := classify(cr.TestRef)
				if ti.kind != kindPackage {
					continue
				}
				switch {
				case isTrue(cr.Negate):
					rejected["negated_criterion"] = true
				case ti.bad != "":
					rejected[ti.bad] = true
				case ctx.release == "":
					rejected["package_test_without_release"] = true
				case ctx.release != release:
					other = true
				case isDebugPackage(ti.pkg):
				default:
					arches := ctx.arches
					if len(arches) == 0 {
						arches = []string{""}
					}
					variant := ctx.variant
					if variant == "" {
						variant = variantOf(ti.fixed)
					}
					for _, a := range arches {
						fixes = append(fixes, fix{pkg: ti.pkg, arch: a, fixed: ti.fixed, introduced: ti.introduced, variant: variant})
					}
				}
			}
			for _, sub := range c.Criteria {
				walk(sub, ctx)
			}
		}
		walk(d.Criteria, pathContext{})
		advisories = append(advisories, advisory{def: d, elsa: elsa, url: elsaURL, cves: cves, fixes: fixes,
			rejected: rejected, otherFound: other})
	}

	// Variant builds (Ksplice userspace, FIPS) are told apart from the
	// standard build by their release, which rules cannot match on, and by a
	// higher epoch (Ksplice 2, FIPS 10), which they can: a variant fix gets
	// "<epoch>:0" as its first affected version, so a standard build never
	// meets it and a variant build still does. A variant whose epoch is not
	// above every standard fix of its package cannot be told apart and is
	// left out.
	standardEpoch := map[string]int{}
	for _, a := range advisories {
		for _, f := range a.fixes {
			if e := epochOf(f.fixed); f.variant == "" && e > standardEpoch[f.pkg] {
				standardEpoch[f.pkg] = e
			}
		}
	}
	packagesSeen := map[string]bool{}
	cvesSeen := map[string]bool{}
	ruleIDs := map[string]bool{}
	for _, a := range advisories {
		d, elsa, elsaURL, cves, rejected := a.def, a.elsa, a.url, a.cves, a.rejected
		var fixes []fix
		for _, f := range a.fixes {
			if f.variant != "" {
				e := epochOf(f.fixed)
				if e <= standardEpoch[f.pkg] {
					rejected["variant_build_without_own_epoch"] = true
					continue
				}
				if f.introduced == "" {
					f.introduced = strconv.Itoa(e) + ":0"
				}
			}
			fixes = append(fixes, f)
		}
		if len(fixes) == 0 {
			switch {
			case len(rejected) > 0:
				for _, reason := range sortedKeys(rejected) {
					res.Metrics.Reject(reason)
				}
			case a.otherFound:
				res.Metrics.Reject("other_release")
			default:
				res.Metrics.Reject("advisory_without_packages")
			}
			continue
		}

		var published *time.Time
		if t, err := time.Parse("2006-01-02", strings.TrimSpace(d.Metadata.Advisory.Issued.Date)); err == nil {
			published = &t
		}
		title := strings.Join(strings.Fields(d.Metadata.Title), " ")
		tier := supportTier(*d)
		urgency := strings.ToLower(strings.TrimSpace(d.Metadata.Advisory.Severity))
		for _, f := range fixes {
			packagesSeen[f.pkg] = true
		}
		for _, t := range foldSourceFamilies(collapse(fixes)) {
			for _, cve := range cves {
				name := t.pkg
				if t.src != "" {
					name = "src:" + t.src
				}
				ruleID := fmt.Sprintf("oracle:%s:%s:%s:%s", release, elsa, cve, name)
				if t.introduced != "" {
					ruleID += ":" + t.introduced
				}
				if t.arch != "" {
					ruleID += ":" + t.arch
				}
				if ruleIDs[ruleID] {
					continue
				}
				ruleIDs[ruleID] = true
				cvesSeen[cve] = true
				res.Rules = append(res.Rules, rules.PackageVulnerabilityRule{
					RuleID:            ruleID,
					Ecosystem:         "rpm",
					Vendor:            Vendor,
					Distribution:      Vendor,
					Release:           release,
					Architecture:      t.arch,
					PackageName:       t.pkg,
					SourcePackage:     t.src,
					Status:            rules.StatusReleased,
					RawStatus:         rawStatus(release, t.variant),
					FixedVersion:      t.fixed,
					IntroducedVersion: t.introduced,
					Comparator:        "rpm",
					CVEID:             cve,
					AdvisoryIDs:       []string{elsa},
					Urgency:           urgency,
					VendorNotes:       title,
					SupportTier:       tier,
					SourcePriority:    1,
					PublishedAt:       published,
					SourceSnapshotID:  meta.RawObjectID,
					RawObjectID:       d.ID,
					SourceURL:         elsaURL,
				})
				res.Metrics.RulesGenerated++
			}
		}
		res.Metrics.RecordsNormalized++
	}
	sort.Slice(res.Rules, func(i, j int) bool { return res.Rules[i].RuleID < res.Rules[j].RuleID })
	res.Metrics.PackagesSeen = len(packagesSeen)
	res.Metrics.CVEsSeen = len(cvesSeen)
	res.Metrics.ReleasesSeen = 1
	return res, nil
}

var majorPatternRe = regexp.MustCompile(`^\^([0-9]+)$`)

// linePatternRe accepts the version patterns that name a version line:
// "5.15.0" (UEK) and "^1\.20\." (module stream).
var linePatternRe = regexp.MustCompile(`^\^?([0-9]+(?:\\?\.[0-9]+)*)(?:\\\.)?$`)

func classifyTest(id string, tests map[string]rpminfoTest, objects map[string]string, states map[string]rpminfoState) testInfo {
	t, ok := tests[id]
	if !ok {
		// textfilecontent54 (module enabled) and any other test type.
		return testInfo{kind: kindOther}
	}
	name := objects[t.ObjectRef.Ref]
	s, ok := states[t.StateRef.Ref]
	if name == "" || !ok {
		return testInfo{kind: kindOther}
	}
	if name == releaseObject {
		switch {
		case s.Arch != nil && s.EVR == nil:
			var arches []string
			for _, a := range strings.Split(strings.TrimSpace(s.Arch.Value), "|") {
				if a = strings.Trim(strings.TrimSpace(a), "^$()"); a != "" {
					arches = append(arches, a)
				}
			}
			return testInfo{kind: kindArch, arches: arches}
		case s.Version != nil && s.EVR == nil:
			if m := majorPatternRe.FindStringSubmatch(strings.TrimSpace(s.Version.Value)); m != nil {
				return testInfo{kind: kindRelease, release: m[1]}
			}
		}
		return testInfo{kind: kindOther}
	}
	switch {
	case s.EVR != nil:
		ti := testInfo{kind: kindPackage, pkg: name}
		if !strings.EqualFold(strings.TrimSpace(s.EVR.Operation), "less than") {
			ti.bad = "unsupported_evr_operation"
			return ti
		}
		epoch, fixed := splitEpoch(strings.TrimSpace(s.EVR.Value))
		if fixed == "" || !strings.Contains(fixed, "-") {
			ti.bad = "package_without_evr"
			return ti
		}
		ti.fixed = fixed
		if epoch != "" {
			ti.fixed = epoch + ":" + fixed
		}
		if s.Version != nil {
			m := linePatternRe.FindStringSubmatch(strings.TrimSpace(s.Version.Value))
			if m == nil {
				ti.bad = "unsupported_version_pattern"
				return ti
			}
			ti.introduced = strings.ReplaceAll(m[1], `\.`, ".")
			if epoch != "" {
				ti.introduced = epoch + ":" + ti.introduced
			}
		}
		if s.Release != nil || s.Arch != nil {
			ti.bad = "unsupported_package_state"
		}
		return ti
	case s.Release != nil:
		v := strings.ToLower(strings.Trim(strings.TrimSpace(s.Release.Value), "^$._"))
		return testInfo{kind: kindVariant, pkg: name, variant: v}
	case s.Signature != nil:
		return testInfo{kind: kindSignature, pkg: name}
	}
	return testInfo{kind: kindOther}
}

// collapse merges per-architecture fixes of one package into one arch-free
// fix when both x86_64 and aarch64 are listed with the same fixed version,
// and keeps per-arch fixes otherwise. An advisory published for one
// architecture only (many Oracle Linux 7 Extended Support fixes are x86_64
// only) must not reach hosts of the other.
func collapse(fixes []fix) []fix {
	type key struct{ pkg, introduced, variant string }
	byKey := map[key]map[string]string{}
	var order []key
	for _, f := range fixes {
		k := key{f.pkg, f.introduced, f.variant}
		if byKey[k] == nil {
			byKey[k] = map[string]string{}
			order = append(order, k)
		}
		byKey[k][f.arch] = f.fixed
	}
	var out []fix
	for _, k := range order {
		byArch := byKey[k]
		versions := map[string]bool{}
		for _, v := range byArch {
			versions[v] = true
		}
		_, x64 := byArch["x86_64"]
		_, a64 := byArch["aarch64"]
		if len(versions) == 1 && (x64 && a64 || len(byArch) == 1 && byArch[""] != "") {
			for v := range versions {
				out = append(out, fix{pkg: k.pkg, fixed: v, introduced: k.introduced, variant: k.variant})
			}
			continue
		}
		arches := make([]string, 0, len(byArch))
		for a := range byArch {
			arches = append(arches, a)
		}
		sort.Strings(arches)
		for _, a := range arches {
			out = append(out, fix{pkg: k.pkg, arch: a, fixed: byArch[a], introduced: k.introduced, variant: k.variant})
		}
	}
	return out
}

// splitEpoch returns the epoch ("" for 0 or none, as rpm -q prints it) and
// the version-release.
func splitEpoch(evr string) (string, string) {
	i := strings.IndexByte(evr, ':')
	if i < 0 {
		return "", evr
	}
	epoch := strings.TrimLeft(evr[:i], "0")
	return epoch, evr[i+1:]
}

// advisoryID returns the advisory id and page of a definition: an ELSA, or
// an ELBA (bug fix) or ELEA (enhancement). Oracle lists CVEs on some ELBA
// and ELEA advisories (UEK releases fix CVEs next to bugs) and dnf
// updateinfo --security reports them, so they are read like an ELSA; one
// without a CVE is rejected as advisory_without_cve.
func advisoryID(d ovalDefinition) (string, string) {
	for _, r := range d.Metadata.References {
		src, id := strings.ToLower(strings.TrimSpace(r.Source)), strings.TrimSpace(r.RefID)
		if (src == "elsa" || src == "elba" || src == "elea") && strings.HasPrefix(id, strings.ToUpper(src)+"-") {
			u := strings.TrimSpace(r.RefURL)
			if !strings.HasPrefix(u, "https://linux.oracle.com/") {
				u = "https://linux.oracle.com/errata/" + id + ".html"
			}
			return id, u
		}
	}
	return "", ""
}

// supportTier is "els" for an advisory published in an Extended Support
// channel (cpe:/a:oracle:linux:7:9:latest_ELS): the fixed packages are on ULN
// for Extended Support subscribers only, not in the public yum repositories.
func supportTier(d ovalDefinition) string {
	for _, c := range d.Metadata.Advisory.CPEs {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(c)), "_els") {
			return "els"
		}
	}
	return ""
}

// variantOf names the variant build a fixed version belongs to when no
// release test says so.
func variantOf(fixed string) string {
	switch {
	case strings.Contains(fixed, "ksplice"):
		return "ksplice"
	case strings.HasSuffix(fixed, "_fips"):
		return "fips"
	}
	return ""
}

// epochOf returns the epoch of an EVR as written by splitEpoch (0 when none).
func epochOf(evr string) int {
	i := strings.IndexByte(evr, ':')
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(evr[:i])
	if err != nil {
		return 0
	}
	return n
}

func rawStatus(release, variant string) string {
	if variant != "" {
		return "fixed (ELSA OVAL ol" + release + ", " + variant + " build)"
	}
	return "fixed (ELSA OVAL ol" + release + ")"
}

func cveIDs(d ovalDefinition) []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !strings.HasPrefix(id, "CVE-") || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, c := range d.Metadata.Advisory.CVEs {
		add(c.Text)
	}
	for _, r := range d.Metadata.References {
		if strings.EqualFold(r.Source, "cve") {
			add(r.RefID)
		}
	}
	sort.Strings(out)
	return out
}

// isDebugPackage reports debuginfo/debugsource packages, which are never
// a runtime attack surface and multiply the rule count.
func isDebugPackage(name string) bool {
	return strings.HasSuffix(name, "-debuginfo") || strings.HasSuffix(name, "-debugsource") ||
		strings.Contains(name, "-debuginfo-")
}

func isTrue(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "true") }

func supported(release string) bool {
	for _, r := range Releases {
		if r == release {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// maybeBunzip decompresses a bzip2 stream ("BZh" magic) and passes plain
// XML through, so the published .xml.bz2 and an unpacked copy both parse.
func maybeBunzip(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(3)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("oracle oval: %w", err)
	}
	if string(magic) == "BZh" {
		return bzip2.NewReader(br), nil
	}
	return br, nil
}

// ParseFile parses a local com.oracle.elsa-ol<N>.xml(.bz2) file.
func ParseFile(file, release string, meta rules.FeedSourceMetadata) (*ParseResult, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f, release, meta)
}

// ReleaseFromSourceID returns the release of an oracle-elsa-<release> source.
func ReleaseFromSourceID(id string) string {
	return strings.TrimPrefix(id, "oracle-elsa-")
}

// Sync downloads the release's ELSA OVAL document, parses it and publishes
// the rules for that release.
func Sync(src rules.AdvisorySource, dl *feed.Downloader, store *rules.Store, validateOnly bool) (*ParseResult, rules.FeedSourceMetadata, error) {
	release := ReleaseFromSourceID(src.ID)
	if !supported(release) {
		return nil, rules.FeedSourceMetadata{}, fmt.Errorf("source %s: unsupported oracle release %q", src.ID, release)
	}
	snap, err := dl.Fetch(src)
	if err != nil {
		return nil, rules.FeedSourceMetadata{}, err
	}
	meta := snap.Meta
	meta.ParserVersion = ParserVersion
	res, err := ParseFile(snap.Path, release, meta)
	if err != nil {
		return nil, meta, fmt.Errorf("parse %s: %w", snap.Path, err)
	}
	if validateOnly {
		return res, meta, nil
	}
	if err := store.SaveRules(Vendor, release, res.Rules, meta); err != nil {
		return nil, meta, fmt.Errorf("publish rules %s/%s: %w", Vendor, release, err)
	}
	return res, meta, nil
}

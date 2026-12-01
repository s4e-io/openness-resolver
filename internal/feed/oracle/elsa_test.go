package oracle

import (
	"reflect"
	"strings"
	"testing"

	"github.com/s4e-io/openness-resolver/internal/rules"
)

// The fixture is a trimmed copy of the published com.oracle.elsa-ol9.xml
// (1 Dec 2026): seven real definitions with their tests, objects and states
// copied verbatim, package lists cut to a few packages and long CVE lists
// cut to three. It holds:
//
//	ELSA-2026-105062   frr, frr-selinux; aarch64 and x86_64 branches
//	ELSA-2026-500698   UEK 7 (5.15.0) for Oracle Linux 8 and 9; kernel-uek, bpftool
//	ELSA-2026-500697   UEK 8 (6.12.0) for Oracle Linux 10 and 9; kernel-uek
//	ELSA-2026-500684   openssl Ksplice userspace build (release pattern "ksplice")
//	ELSA-2026-500694   nginx module stream 1.24 (epoch 1, textfilecontent54 module test)
//	ELSA-2026-61623-0  gzip
//	ELBA-2026-500163   UEK 7 bug fix release that lists CVEs (OL 8 and 9)
const fixture = "testdata/com.oracle.elsa-ol9-excerpt.xml"

func parse(t *testing.T, file, release string) *ParseResult {
	t.Helper()
	res, err := ParseFile(file, release, rules.FeedSourceMetadata{RawObjectID: "oracle/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func find(res *ParseResult, name, cve string) []rules.PackageVulnerabilityRule {
	var out []rules.PackageVulnerabilityRule
	for _, r := range res.Rules {
		if (r.PackageName == name || r.PackageName == "" && r.SourcePackage == name) && r.CVEID == cve {
			out = append(out, r)
		}
	}
	return out
}

func one(t *testing.T, res *ParseResult, name, cve string) rules.PackageVulnerabilityRule {
	t.Helper()
	got := find(res, name, cve)
	if len(got) != 1 {
		t.Fatalf("%s %s: want 1 rule, got %d: %+v", name, cve, len(got), got)
	}
	return got[0]
}

func TestParseStandardAdvisory(t *testing.T) {
	res := parse(t, fixture, "9")
	for _, name := range []string{"frr", "frr-selinux"} {
		r := one(t, res, name, "CVE-2026-119776")
		// aarch64 and x86_64 share the fixed version: one arch-free rule.
		if r.FixedVersion != "8.5.3-16.el9_9.1" || r.Architecture != "" || r.IntroducedVersion != "" {
			t.Errorf("%s: fixed=%q arch=%q introduced=%q", name, r.FixedVersion, r.Architecture, r.IntroducedVersion)
		}
		if r.Ecosystem != "rpm" || r.Comparator != "rpm" || r.Vendor != "oracle" || r.Distribution != "oracle" || r.Release != "9" {
			t.Errorf("%s: identity %+v", name, r)
		}
		if r.Status != rules.StatusReleased || r.Urgency != "important" || r.SourcePriority != 1 {
			t.Errorf("%s: status=%s urgency=%s priority=%d", name, r.Status, r.Urgency, r.SourcePriority)
		}
		if !reflect.DeepEqual(r.AdvisoryIDs, []string{"ELSA-2026-105062"}) || r.SourceURL != "https://linux.oracle.com/errata/ELSA-2026-105062.html" {
			t.Errorf("%s: advisories=%v url=%s", name, r.AdvisoryIDs, r.SourceURL)
		}
		if r.PublishedAt == nil || r.PublishedAt.Format("2006-01-02") != "2026-11-30" {
			t.Errorf("%s: published=%v", name, r.PublishedAt)
		}
		if r.RuleID != "oracle:9:ELSA-2026-105062:CVE-2026-119776:"+name || r.RawObjectID != "oval:com.oracle.elsa:def:2026105062" {
			t.Errorf("%s: rule id %s raw %s", name, r.RuleID, r.RawObjectID)
		}
		if r.VendorNotes != "ELSA-2026-105062: frr security update (IMPORTANT)" {
			t.Errorf("%s: notes=%q", name, r.VendorNotes)
		}
	}
	// An advisory id with a "-0" suffix is kept as published.
	if r := one(t, res, "gzip", "CVE-2026-41991"); r.FixedVersion != "1.12-2.el9_8" || r.AdvisoryIDs[0] != "ELSA-2026-61623-0" {
		t.Errorf("gzip: %+v", r)
	}
}

// One document carries UEK branches for several releases; each release
// keeps only its own, and the kernel line from the version pattern becomes
// the first affected version.
func TestParseUEKKeepsReleaseAndKernelLine(t *testing.T) {
	cases := []struct {
		release string
		want    map[string]string // introduced -> fixed for kernel-uek CVE-2026-99362
	}{
		{"8", map[string]string{"5.15.0": "5.15.0-326.224.5.3.el8uek"}},
		{"9", map[string]string{"5.15.0": "5.15.0-326.224.5.3.el9uek", "6.12.0": "6.12.0-208.112.5.4.el9uek"}},
		{"10", map[string]string{"6.12.0": "6.12.0-208.112.5.4.el10uek"}},
	}
	for _, c := range cases {
		res := parse(t, fixture, c.release)
		got := map[string]string{}
		for _, r := range find(res, "kernel-uek", "CVE-2026-99362") {
			got[r.IntroducedVersion] = r.FixedVersion
			// Every kernel-uek subpackage comes from the kernel-uek source RPM:
			// one source rule stands for all of them.
			if r.PackageName != "" || r.SourcePackage != "kernel-uek" || !strings.Contains(r.RuleID, ":src:kernel-uek:") {
				t.Errorf("ol%s: not a source rule: %+v", c.release, r)
			}
			if r.Architecture != "" || r.Release != c.release {
				t.Errorf("ol%s: arch=%q release=%q", c.release, r.Architecture, r.Release)
			}
			if !strings.HasSuffix(r.RuleID, ":"+r.IntroducedVersion) {
				t.Errorf("ol%s: rule id %s lacks the kernel line", c.release, r.RuleID)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ol%s kernel-uek: got %v want %v", c.release, got, c.want)
		}
	}
	res := parse(t, fixture, "9")
	if r := one(t, res, "bpftool", "CVE-2026-99362"); r.FixedVersion != "5.15.0-326.224.5.3.el9uek" || r.IntroducedVersion != "5.15.0" {
		t.Errorf("bpftool: %+v", r)
	}
	// Oracle Linux 8 has no UEK 8 in this document: the definition only
	// names other releases.
	if n := parse(t, fixture, "8").Metrics.RejectionReasons["other_release"]; n != 5 {
		t.Errorf("ol8 other_release=%d, want 5 (frr, UEK 8, openssl ksplice, nginx, gzip)", n)
	}
}

// Ksplice userspace and FIPS builds carry their own epoch (2 and 10). Their
// fixes start at that epoch, so a standard build is never compared with
// them. A bug fix advisory (ELBA) that lists CVEs is read like an ELSA: dnf
// updateinfo --security reports it too.
func TestParseVariantBuildsAndBugfix(t *testing.T) {
	res := parse(t, fixture, "9")
	for _, cve := range []string{"CVE-2026-35189", "CVE-2026-35191", "CVE-2026-42772"} {
		r := one(t, res, "openssl", cve)
		if r.FixedVersion != "2:3.5.9-1.0.1.ksplice1.el9_9" || r.IntroducedVersion != "2:0" ||
			r.RawStatus != "fixed (ELSA OVAL ol9, ksplice build)" {
			t.Errorf("openssl %s: %+v", cve, r)
		}
	}
	if len(res.Metrics.RejectionReasons) != 0 {
		t.Errorf("rejections=%v", res.Metrics.RejectionReasons)
	}
	elba := 0
	for _, r := range res.Rules {
		if r.AdvisoryIDs[0] != "ELBA-2026-500163" {
			continue
		}
		elba++
		if r.SourcePackage != "kernel-uek" || r.IntroducedVersion != "5.15.0" || !strings.HasSuffix(r.FixedVersion, ".el9uek") ||
			r.SourceURL != "https://linux.oracle.com/errata/ELBA-2026-500163.html" {
			t.Errorf("ELBA rule: %+v", r)
		}
	}
	if elba != 3 { // three CVEs kept in the excerpt
		t.Errorf("ELBA rules: %d", elba)
	}
}

func TestParseModuleStreamKeepsEpoch(t *testing.T) {
	res := parse(t, fixture, "9")
	for _, cve := range []string{"CVE-2026-113425", "CVE-2026-118899", "CVE-2026-123007"} {
		r := one(t, res, "nginx", cve)
		if r.FixedVersion != "1:1.24.0-9.0.3.module+el9.9.0+91155+d8837f8d.4" {
			t.Errorf("nginx %s fixed=%s", cve, r.FixedVersion)
		}
	}
}

func TestParseCompressedAndPlainAgree(t *testing.T) {
	plain := parse(t, fixture, "9")
	bz := parse(t, fixture+".bz2", "9")
	if !reflect.DeepEqual(plain.Rules, bz.Rules) || len(plain.Rules) == 0 {
		t.Fatalf("plain %d rules, bz2 %d rules", len(plain.Rules), len(bz.Rules))
	}
	m := plain.Metrics
	if m.RecordsDownloaded != 7 || m.RecordsNormalized != 7 || m.RulesGenerated != len(plain.Rules) {
		t.Errorf("metrics=%+v", m)
	}
}

func TestParseRejectsUnknownRelease(t *testing.T) {
	if _, err := ParseFile(fixture, "6", rules.FeedSourceMetadata{}); err == nil {
		t.Fatal("release 6 accepted")
	}
	if _, err := Parse(strings.NewReader("<oval_definitions/>"), "9", rules.FeedSourceMetadata{}); err == nil {
		t.Fatal("empty document accepted")
	}
}

// synthetic builds a one-definition document in the ELSA shape.
func synthetic(criteria, tests, objects, states string) string {
	return `<oval_definitions><definitions>
<definition id="oval:com.oracle.elsa:def:1" class="patch"><metadata><title>ELSA-2099-0001: test</title>
<reference source="elsa" ref_id="ELSA-2099-0001" ref_url="https://linux.oracle.com/errata/ELSA-2099-0001.html"/>
<advisory><severity>LOW</severity><issued date="2099-01-01"/><cve>CVE-2099-0001</cve></advisory></metadata>
<criteria operator="AND">
<criterion test_ref="t:rel" comment="Oracle Linux 9 is installed"/>` + criteria + `</criteria></definition></definitions>
<tests>
<rpminfo_test id="t:rel"><object object_ref="o:rel"/><state state_ref="s:rel"/></rpminfo_test>
<rpminfo_test id="t:a64"><object object_ref="o:rel"/><state state_ref="s:a64"/></rpminfo_test>
<rpminfo_test id="t:x64"><object object_ref="o:rel"/><state state_ref="s:x64"/></rpminfo_test>` + tests + `</tests>
<objects><rpminfo_object id="o:rel"><name>oraclelinux-release</name></rpminfo_object>` + objects + `</objects>
<states>
<rpminfo_state id="s:rel"><version operation="pattern match">^9</version></rpminfo_state>
<rpminfo_state id="s:a64"><arch operation="pattern match">aarch64</arch></rpminfo_state>
<rpminfo_state id="s:x64"><arch operation="pattern match">x86_64</arch></rpminfo_state>` + states + `</states></oval_definitions>`
}

// Architectures with different fixed versions keep one rule each; an epoch
// carries over to the first affected version of the line.
func TestParsePerArchAndEpochLine(t *testing.T) {
	doc := synthetic(`<criteria operator="OR">
<criteria operator="AND"><criterion test_ref="t:a64"/><criterion test_ref="t:p1"/></criteria>
<criteria operator="AND"><criterion test_ref="t:x64"/><criterion test_ref="t:p2"/></criteria>
</criteria>`,
		`<rpminfo_test id="t:p1"><object object_ref="o:p"/><state state_ref="s:p1"/></rpminfo_test>
<rpminfo_test id="t:p2"><object object_ref="o:p"/><state state_ref="s:p2"/></rpminfo_test>`,
		`<rpminfo_object id="o:p"><name>nodejs</name></rpminfo_object>`,
		`<rpminfo_state id="s:p1"><version operation="pattern match">^1\.20\.</version><evr datatype="evr_string" operation="less than">1:1.20.4-1.el9</evr></rpminfo_state>
<rpminfo_state id="s:p2"><version operation="pattern match">^1\.20\.</version><evr datatype="evr_string" operation="less than">1:1.20.4-2.el9</evr></rpminfo_state>`)
	res, err := Parse(strings.NewReader(doc), "9", rules.FeedSourceMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Rules {
		got[r.Architecture] = r.FixedVersion
		if r.IntroducedVersion != "1:1.20" {
			t.Errorf("introduced=%q", r.IntroducedVersion)
		}
	}
	want := map[string]string{"aarch64": "1:1.20.4-1.el9", "x86_64": "1:1.20.4-2.el9"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

// A negated criterion inverts the meaning of a test; it is never read as a
// plain "earlier than" fix.
func TestParseRejectsNegation(t *testing.T) {
	doc := synthetic(`<criterion test_ref="t:p1" negate="true"/>`,
		`<rpminfo_test id="t:p1"><object object_ref="o:p"/><state state_ref="s:p1"/></rpminfo_test>`,
		`<rpminfo_object id="o:p"><name>bash</name></rpminfo_object>`,
		`<rpminfo_state id="s:p1"><evr datatype="evr_string" operation="less than">0:5.1-1.el9</evr></rpminfo_state>`)
	res, err := Parse(strings.NewReader(doc), "9", rules.FeedSourceMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 0 || res.Metrics.RejectionReasons["negated_criterion"] != 1 {
		t.Errorf("rules=%v rejections=%v", res.Rules, res.Metrics.RejectionReasons)
	}
}

// A variant build whose epoch is not above the standard build's cannot be
// told apart by version and is left out.
func TestParseVariantWithoutOwnEpoch(t *testing.T) {
	doc := synthetic(`<criteria operator="OR">
<criteria operator="AND"><criterion test_ref="t:std"/></criteria>
<criteria operator="AND"><criterion test_ref="t:fips"/><criterion test_ref="t:isfips"/></criteria>
</criteria>`,
		`<rpminfo_test id="t:std"><object object_ref="o:p"/><state state_ref="s:std"/></rpminfo_test>
<rpminfo_test id="t:fips"><object object_ref="o:p"/><state state_ref="s:fips"/></rpminfo_test>
<rpminfo_test id="t:isfips"><object object_ref="o:p"/><state state_ref="s:isfips"/></rpminfo_test>`,
		`<rpminfo_object id="o:p"><name>gnutls</name></rpminfo_object>`,
		`<rpminfo_state id="s:std"><evr datatype="evr_string" operation="less than">1:3.8.10-9.el9</evr></rpminfo_state>
<rpminfo_state id="s:fips"><evr datatype="evr_string" operation="less than">1:3.8.10-4.el9_fips</evr></rpminfo_state>
<rpminfo_state id="s:isfips"><release operation="pattern match">fips</release></rpminfo_state>`)
	res, err := Parse(strings.NewReader(doc), "9", rules.FeedSourceMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 1 || res.Rules[0].FixedVersion != "1:3.8.10-9.el9" || res.Rules[0].IntroducedVersion != "" {
		t.Errorf("rules=%+v", res.Rules)
	}
}

func TestSourceIDRelease(t *testing.T) {
	if got := ReleaseFromSourceID("oracle-elsa-10"); got != "10" {
		t.Errorf("got %q", got)
	}
}

// An advisory published for x86_64 only keeps its architecture: it must not
// reach aarch64 hosts.
func TestParseSingleArchAdvisoryKeepsArch(t *testing.T) {
	doc := synthetic(`<criteria operator="OR">
<criteria operator="AND"><criterion test_ref="t:x64"/><criterion test_ref="t:p1"/></criteria>
</criteria>`,
		`<rpminfo_test id="t:p1"><object object_ref="o:p"/><state state_ref="s:p1"/></rpminfo_test>`,
		`<rpminfo_object id="o:p"><name>ca-certificates</name></rpminfo_object>`,
		`<rpminfo_state id="s:p1"><evr datatype="evr_string" operation="less than">0:2025.2.80_v9.0.304-71.0.2.el7_9</evr></rpminfo_state>`)
	res, err := Parse(strings.NewReader(doc), "9", rules.FeedSourceMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rules) != 1 || res.Rules[0].Architecture != "x86_64" {
		t.Fatalf("rules=%+v", res.Rules)
	}
}

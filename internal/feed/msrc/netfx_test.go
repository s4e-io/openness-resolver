package msrc

import (
	"reflect"
	"sort"
	"testing"

	"github.com/s4e-io/openness-resolver/internal/rules"
)

func TestOSNameKey(t *testing.T) {
	for in, want := range map[string]string{
		"Windows 10 Version 1607 for x64-based Systems":  "windows 10 version 1607",
		"Windows 10 version 1607":                        "windows 10 version 1607",
		"Windows Server 2022 (Server Core installation)": "windows server 2022",
		"Windows 11 version 26H1 for x64-based Systems":  "windows 11 version 26h1",
	} {
		if got := osNameKey(in); got != want {
			t.Errorf("osNameKey(%q) = %q want %q", in, got, want)
		}
	}
}

func TestNetFxSourceAndFamilies(t *testing.T) {
	src, ok := netfxSource("3.5 AND 4.6.2/4.7/4.7.1/4.7.2")
	if !ok || src != "netfx-3.5-4.6.2-4.7-4.7.1-4.7.2" {
		t.Fatalf("source %q %v", src, ok)
	}
	if got := NetFxFamilies(src); !reflect.DeepEqual(got, []string{"4.6.2", "4.7", "4.7.1", "4.7.2"}) {
		t.Fatalf("families %v", got)
	}
	if got := NetFxFamilies("netfx-3.5"); got != nil {
		t.Fatalf("3.5 only: %v", got)
	}
}

// December 2026: CVE-2026-142748 (.NET Framework) next to an OS CVE.
func TestParseNetFxDecember(t *testing.T) {
	res, err := ParseFile("testdata/2026-Dec-netfx-sample.json", rules.FeedSourceMetadata{RawObjectID: "raw"})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]rules.PackageVulnerabilityRule{}
	var netfxIDs []string
	for _, r := range res.Rules {
		byID[r.RuleID] = r
		if r.Ecosystem == "netfx" {
			netfxIDs = append(netfxIDs, r.RuleID)
		}
	}
	sort.Strings(netfxIDs)

	r, ok := byID["msrc:CVE-2026-142748:11676-11923:KB5137287:netfx4"]
	if !ok {
		t.Fatalf("Server 2022 .NET 4.8 rule missing; netfx rules: %v", netfxIDs)
	}
	want := rules.PackageVulnerabilityRule{Release: "windows_server_2022", PackageName: "netfx4", SourcePackage: "netfx-3.5-4.8", FixedVersion: "4.8.4813.0", Comparator: "netfx", Distribution: "windows"}
	if r.Release != want.Release || r.PackageName != want.PackageName || r.SourcePackage != want.SourcePackage || r.FixedVersion != want.FixedVersion || r.Comparator != want.Comparator || r.Distribution != want.Distribution {
		t.Fatalf("rule %+v", r)
	}
	if r.Urgency != "critical" || !reflect.DeepEqual(r.AdvisoryIDs, []string{"KB5137287"}) {
		t.Fatalf("urgency %q advisories %v", r.Urgency, r.AdvisoryIDs)
	}
	r35, ok := byID["msrc:CVE-2026-142748:11676-11923:KB5137287:netfx35"]
	if !ok || r35.FixedVersion != "2.0.50727.9192" {
		t.Fatalf("3.5 part: %+v", r35)
	}
	// 4.8.1 on Server 2022, the 3.5-only product on 26H1, 4.8 alone on 2016.
	for _, id := range []string{
		"msrc:CVE-2026-142748:12079-11923:KB5137284:netfx4",
		"msrc:CVE-2026-142748:2472-21987:KB5138063:netfx35",
		"msrc:CVE-2026-142748:11650-10816:KB5137295:netfx4",
		"msrc:CVE-2026-142748:11723-10816:KB5134786:netfx35",
	} {
		if _, ok := byID[id]; !ok {
			t.Errorf("missing %s; have %v", id, netfxIDs)
		}
	}
	if _, ok := byID["msrc:CVE-2026-142748:2472-21987:KB5138063:netfx4"]; ok {
		t.Error("3.5-only product must not yield a 4.x rule")
	}
	// The OS CVE is unchanged.
	if r, ok := byID["msrc:CVE-2026-145705:11923:KB5133464"]; !ok || r.Ecosystem != "winbuild" || r.FixedVersion != "20348.6016" {
		t.Fatalf("OS rule: %+v", r)
	}
	// 26H2 has no OS product in the sample: skipped, not guessed.
	if res.Skipped["netfx_unknown_os"] == 0 {
		t.Errorf("want netfx_unknown_os skips, got %v", res.Skipped)
	}
	for _, id := range netfxIDs {
		if byID[id].Release == "" {
			t.Errorf("%s has no release", id)
		}
	}
}

func TestNetFxFixedParts(t *testing.T) {
	got, ok := netfxFixedParts("2.0.50727.9188 AND 3.0.30729.9171 AND 4.8.4811.0")
	if !ok || !reflect.DeepEqual(got, map[string]string{"netfx35": "2.0.50727.9188", "netfx4": "4.8.4811.0"}) {
		t.Fatalf("three parts: %v %v", got, ok)
	}
	if got, ok := netfxFixedParts("2.0.50727.9182 & 3.0.30729.9168 & 4.8.4803.0"); !ok || got["netfx35"] != "2.0.50727.9182" || got["netfx4"] != "4.8.4803.0" {
		t.Fatalf("ampersand: %v %v", got, ok)
	}
	if got, ok := netfxFixedParts("4.8.9366.0"); !ok || got["netfx4"] != "4.8.9366.0" || len(got) != 1 {
		t.Fatalf("one part: %v %v", got, ok)
	}
	for _, bad := range []string{"10.0.20348.6016", "4.8 AND 2.0.50727.9192", ""} {
		if _, ok := netfxFixedParts(bad); ok {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestFixedFitsFamilies(t *testing.T) {
	cases := []struct {
		fixed string
		fams  []string
		want  bool
	}{
		{"4.8.4813.0", []string{"4.8"}, true},
		{"4.8.09214.01", []string{"4.8"}, false},
		{"4.8.9366.0", []string{"4.8.1"}, true},
		{"4.8.4813.0", []string{"4.8.1"}, false},
		{"4.7.4152.0", []string{"4.6.2", "4.7", "4.7.1", "4.7.2"}, true},
		{"4.8.4813.0", []string{"4.7.2"}, false},
		{"2.0.50727.9192", []string{"4.8"}, false},
	}
	for _, c := range cases {
		if got := fixedFitsFamilies(c.fixed, c.fams); got != c.want {
			t.Errorf("fixedFitsFamilies(%s, %v) = %v want %v", c.fixed, c.fams, got, c.want)
		}
	}
}

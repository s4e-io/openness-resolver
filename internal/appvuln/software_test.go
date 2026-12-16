package appvuln

import (
	"strings"
	"testing"
)

// softwareData is a catalog with an Oracle Database software entry, one NVD CVE with a
// range per release line, and the Oracle24Shell advisory (CVE-2026-127507), whose CVE the
// NVD has no configuration for.
func softwareData(t *testing.T) *Data {
	t.Helper()
	catalog := `[
	 {"id": "oracle-database", "name": "Oracle Database", "kind": "software", "match": {}, "version": {},
	  "cpe": ["oracle:database_server"], "exact_up_to": true, "same_branch": true,
	  "update": "Apply the latest Release Update with OPatch", "verified": true},
	 {"id": "postgresql", "name": "PostgreSQL", "kind": "software", "match": {}, "version": {},
	  "cpe": ["postgresql:postgresql"], "same_branch": true, "verified": true},
	 {"id": "PostgreSQL.PostgreSQL", "name": "PostgreSQL", "match": {"name": "^PostgreSQL [0-9]+"}, "version": {},
	  "cpe": ["postgresql:postgresql"], "verified": true}
	]`
	db := `{"version": "t", "products": {
	 "oracle:database_server": [
	  {"cve": "CVE-2026-71063", "cvss": 6.5, "sev": "MEDIUM", "r": [
	   {"si": "19.3", "ei": "19.32"}, {"si": "21.3", "ei": "21.23"}, {"si": "23.4.0", "ei": "23.26.3"}]}],
	 "postgresql:postgresql": [
	  {"cve": "CVE-2025-1094", "cvss": 8.1, "sev": "HIGH", "r": [{"si": "16.0", "ee": "16.7"}, {"si": "17.0", "ee": "17.3"}]}]
	}}`
	d, err := Load([]byte(catalog), []byte(db))
	if err != nil {
		t.Fatal(err)
	}
	d.SetAdvisories(&Advisories{Format: AdvisoriesFormat, Version: "1", Advisories: []Advisory{{
		ID: "oracle24shell", ProductID: "oracle-database", Status: AdvisoryActive, URL: "https://example.test/oracle24shell",
		Vulns: []Vuln{{CVE: "CVE-2026-127507", Severity: "critical", Ranges: []Range{
			{StartIncl: "19.3", EndIncl: "19.32"}, {StartIncl: "21.3", EndIncl: "21.24"}, {StartIncl: "23.4.0", EndIncl: "23.26.3"}}}},
	}}})
	return d
}

func oracle(version, gap string) SoftwareInstance {
	return SoftwareInstance{ProductKey: "oracle-database", CPEPrefix: "cpe:2.3:a:oracle:database_server",
		Vendor: "oracle", Product: "database_server", Version: version, Gap: gap}
}

func states(r SoftwareResult) map[string]string {
	out := map[string]string{}
	for _, f := range r.Findings {
		out[f.CVEID] = f.State
	}
	return out
}

func TestSoftwareMatch(t *testing.T) {
	d := softwareData(t)
	// by cpe_prefix when the product key is unknown to the catalog
	r := d.EvaluateSoftware(SoftwareInstance{ProductKey: "pg", CPEPrefix: "cpe:2.3:a:postgresql:postgresql", Version: "16.4"}, Options{})
	if r.Product == nil || r.Product.ID != "postgresql" || r.Version != "16.4" {
		t.Fatalf("cpe match: %+v", r.Product)
	}
	if got := states(r); got["CVE-2025-1094"] != "vulnerable" || len(r.Remediations) != 1 || r.Remediations[0].FixedVersion != "16.7" {
		t.Fatalf("postgresql 16.4: %v %+v", got, r.Remediations)
	}
	if !strings.HasPrefix(r.Findings[0].FindingID, "software:postgresql:16.4:") {
		t.Fatalf("finding id %s", r.Findings[0].FindingID)
	}
	// by product key, without a cpe
	if r := d.EvaluateSoftware(SoftwareInstance{ProductKey: "oracle-database", Version: "19.32.0"}, Options{}); r.Product == nil {
		t.Fatal("product key match failed")
	}
	// an application entry never matches a software instance
	if r := d.EvaluateSoftware(SoftwareInstance{ProductKey: "nginx", CPEPrefix: "cpe:2.3:a:f5:nginx", Version: "1.2"}, Options{}); r.Product != nil {
		t.Fatalf("nginx matched %s", r.Product.ID)
	}
	// SameBranch: the 17 line's range does not reach 16.8
	if got := states(d.EvaluateSoftware(SoftwareInstance{ProductKey: "postgresql", Version: "16.8"}, Options{})); len(got) != 0 {
		t.Fatalf("16.8: %v", got)
	}
}

func TestSoftwareOracleReleaseUpdates(t *testing.T) {
	d := softwareData(t)
	for _, c := range []struct {
		version string
		want    map[string]string
	}{
		{"19.32.0", map[string]string{"CVE-2026-71063": "vulnerable", "CVE-2026-127507": "vulnerable"}},
		{"19.33.0", map[string]string{}},
		{"21.24.0", map[string]string{"CVE-2026-127507": "vulnerable"}},
		{"23.26.3", map[string]string{"CVE-2026-71063": "vulnerable", "CVE-2026-127507": "vulnerable"}},
		{"23.26.4", map[string]string{}},
	} {
		r := d.EvaluateSoftware(oracle(c.version, ""), Options{})
		got := states(r)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.version, got, c.want)
			continue
		}
		for cve, st := range c.want {
			if got[cve] != st {
				t.Errorf("%s %s: %q, want %q", c.version, cve, got[cve], st)
			}
		}
		if len(c.want) > 0 && (len(r.Remediations) != 1 || r.Remediations[0].CommandHint == "" || r.Remediations[0].ClosesCount != len(c.want)) {
			t.Errorf("%s: card %+v", c.version, r.Remediations)
		}
	}
}

func TestSoftwareAdvisoryRanges(t *testing.T) {
	d := softwareData(t)
	r := d.EvaluateSoftware(oracle("23.26.3", ""), Options{})
	var adv *Finding
	for i := range r.Findings {
		if r.Findings[i].CVEID == "CVE-2026-127507" {
			adv = &r.Findings[i]
		}
	}
	if adv == nil || adv.Advisory != "oracle24shell" || adv.Severity != "critical" || adv.AdvisoryURL == "" {
		t.Fatalf("advisory finding %+v", adv)
	}
	if !strings.HasPrefix(adv.FindingID, "software:oracle-database:23.26.3:") {
		t.Fatalf("advisory finding id %s", adv.FindingID)
	}
	if r.Rules != 2 {
		t.Fatalf("rules %d", r.Rules)
	}
	// without the advisories file the NVD CVE stays, the advisory CVE goes
	d.SetAdvisories(nil)
	if got := states(d.EvaluateSoftware(oracle("23.26.3", ""), Options{})); got["CVE-2026-127507"] != "" || got["CVE-2026-71063"] != "vulnerable" {
		t.Fatalf("no advisories: %v", got)
	}
}

func TestSoftwareOlderLineIsPossible(t *testing.T) {
	d := softwareData(t)
	r := d.EvaluateSoftware(oracle("12.2.0.1", ""), Options{})
	got := states(r)
	if got["CVE-2026-71063"] != statePossible || got["CVE-2026-127507"] != statePossible || !r.OlderLine || r.Possible != 2 {
		t.Fatalf("12.2: %v older=%v possible=%d", got, r.OlderLine, r.Possible)
	}
	if len(r.Remediations) != 0 {
		t.Fatalf("a possible finding has no update card: %+v", r.Remediations)
	}
	if !strings.Contains(strings.Join(r.Findings[0].Reasons, " "), "supported release") {
		t.Fatalf("reasons %v", r.Findings[0].Reasons)
	}
	// the older-line rule needs exact_up_to: PostgreSQL 9.6 is just not in a range
	if got := states(d.EvaluateSoftware(SoftwareInstance{ProductKey: "postgresql", Version: "9.6.24"}, Options{})); len(got) != 0 {
		t.Fatalf("postgresql 9.6: %v", got)
	}
}

func TestSoftwareUpdateLevelUnknownNotClean(t *testing.T) {
	d := softwareData(t)
	r := d.EvaluateSoftware(oracle("19.0.0.0.0", GapUpdateLevelUnknown), Options{})
	got := states(r)
	if !r.UpdateLevelUnknown || got["CVE-2026-71063"] != statePossible || got["CVE-2026-127507"] != statePossible || r.OlderLine {
		t.Fatalf("19.0 gap: %v %+v", got, r)
	}
	if !strings.Contains(r.Findings[0].Reasons[0], "update level") {
		t.Fatalf("reasons %v", r.Findings[0].Reasons)
	}
	// the same base release without the gap is simply older than 19.3: no finding
	if got := states(d.EvaluateSoftware(oracle("19.0.0.0.0", ""), Options{})); len(got) != 0 {
		t.Fatalf("19.0 without gap: %v", got)
	}
}

func TestSoftwareEntryErrors(t *testing.T) {
	for _, c := range []string{
		`[{"id": "x", "name": "X", "kind": "software", "match": {"name": "^X"}, "version": {}, "cpe": ["a:b"]}]`,
		`[{"id": "x", "name": "X", "kind": "software", "match": {}, "version": {}, "cpe": []}]`,
		`[{"id": "x", "name": "X", "kind": "software", "match": {}, "version": {"from": "display_version"}, "cpe": ["a:b"]}]`,
	} {
		if _, err := Load([]byte(c), []byte(`{"products": {}}`)); err == nil {
			t.Errorf("accepted %s", c)
		}
	}
}

func TestSoftwareUnverifiedSkipped(t *testing.T) {
	d, err := Load([]byte(`[{"id": "nginx", "name": "nginx", "kind": "software", "match": {}, "version": {}, "cpe": ["f5:nginx"]}]`),
		[]byte(`{"products": {}}`))
	if err != nil {
		t.Fatal(err)
	}
	r := d.EvaluateSoftware(SoftwareInstance{ProductKey: "nginx", Version: "1.0"}, Options{})
	if r.Product != nil || r.Skipped == nil {
		t.Fatalf("%+v", r)
	}
}

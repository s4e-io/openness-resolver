package resolver_test

import (
	"strings"
	"testing"

	"github.com/s4e-io/openness-resolver/internal/appvuln"
	"github.com/s4e-io/openness-resolver/internal/findings"
	"github.com/s4e-io/openness-resolver/internal/resolver"
	"github.com/s4e-io/openness-resolver/internal/rules"
	tf "github.com/s4e-io/openness-resolver/internal/testfixtures"
)

// softwareMapper is a mapper with Oracle Database and OpenSSL software entries, an NVD CVE
// per Oracle release line and the Oracle24Shell advisory (CVE-2026-127507).
func softwareMapper(t *testing.T) *appvuln.Data {
	t.Helper()
	d, err := appvuln.Load([]byte(`[
	 {"id": "oracle-database", "name": "Oracle Database", "kind": "software", "match": {}, "version": {},
	  "cpe": ["oracle:database_server"], "exact_up_to": true, "same_branch": true,
	  "update": "Apply the latest Release Update with OPatch", "verified": true},
	 {"id": "openssl", "name": "OpenSSL", "kind": "software", "match": {}, "version": {},
	  "cpe": ["openssl:openssl"], "verified": true}]`), []byte(`{"version": "t", "products": {
	 "oracle:database_server": [{"cve": "CVE-2026-71063", "sev": "MEDIUM", "r": [
	  {"si": "19.3", "ei": "19.32"}, {"si": "21.3", "ei": "21.23"}, {"si": "23.4.0", "ei": "23.26.3"}]}],
	 "openssl:openssl": [{"cve": "CVE-2024-5535", "sev": "CRITICAL", "r": [{"si": "3.0.0", "ee": "3.0.15"}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	d.Version = "t"
	d.SetAdvisories(&appvuln.Advisories{Format: appvuln.AdvisoriesFormat, Version: "1", Advisories: []appvuln.Advisory{{
		ID: "oracle24shell", ProductID: "oracle-database", Status: appvuln.AdvisoryActive,
		Vulns: []appvuln.Vuln{{CVE: "CVE-2026-127507", Severity: "critical", Ranges: []appvuln.Range{
			{StartIncl: "19.3", EndIncl: "19.32"}, {StartIncl: "21.3", EndIncl: "21.24"}, {StartIncl: "23.4.0", EndIncl: "23.26.3"}}}},
	}}})
	return d
}

func oracleHome(path, version, gap, role string) map[string]any {
	v := map[string]any{
		"entity_id": "sw:oracle-database:host:" + path, "product_key": "oracle-database", "vendor": "oracle", "product": "database_server",
		"cpe_prefix": "cpe:2.3:a:oracle:database_server", "scope": "host", "install_path": path, "version": version,
		"version_candidates": []any{}, "patch_ids": []any{}, "confidence": "direct", "gap": nil, "role": nil, "running": true,
		"signals":          map[string]any{"paths": []any{}, "processes": []any{}, "ports": []any{1521}, "registry": []any{}},
		"catalog_verified": true, "owner_package_status": "not_owned", "owner_package": nil,
	}
	if gap != "" {
		v["gap"] = gap
	}
	if role != "" {
		v["role"] = role
	}
	return v
}

func resolveSoftware(t *testing.T, doc *tf.Doc) *resolver.RunResult {
	t.Helper()
	lr, err := doc.Load()
	if err != nil {
		t.Fatal(err)
	}
	e := resolver.NewEngine(&rules.RuleSet{Rules: []rules.PackageVulnerabilityRule{
		tf.UbuntuRule("CVE-2024-0001", "jammy", "openssl", "openssl", rules.StatusReleased, "3.0.2-0ubuntu1.10"),
	}})
	e.Apps = softwareMapper(t)
	res, err := e.Resolve(lr)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func softwareFindings(res *resolver.RunResult) map[string]findings.Finding {
	out := map[string]findings.Finding{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.FindingID, "software:") {
			out[f.FindingID] = f
		}
	}
	return out
}

func TestSoftwareOracleRUFindings(t *testing.T) {
	res := resolveSoftware(t, tf.NewUbuntuJammyARM64().
		AddSoftwareInstance(oracleHome("/opt/oracle/product/26ai/dbhomeFree", "23.26.3", "", "")))
	got := softwareFindings(res)
	adv, nvd := got["software:oracle-database:23.26.3:CVE-2026-127507"], got["software:oracle-database:23.26.3:CVE-2026-71063"]
	if len(got) != 2 || adv.State != findings.StateVulnerable || nvd.State != findings.StateVulnerable {
		t.Fatalf("findings %+v", got)
	}
	if adv.DetectionMethod != resolver.MethodAdvisoryRange || adv.Severity != "critical" || adv.Distribution != "ubuntu" || len(adv.EvidenceIDs) != 1 {
		t.Fatalf("advisory finding %+v", adv)
	}
	var card *findings.RemediationGroup
	for i := range res.RemediationGroups {
		if res.RemediationGroups[i].Action == findings.ActionUpdateApplication {
			card = &res.RemediationGroups[i]
		}
	}
	if card == nil || card.CommandHint == "" || len(card.Closes.FindingIDs) != 2 || card.Targets[0].InstalledVersion != "23.26.3" {
		t.Fatalf("card %+v", card)
	}
	s := res.SoftwareInventory[0]
	if s.Resolution.Status != resolver.SoftwareEvaluated || s.CatalogEntry != "oracle-database" || s.CVEs != 2 {
		t.Fatalf("instance %+v", s)
	}
	if res.ApplicationMapper != "t" {
		t.Fatalf("mapper version %q", res.ApplicationMapper)
	}
	for _, u := range res.Unknowns {
		if u.Kind == "software" {
			t.Fatalf("an evaluated instance is no unknown: %+v", u)
		}
	}

	res = resolveSoftware(t, tf.NewUbuntuJammyARM64().
		AddSoftwareInstance(oracleHome("/opt/oracle/product/26ai/dbhomeFree", "23.26.4", "", "")))
	if got := softwareFindings(res); len(got) != 0 || res.SoftwareInventory[0].Resolution.Status != resolver.SoftwareEvaluated {
		t.Fatalf("23.26.4: %+v %+v", got, res.SoftwareInventory[0].Resolution)
	}
}

func TestSoftwareOracleUncertainVersions(t *testing.T) {
	res := resolveSoftware(t, tf.NewUbuntuJammyARM64().
		AddSoftwareInstance(oracleHome("/u01/app/oracle/product/19.0.0/dbhome_1", "19.0.0.0.0", "update_level_unknown", "")).
		AddSoftwareInstance(oracleHome("/u01/app/oracle/product/12.2.0/dbhome_1", "12.2.0.1", "", "")))
	byPath := map[string]resolver.SoftwareInstanceResult{}
	for _, s := range res.SoftwareInventory {
		byPath[s.InstallPath] = s
	}
	gap, old := byPath["/u01/app/oracle/product/19.0.0/dbhome_1"], byPath["/u01/app/oracle/product/12.2.0/dbhome_1"]
	if gap.Resolution.Status != resolver.SoftwareUpdateLevelUnknown || gap.CVEs != 2 {
		t.Fatalf("gap instance %+v", gap)
	}
	if old.Resolution.Status != resolver.SoftwareUnsupportedRelease || old.CVEs != 2 {
		t.Fatalf("12.2 instance %+v", old)
	}
	for id, f := range softwareFindings(res) {
		if f.State != findings.StatePotentiallyVulnerable || f.Confidence != "low" {
			t.Errorf("%s: %s %s, want potentially_vulnerable, low", id, f.State, f.Confidence)
		}
	}
	for _, g := range res.RemediationGroups {
		if g.Action == findings.ActionUpdateApplication {
			t.Fatalf("possible findings get no card: %+v", g)
		}
	}
	unknown := map[string]bool{}
	for _, u := range res.Unknowns {
		unknown[u.Kind+":"+u.Reason] = true
	}
	if !unknown["software:"+resolver.SoftwareUpdateLevelUnknown] || !unknown["finding:potentially_vulnerable"] {
		t.Fatalf("unknowns %v", unknown)
	}
}

// A Grid Infrastructure home on a host with a database home is not judged again, and two
// database homes of one version share one set of findings.
func TestSoftwareGridAndDuplicateHomes(t *testing.T) {
	res := resolveSoftware(t, tf.NewUbuntuJammyARM64().
		AddSoftwareInstance(oracleHome("/u01/app/19.0.0/grid", "19.32.0", "", "grid_infrastructure")).
		AddSoftwareInstance(oracleHome("/u01/app/oracle/product/19.0.0/dbhome_1", "19.32.0", "", "")).
		AddSoftwareInstance(oracleHome("/u01/app/oracle/product/19.0.0/dbhome_2", "19.32.0", "", "")))
	status := map[string]string{}
	for _, s := range res.SoftwareInventory {
		status[s.InstallPath] = s.Resolution.Status
	}
	if status["/u01/app/19.0.0/grid"] != resolver.SoftwareCoveredByDatabaseHome ||
		status["/u01/app/oracle/product/19.0.0/dbhome_1"] != resolver.SoftwareEvaluated ||
		status["/u01/app/oracle/product/19.0.0/dbhome_2"] != resolver.SoftwareEvaluated {
		t.Fatalf("statuses %v", status)
	}
	if got := softwareFindings(res); len(got) != 2 {
		t.Fatalf("findings %d, want 2 (one per CVE)", len(got))
	}
	cards := 0
	for _, g := range res.RemediationGroups {
		if g.Action == findings.ActionUpdateApplication {
			cards++
		}
	}
	if cards != 1 {
		t.Fatalf("cards %d", cards)
	}

	// a host with only a Grid Infrastructure home is judged through it
	res = resolveSoftware(t, tf.NewUbuntuJammyARM64().AddSoftwareInstance(oracleHome("/u01/app/19.0.0/grid", "19.32.0", "", "grid_infrastructure")))
	if res.SoftwareInventory[0].Resolution.Status != resolver.SoftwareEvaluated || len(softwareFindings(res)) != 2 {
		t.Fatalf("grid only: %+v", res.SoftwareInventory[0].Resolution)
	}
}

// OpenSSL installed by the distribution package is judged by the distribution advisories
// only; an OpenSSL build no package owns is compared with the NVD ranges; one owned by a
// package of unknown origin is compared, but only as potentially_vulnerable.
func TestSoftwareDistributionOwnedNotDoubleReported(t *testing.T) {
	inst := func(path, version, status string, owner map[string]any) map[string]any {
		return map[string]any{
			"entity_id": "sw:openssl:host:" + path, "product_key": "openssl", "vendor": "openssl", "product": "openssl",
			"cpe_prefix": "cpe:2.3:a:openssl:openssl", "scope": "host", "install_path": path, "version": version,
			"version_candidates": []any{}, "patch_ids": []any{}, "confidence": "direct", "gap": nil, "running": false,
			"signals":          map[string]any{"paths": []any{}, "processes": []any{}, "ports": []any{}, "registry": []any{}},
			"catalog_verified": true, "owner_package_status": status, "owner_package": owner,
		}
	}
	owner := func(name string) map[string]any {
		return map[string]any{"manager": "dpkg", "name": name, "entity_id": "pkg:dpkg:" + name}
	}
	res := resolveSoftware(t, tf.NewUbuntuJammyARM64().
		AddPackage("openssl", "3.0.2-0ubuntu1.18", tf.WithSource("openssl"), ubuntuRepo()).
		AddPackage("vendor-ssl", "3.0.5", dockerRepo()).
		AddPackage("old-ssl", "3.0.6", tf.WithRepo("", "", "", "", "not_in_apt_lists")).
		AddSoftwareInstance(inst("/usr", "3.0.2", "owned", owner("openssl"))).
		AddSoftwareInstance(inst("/opt/app/openssl", "3.0.2", "not_owned", nil)).
		AddSoftwareInstance(inst("/opt/vendor", "3.0.5", "owned", owner("vendor-ssl"))).
		AddSoftwareInstance(inst("/opt/old", "3.0.6", "owned", owner("old-ssl"))).
		AddSoftwareInstance(inst("/srv/legacy", "3.0.7", "", nil)))
	status := map[string]string{}
	for _, s := range res.SoftwareInventory {
		status[s.InstallPath] = s.Resolution.Status
	}
	want := map[string]string{
		"/usr": resolver.SoftwareCoveredByPackage, "/opt/app/openssl": resolver.SoftwareEvaluated,
		"/opt/vendor": resolver.SoftwareEvaluated, "/opt/old": resolver.SoftwarePossiblyBackported,
		"/srv/legacy": resolver.SoftwarePackageNotEvaluated,
	}
	for path, st := range want {
		if status[path] != st {
			t.Errorf("%s: %s, want %s", path, status[path], st)
		}
	}
	got := softwareFindings(res)
	for id, st := range map[string]string{
		"software:openssl:3.0.2:CVE-2024-5535": findings.StateVulnerable,
		"software:openssl:3.0.5:CVE-2024-5535": findings.StateVulnerable,
		"software:openssl:3.0.6:CVE-2024-5535": findings.StatePotentiallyVulnerable,
	} {
		if got[id].State != st {
			t.Errorf("%s: %q, want %s", id, got[id].State, st)
		}
	}
	if len(got) != 3 {
		t.Fatalf("findings %d: %+v", len(got), got)
	}
}

// The built-in data has software entries for the products of the collector catalog.
func TestBuiltinSoftwareEntries(t *testing.T) {
	d, err := appvuln.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for key, cpe := range map[string]string{
		"oracle-database": "cpe:2.3:a:oracle:database_server", "postgresql": "cpe:2.3:a:postgresql:postgresql",
		"mysql-server": "cpe:2.3:a:oracle:mysql", "mariadb-server": "cpe:2.3:a:mariadb:mariadb", "redis": "cpe:2.3:a:redis:redis",
		"mongodb": "cpe:2.3:a:mongodb:mongodb", "nginx": "cpe:2.3:a:f5:nginx", "apache-httpd": "cpe:2.3:a:apache:http_server",
		"apache-tomcat": "cpe:2.3:a:apache:tomcat", "openssl": "cpe:2.3:a:openssl:openssl", "openssh-server": "cpe:2.3:a:openbsd:openssh",
		"java-runtime": "cpe:2.3:a:oracle:jdk",
	} {
		r := d.EvaluateSoftware(appvuln.SoftwareInstance{ProductKey: key, CPEPrefix: cpe, Version: "0.0.1"}, appvuln.Options{})
		if r.Product == nil || r.Product.ID != key || r.Rules == 0 {
			t.Errorf("%s: %+v rules %d", key, r.Product, r.Rules)
		}
	}
	// PostgreSQL 16.0 has NVD findings; nginx on Linux matches by cpe alone
	if r := d.EvaluateSoftware(appvuln.SoftwareInstance{ProductKey: "postgresql", Version: "16.0"}, appvuln.Options{}); len(r.Findings) == 0 {
		t.Error("postgresql 16.0: no findings from the built-in data")
	}
	if r := d.EvaluateSoftware(appvuln.SoftwareInstance{ProductKey: "web-nginx", CPEPrefix: "cpe:2.3:a:f5:nginx", Version: "1.20.0"}, appvuln.Options{}); len(r.Findings) == 0 {
		t.Error("nginx 1.20.0: no findings from the built-in data")
	}
}

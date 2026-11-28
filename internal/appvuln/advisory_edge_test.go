package appvuln

import (
	"strings"
	"testing"
)

// Edge cases of advisories against real-world application records.
func TestAdvisoryEdgeCases(t *testing.T) {
	cat := `[{"id":"7zip.7zip","name":"7-Zip","match":{"name":"^7-Zip\\b"},"version":{"parts":2},"cpe":["7-zip:7-zip"],"verified":true},
	 {"id":"Zoom.Zoom","name":"Zoom","match":{"name":"^Zoom( Workplace)?$"},"version":{"parts":3},"cpe":["zoom:zoom"],"verified":true},
	 {"id":"Auto.Tool","name":"Auto Tool","match":{"name":"^Auto Tool"},"version":{},"cpe":["auto:tool"],"verified":false}]`
	db := `{"version":"t","products":{"7-zip:7-zip":[{"cve":"CVE-2026-0001","sev":"high","r":[{"si":"20.0","ee":"22.0"}]}]}}`
	d, err := Load([]byte(cat), []byte(db))
	if err != nil {
		t.Fatal(err)
	}
	adv := `{"format":"openness-advisories/1","version":"v","advisories":[
	 {"id":"a7z","product_id":"7zip.7zip","vulns":[{"cve":"CVE-2026-0001","sev":"high","r":[{"ee":"26.06"}]},{"cve":"CVE-2026-0002","sev":"high","r":[{"ee":"26.06"}]}]},
	 {"id":"a7z-dup","product_id":"7zip.7zip","vulns":[{"cve":"CVE-2026-0002","sev":"critical","r":[{"ee":"30"}]}]},
	 {"id":"azoom","product_id":"Zoom.Zoom","vulns":[{"cve":"CVE-2026-0003","sev":"high","r":[{"si":"7.1.0","ee":"7.1.8"}]},{"cve":"CVE-2026-0004","sev":"low","r":[{"v":"7.1.10"}]}]},
	 {"id":"aauto","product_id":"Auto.Tool","vulns":[{"cve":"CVE-2026-0005","sev":"low","r":[{"ee":"9"}]}]},
	 {"id":"agone","product_id":"Not.In.Catalog","vulns":[{"cve":"CVE-2026-0006","sev":"low","r":[{"ee":"9"}]}]}]}`
	d.SetAdvisories(loadAdv(t, adv))
	app := func(name, ver string) map[string]any {
		return map[string]any{"product_name": name, "display_version": ver}
	}

	t.Run("NVD lists the CVE for other versions only", func(t *testing.T) {
		// 24.08 is outside the NVD range 20.0 to 22.0: the NVD decides, so no finding,
		// although the advisory's range would cover it.
		f := byCVE(d.Evaluate(ev(app("7-Zip 24.08 (x64)", "24.08")), Options{}).Findings)
		if _, ok := f["CVE-2026-0001"]; ok {
			t.Fatalf("the advisory overrode the NVD: %+v", f)
		}
		// 21.07 is inside it: the NVD reports it, once.
		res := d.Evaluate(ev(app("7-Zip 21.07 (x64)", "21.07")), Options{})
		n := 0
		for _, x := range res.Findings {
			if x.CVEID == "CVE-2026-0001" {
				n++
				if x.Advisory != "" {
					t.Fatalf("advisory replaced the NVD: %+v", x)
				}
			}
		}
		if n != 1 {
			t.Fatalf("CVE-2026-0001 reported %d times", n)
		}
	})
	t.Run("same CVE in two advisories is one finding with the later fix", func(t *testing.T) {
		res := d.Evaluate(ev(app("7-Zip 24.08 (x64)", "24.08")), Options{})
		var got []Finding
		for _, x := range res.Findings {
			if x.CVEID == "CVE-2026-0002" {
				got = append(got, x)
			}
		}
		// One advisory says fixed in 26.06, the other still affected below 30: 26.06 would
		// not fix it, so the finding and the card say 30, with the higher severity.
		if len(got) != 1 || got[0].FixedVersion != "30" || got[0].Severity != "critical" || len(got[0].AdvisoryIDs) != 2 {
			t.Fatalf("CVE-2026-0002: %+v", got)
		}
		if res.Remediations[0].FixedVersion != "30" {
			t.Fatalf("card promises an early fix: %+v", res.Remediations[0])
		}
	})
	t.Run("x64 and x86 copies of the same version", func(t *testing.T) {
		res := d.Evaluate(ev(app("7-Zip 24.08 (x64)", "24.08"), app("7-Zip 24.08", "24.08.00.0")), Options{})
		if len(res.Remediations) != 1 {
			t.Fatalf("one update card expected, got %d", len(res.Remediations))
		}
	})
	t.Run("two versions installed", func(t *testing.T) {
		res := d.Evaluate(ev(app("7-Zip 24.08 (x64)", "24.08"), app("7-Zip 26.06 (x64)", "26.06")), Options{})
		for _, x := range res.Findings {
			if x.InstalledVersion == "26.06" && strings.HasPrefix(x.CVEID, "CVE-2026-000") && x.CVEID != "CVE-2026-0002" {
				t.Fatalf("26.06 is fixed: %+v", x)
			}
		}
		// 26.06 is still below 30 for CVE-2026-0002: both versions get a card.
		if len(res.Remediations) != 2 {
			t.Fatalf("cards %+v", res.Remediations)
		}
	})
	t.Run("numeric order of parts", func(t *testing.T) {
		// 7.1.10 is above 7.1.8: outside the range, but the exact version 7.1.10 is listed.
		f := byCVE(d.Evaluate(ev(app("Zoom Workplace", "7.1.10.4321")), Options{}).Findings)
		if _, ok := f["CVE-2026-0003"]; ok {
			t.Fatal("7.1.10 compared as text")
		}
		if f["CVE-2026-0004"].Advisory != "azoom" {
			t.Fatalf("exact version missed: %+v", f)
		}
		if _, ok := byCVE(d.Evaluate(ev(app("Zoom Workplace", "7.1.7")), Options{}).Findings)["CVE-2026-0003"]; !ok {
			t.Fatal("7.1.7 is affected")
		}
	})
	t.Run("version with a suffix", func(t *testing.T) {
		// "7.1.6 (48273)" is cut to three parts; letters after numbers sort below the release.
		if _, ok := byCVE(d.Evaluate(ev(app("Zoom", "7.1.6 (48273)")), Options{}).Findings)["CVE-2026-0003"]; !ok {
			t.Fatal("a version with a build number in brackets was not matched")
		}
	})
	t.Run("unverified entry needs the setting", func(t *testing.T) {
		if f := d.Evaluate(ev(app("Auto Tool", "1.0")), Options{}).Findings; len(f) != 0 {
			t.Fatalf("unverified entry reported by default: %+v", f)
		}
		if f := byCVE(d.Evaluate(ev(app("Auto Tool", "1.0")), Options{Unverified: true}).Findings); f["CVE-2026-0005"].Advisory != "aauto" {
			t.Fatalf("unverified entry with the setting: %+v", f)
		}
	})
	t.Run("no version read", func(t *testing.T) {
		if f := d.Evaluate(ev(app("7-Zip", "")), Options{}).Findings; len(f) != 0 {
			t.Fatalf("a finding without a version: %+v", f)
		}
	})
}

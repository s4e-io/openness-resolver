package resolver_test

import (
	"strings"
	"testing"

	"github.com/s4e-io/openness-resolver/internal/feed/msrc"
	"github.com/s4e-io/openness-resolver/internal/findings"
	"github.com/s4e-io/openness-resolver/internal/resolver"
	"github.com/s4e-io/openness-resolver/internal/rules"
	tf "github.com/s4e-io/openness-resolver/internal/testfixtures"
)

// decemberRules parses the December 2026 MSRC sample (CVE-2026-142748 for
// .NET Framework, CVE-2026-145705 for the OS).
func decemberRules(t *testing.T) *rules.RuleSet {
	t.Helper()
	res, err := msrc.ParseFile("../feed/msrc/testdata/2026-Dec-netfx-sample.json", rules.FeedSourceMetadata{})
	if err != nil {
		t.Fatal(err)
	}
	rs := &rules.RuleSet{Rules: res.Rules}
	rs.Reindex()
	return rs
}

func resolveNetFx(t *testing.T, df map[string]any) *resolver.RunResult {
	t.Helper()
	doc := tf.NewWindowsServer2022("5761")
	if df != nil {
		doc.SetOS(map[string]any{"dotnet_framework": df})
	}
	lr, err := doc.Load()
	if err != nil {
		t.Fatal(err)
	}
	res, err := resolver.NewEngine(decemberRules(t)).Resolve(lr)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func netfxFindings(res *resolver.RunResult) map[string]findings.Finding {
	out := map[string]findings.Finding{}
	for _, f := range res.Findings {
		if f.DetectionMethod == resolver.MethodMSRCNetFx {
			out[f.BinaryPackage+"|"+f.CVEID] = f
		}
	}
	return out
}

func netfxCards(res *resolver.RunResult) []findings.RemediationGroup {
	var out []findings.RemediationGroup
	for _, g := range res.RemediationGroups {
		for _, tg := range g.Targets {
			if tg.Kind == findings.TargetKindOSComponent {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// The Contabo QA box: Server 2022, .NET 4.8 (release 528449) at 4.8.4811,
// no 3.5. MSRC fixes CVE-2026-142748 there in KB5137287 at 4.8.4813.0.
func TestNetFx48Unpatched(t *testing.T) {
	res := resolveNetFx(t, map[string]any{"v4": map[string]any{"release": 528449, "version": "4.8.4811.0"}})
	fs := netfxFindings(res)
	f, ok := fs["netfx4|CVE-2026-142748"]
	if !ok || f.State != findings.StateVulnerable || f.FixedVersion != "4.8.4813.0" || f.InstalledVersion != "4.8.4811.0" {
		t.Fatalf("finding %+v (all %v)", f, fs)
	}
	if f.Urgency != "critical" || len(f.AdvisoryIDs) != 1 || f.AdvisoryIDs[0] != "KB5137287" {
		t.Fatalf("urgency %q advisories %v", f.Urgency, f.AdvisoryIDs)
	}
	if _, ok := fs["netfx35|CVE-2026-142748"]; ok {
		t.Fatal("3.5 is not installed: no 3.5 finding")
	}
	if len(fs) != 1 {
		t.Fatalf("one finding expected (the 4.8.1 product must not apply): %v", fs)
	}
	cards := netfxCards(res)
	if len(cards) != 1 || cards[0].AdvisoryIDs[0] != "KB5137287" || *cards[0].Closes.Count != 1 || cards[0].Targets[0].TargetVersion != "4.8.4813.0" {
		t.Fatalf("cards %+v", cards)
	}
	// The OS card stays separate and still closes the OS findings only.
	for _, g := range res.RemediationGroups {
		if len(g.Targets) == 1 && g.Targets[0].Name == "windows" && *g.Closes.Count != 0 {
			for _, c := range g.Closes.CVEIDs {
				if c == "CVE-2026-142748" {
					t.Fatal("OS card must not close the .NET CVE")
				}
			}
		}
	}
	if !res.Reconciliation.RemediationBalanced {
		t.Fatalf("reconciliation must balance: %+v", res.Reconciliation)
	}
}

func TestNetFx48Patched(t *testing.T) {
	res := resolveNetFx(t, map[string]any{"v4": map[string]any{"release": 528449, "version": "4.8.4813.0"}})
	f := netfxFindings(res)["netfx4|CVE-2026-142748"]
	if f.State != findings.StateFixed {
		t.Fatalf("finding %+v", f)
	}
	if len(netfxCards(res)) != 0 {
		t.Fatal("no card for a patched host")
	}
}

// 4.8.1 with 3.5: the 4.8.1 product (KB5137284, 4.8.9366.0) decides both lines.
func TestNetFx481With35(t *testing.T) {
	res := resolveNetFx(t, map[string]any{
		"v4":  map[string]any{"release": "533325", "version": "4.8.9300.0"},
		"v35": map[string]any{"installed": true, "version": "2.0.50727.9177"},
	})
	fs := netfxFindings(res)
	f4, f35 := fs["netfx4|CVE-2026-142748"], fs["netfx35|CVE-2026-142748"]
	if f4.State != findings.StateVulnerable || f4.FixedVersion != "4.8.9366.0" || f4.AdvisoryIDs[0] != "KB5137284" {
		t.Fatalf("4.x %+v", f4)
	}
	if f35.State != findings.StateVulnerable || f35.FixedVersion != "2.0.50727.9192" || f35.AdvisoryIDs[0] != "KB5137284" {
		t.Fatalf("3.5 %+v", f35)
	}
	cards := netfxCards(res)
	if len(cards) != 1 || *cards[0].Closes.Count != 2 || len(cards[0].Targets) != 2 {
		t.Fatalf("one card with both lines expected: %+v", cards)
	}
}

// Without evidence (older collectors) nothing changes.
func TestNetFxNoEvidence(t *testing.T) {
	res := resolveNetFx(t, nil)
	if fs := netfxFindings(res); len(fs) != 0 {
		t.Fatalf("no .NET findings without evidence: %v", fs)
	}
	if len(netfxCards(res)) != 0 {
		t.Fatal("no card without evidence")
	}
}

// A release older than 4.6.2 is reported, not compared.
func TestNetFxUnservicedRelease(t *testing.T) {
	res := resolveNetFx(t, map[string]any{"v4": map[string]any{"release": 393295, "version": "4.6.1590.0"}})
	if fs := netfxFindings(res); len(fs) != 0 {
		t.Fatalf("unexpected findings %v", fs)
	}
	found := false
	for _, n := range res.Notes {
		if strings.Contains(n, "not a serviced product") {
			found = true
		}
	}
	if !found {
		t.Fatalf("note missing: %v", res.Notes)
	}
}

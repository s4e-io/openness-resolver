package resolver

import (
	"path/filepath"
	"testing"

	"github.com/s4e-io/openness-resolver/internal/feed/oracle"
	"github.com/s4e-io/openness-resolver/internal/findings"
	"github.com/s4e-io/openness-resolver/internal/rules"
	tf "github.com/s4e-io/openness-resolver/internal/testfixtures"
)

// oracleRules parses the real ELSA OVAL excerpt of the feed reader's tests.
func oracleRules(t *testing.T, release string) []rules.PackageVulnerabilityRule {
	t.Helper()
	res, err := oracle.ParseFile(filepath.Join(repoRoot, "internal/feed/oracle/testdata/com.oracle.elsa-ol9-excerpt.xml"),
		release, rules.FeedSourceMetadata{RawObjectID: "oracle/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	return res.Rules
}

func oracleHost(versionID, runningKernel string) *tf.Doc {
	return tf.NewUbuntuJammyARM64().SetOS(map[string]any{
		"distribution_id": "ol", "distribution_name": "Oracle Linux Server",
		"distribution_version": versionID, "version_id": versionID, "version_codename": "",
		"kernel_version": runningKernel,
	}).SetKernel(map[string]any{"running_kernel": runningKernel})
}

func TestOracleLinux9Host(t *testing.T) {
	doc := oracleHost("9.6", "5.15.0-300.161.3.el9uek.aarch64").
		AddPackage("frr", "8.5.3-16.el9_9", rpm("frr")...).
		AddPackage("gzip", "1.12-2.el9_8", rpm("gzip")...).
		AddPackage("nginx", "1:1.24.0-9.0.1.module+el9.9.0+91000+d8837f8d.1", rpm("nginx")...).
		AddPackage("openssl", "1:3.5.1-4.el9_9", rpm("openssl")...).
		// UEK 7 is running; UEK 8 is installed beside it.
		AddPackage("kernel-uek", "5.15.0-300.161.3.el9uek", rpm("kernel-uek")...).
		AddPackage("kernel-uek", "6.12.0-100.28.2.el9uek", rpm("kernel-uek")...)
	ruleList := append(oracleRules(t, "9"), oracleRules(t, "8")...)
	res := resolve(t, doc, ruleList...)
	if res.PlatformSupport != "supported" {
		t.Fatalf("support=%s (%s)", res.PlatformSupport, res.SupportReason)
	}
	f := mustFinding(t, res, "frr", "CVE-2026-119776")
	if f.State != findings.StateVulnerable || f.FixedVersion != "8.5.3-16.el9_9.1" || f.DetectionMethod != MethodRPMPackage {
		t.Errorf("frr: state=%s fixed=%s method=%s", f.State, f.FixedVersion, f.DetectionMethod)
	}
	if len(f.AdvisoryIDs) != 1 || f.AdvisoryIDs[0] != "ELSA-2026-105062" || f.Urgency != "important" {
		t.Errorf("frr: advisories=%v urgency=%s", f.AdvisoryIDs, f.Urgency)
	}
	if g := mustFinding(t, res, "gzip", "CVE-2026-41991"); g.State != findings.StateFixed {
		t.Errorf("gzip state=%s", g.State)
	}
	// The epoch of the module build is compared: 1:...9.0.1 < 1:...9.0.3.
	if n := mustFinding(t, res, "nginx", "CVE-2026-118899"); n.State != findings.StateVulnerable {
		t.Errorf("nginx state=%s reasons=%v", n.State, n.Reasons)
	}
	// The Ksplice userspace advisory (epoch 2) is not applied to the
	// standard openssl build (epoch 1).
	if o := findFinding(t, res, "openssl", "CVE-2026-35189"); o != nil && o.State == findings.StateVulnerable {
		t.Errorf("standard openssl matched the ksplice fix: %+v", o)
	}

	// The running UEK 7 is matched against the UEK 7 fix (el9uek, not el8uek)
	// and not against the UEK 8 fix.
	var uek7 *findings.Finding
	for i := range res.Findings {
		x := &res.Findings[i]
		if x.BinaryPackage == "kernel-uek" && x.CVEID == "CVE-2026-99362" && x.State == findings.StateVulnerable {
			if uek7 != nil {
				t.Fatalf("two vulnerable kernel-uek findings: %+v and %+v", uek7, x)
			}
			uek7 = x
		}
	}
	if uek7 == nil || uek7.FixedVersion != "5.15.0-326.224.5.3.el9uek" {
		t.Fatalf("kernel-uek: %+v", uek7)
	}
	if cov := res.RuleCoverage; cov.State != CoverageCovered || cov.AssetRelease != "oracle/9" {
		t.Errorf("coverage=%+v", cov)
	}
	var hint string
	for _, g := range res.RemediationGroups {
		for _, id := range g.Closes.FindingIDs {
			if id == f.FindingID {
				hint = g.CommandHint
			}
		}
	}
	if hint != "dnf upgrade frr" {
		t.Errorf("frr remediation hint=%q groups=%+v", hint, res.RemediationGroups)
	}
}

// A Ksplice userspace openssl build is compared with the Ksplice fix.
func TestOracleLinuxKspliceBuild(t *testing.T) {
	doc := oracleHost("9.6", "5.15.0-300.161.3.el9uek.aarch64").
		AddPackage("openssl", "2:3.5.1-4.0.1.ksplice1.el9_7", rpm("openssl")...)
	res := resolve(t, doc, oracleRules(t, "9")...)
	f := mustFinding(t, res, "openssl", "CVE-2026-35189")
	if f.State != findings.StateVulnerable || f.FixedVersion != "2:3.5.9-1.0.1.ksplice1.el9_9" {
		t.Errorf("ksplice openssl: state=%s fixed=%s reasons=%v", f.State, f.FixedVersion, f.Reasons)
	}
}

// A UEK 6 kernel (5.4.17) is older than the UEK 7 line and is not reported
// against the UEK 7 fix.
func TestOracleLinuxOlderUEKLineNotMatched(t *testing.T) {
	doc := oracleHost("8.10", "5.4.17-2136.330.7.1.el8uek.aarch64").
		AddPackage("kernel-uek", "5.4.17-2136.330.7.1.el8uek", rpm("kernel-uek")...)
	res := resolve(t, doc, oracleRules(t, "8")...)
	for _, f := range res.Findings {
		if f.BinaryPackage == "kernel-uek" && f.State == findings.StateVulnerable {
			t.Errorf("UEK 6 reported vulnerable: %+v", f)
		}
	}
}

// A fix Oracle published for x86_64 only applies to a noarch package on an
// x86_64 host, and to nothing on an aarch64 host.
func TestOracleLinuxSingleArchFixAndNoarch(t *testing.T) {
	rule := rules.PackageVulnerabilityRule{
		RuleID: "oracle:7:ELSA-2026-500496:CVE-2026-111943:ca-certificates:x86_64", Ecosystem: "rpm",
		Vendor: "oracle", Distribution: "oracle", Release: "7", Architecture: "x86_64",
		PackageName: "ca-certificates", Status: rules.StatusReleased, Comparator: "rpm",
		FixedVersion: "2025.2.80_v9.0.304-71.0.2.el7_9", CVEID: "CVE-2026-111943",
		AdvisoryIDs: []string{"ELSA-2026-500496"}, SourcePriority: 1,
	}
	pkg := []tf.PkgOpt{tf.WithPackageManager("rpm"), tf.WithSource("ca-certificates"), tf.WithArch("noarch")}
	x64 := oracleHost("7.9", "5.4.17-2136.330.7.1.el7uek.x86_64").
		SetOS(map[string]any{"architecture": "x86_64"}).
		AddPackage("ca-certificates", "2024.2.69_v8.0.303-71.0.1.el7_9", pkg...)
	if f := mustFinding(t, resolve(t, x64, rule), "ca-certificates", "CVE-2026-111943"); f.State != findings.StateVulnerable {
		t.Errorf("x86_64 host: state=%s reasons=%v", f.State, f.Reasons)
	}
	a64 := oracleHost("7.9", "5.4.17-2136.330.7.1.el7uek.aarch64").
		AddPackage("ca-certificates", "2024.2.69_v8.0.303-71.0.1.el7_9", pkg...)
	if f := findFinding(t, resolve(t, a64, rule), "ca-certificates", "CVE-2026-111943"); f != nil && f.State == findings.StateVulnerable {
		t.Errorf("aarch64 host matched an x86_64-only fix: %+v", f)
	}
}

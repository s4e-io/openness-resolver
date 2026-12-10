package resolver

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/s4e-io/openness-resolver/internal/evidence"
	"github.com/s4e-io/openness-resolver/internal/feed/msrc"
	"github.com/s4e-io/openness-resolver/internal/findings"
	"github.com/s4e-io/openness-resolver/internal/pkgs"
	"github.com/s4e-io/openness-resolver/internal/rules"
	"github.com/s4e-io/openness-resolver/internal/version/netfx"
)

// MethodMSRCNetFx marks findings decided by comparing the installed .NET
// Framework file version against the MSRC FixedBuild of a .NET Framework
// vendor fix.
const MethodMSRCNetFx = "msrc_netfx_file_version"

// isMSRCFinding reports Windows findings that get their own update cards
// instead of the generic package upgrade and restart cards.
func isMSRCFinding(f findings.Finding) bool {
	return f.DetectionMethod == MethodMSRCFixedBuild || f.DetectionMethod == MethodMSRCNetFx
}

// resolveWindowsNetFx evaluates MSRC .NET Framework rules for the host's OS
// product key. Each framework line is one synthetic package: "netfx4" with
// the highest 4.x file version, "netfx35" with the highest 2.0.50727.x one.
//
// MSRC publishes one product per installed 4.x product (3.5 AND 4.8, 3.5 AND
// 4.8.1, ...) with different fixed versions, so a rule applies only when its
// product names the host's 4.x product (from the Release registry value).
// A 3.5-only product applies to any host with 3.5. When none of a CVE's 3.5
// rules names the host's 4.x product, the 3.5 rules of the other products on
// that OS decide: the 3.5 fix is the same file version in all of them.
func (e *Engine) resolveWindowsNetFx(res *RunResult, df *evidence.DotNetFramework) {
	plat := res.Platform
	if df == nil || plat.Codename == "" {
		return
	}
	family := ""
	if df.V4 != nil {
		if rel, err := strconv.Atoi(strings.TrimSpace(string(df.V4.Release))); err == nil {
			family = netfx.ReleaseFamily(rel)
		}
		if family == "" {
			res.Notes = append(res.Notes, fmt.Sprintf(".NET Framework 4.x release %q is not a serviced product (4.6.2 or later); its MSRC rules cannot be selected", string(df.V4.Release)))
		}
	}

	if df.V4 != nil && family != "" {
		if df.V4.Version == "" {
			res.Notes = append(res.Notes, ".NET Framework "+family+" is installed but its file version was not collected; MSRC .NET Framework rules cannot be decided")
		} else {
			cands := e.netfxCandidates(res, msrc.NetFx4Package, func(r *rules.PackageVulnerabilityRule) bool {
				return slices.Contains(msrc.NetFxFamilies(r.SourcePackage), family)
			}, false, family)
			e.decideNetFx(res, msrc.NetFx4Package, family, df.V4.Version, cands)
		}
	}

	if df.V35 != nil && df.V35.Installed {
		if df.V35.Version == "" {
			res.Notes = append(res.Notes, ".NET Framework 3.5 is installed but its file version was not collected; MSRC .NET Framework rules cannot be decided")
		} else {
			cands := e.netfxCandidates(res, msrc.NetFx35Package, func(r *rules.PackageVulnerabilityRule) bool {
				fams := msrc.NetFxFamilies(r.SourcePackage)
				return len(fams) == 0 || slices.Contains(fams, family)
			}, true, family)
			e.decideNetFx(res, msrc.NetFx35Package, "3.5", df.V35.Version, cands)
		}
	}
}

// netfxCandidates selects the rules of one framework line for the host's OS.
// With fallback, a CVE whose rules all fail match keeps all of them.
func (e *Engine) netfxCandidates(res *RunResult, pkg string, match func(*rules.PackageVulnerabilityRule) bool, fallback bool, family string) map[string]*rules.PackageVulnerabilityRule {
	byCVE := map[string][]*rules.PackageVulnerabilityRule{}
	for _, r := range e.Rules.ForBinaryPackage(netfx.Ecosystem, "windows", res.Platform.Codename, pkg) {
		byCVE[vulnerabilityKey(r)] = append(byCVE[vulnerabilityKey(r)], r)
	}
	out := map[string]*rules.PackageVulnerabilityRule{}
	for _, list := range byCVE {
		var keep []*rules.PackageVulnerabilityRule
		for _, r := range list {
			if match(r) {
				keep = append(keep, r)
			}
		}
		if len(keep) == 0 && fallback {
			keep = list
		}
		res.Metrics.RulesRejected += len(list) - len(keep)
		for _, r := range keep {
			out[r.RuleID] = r
		}
	}
	return out
}

func (e *Engine) decideNetFx(res *RunResult, pkg, product, installed string, candidates map[string]*rules.PackageVulnerabilityRule) {
	if len(candidates) == 0 {
		return
	}
	p := pkgs.InstalledPackage{
		Scope:         pkgs.ScopeHost,
		Ecosystem:     netfx.Ecosystem,
		Name:          pkg,
		SourcePackage: "netfx-" + product,
		RawVersion:    installed,
	}
	// The rule source names the MSRC product; the installed package keeps
	// the binary name so the package gate matches on it.
	fs := e.decidePackage(res, p, candidates, res.Platform, MethodMSRCNetFx)
	res.Metrics.HostPackages++
	res.Findings = append(res.Findings, fs...)
}

// netfxUpdateCards builds one install_update card per .NET Framework KB.
// .NET Framework updates are cumulative per line, so the KB with the highest
// fixed version of a line closes every finding of that line; the 3.5 and 4.x
// parts of one MSRC product ship in the same KB and share the card.
func (e *Engine) netfxUpdateCards(res *RunResult) []findings.RemediationGroup {
	type card struct {
		kb       string
		findings []findings.Finding
	}
	// Per line, the finding with the highest fixed version names the KB.
	best := map[string]findings.Finding{}
	cmp := netfx.Comparator{}
	var vulnerable []findings.Finding
	for _, f := range res.Findings {
		if f.Scope != pkgs.ScopeHost || f.DetectionMethod != MethodMSRCNetFx || f.State != findings.StateVulnerable {
			continue
		}
		vulnerable = append(vulnerable, f)
		if b, ok := best[f.BinaryPackage]; !ok {
			best[f.BinaryPackage] = f
		} else if c, err := cmp.Compare(f.FixedVersion, b.FixedVersion); err == nil && c > 0 {
			best[f.BinaryPackage] = f
		}
	}
	if len(vulnerable) == 0 {
		return nil
	}
	cards := map[string]*card{}
	var order []string
	for _, f := range vulnerable {
		kb := joinOr(best[f.BinaryPackage].AdvisoryIDs)
		c, ok := cards[kb]
		if !ok {
			c = &card{kb: kb}
			cards[kb] = c
			order = append(order, kb)
		}
		c.findings = append(c.findings, f)
	}
	sort.Strings(order)
	var out []findings.RemediationGroup
	for _, kb := range order {
		c := cards[kb]
		var ids, cves []string
		reboot := false
		lines := map[string]findings.Finding{}
		for _, f := range c.findings {
			ids = append(ids, f.FindingID)
			if f.CVEID != "" {
				cves = append(cves, f.CVEID)
			}
			if f.Rule != nil {
				if r, ok := e.Rules.ByID(f.Rule.RuleID); ok && r.RestartRequired {
					reboot = true
				}
			}
			lines[f.BinaryPackage] = best[f.BinaryPackage]
		}
		sort.Strings(ids)
		cves = uniqueStrings(cves)
		sort.Strings(cves)
		count := len(ids)
		var targets []findings.RemediationTarget
		var parts []string
		for _, name := range []string{msrc.NetFx35Package, msrc.NetFx4Package} {
			f, ok := lines[name]
			if !ok {
				continue
			}
			targets = append(targets, findings.RemediationTarget{
				Name:             name,
				InstalledVersion: f.InstalledVersion,
				TargetVersion:    f.FixedVersion,
				Kind:             findings.TargetKindOSComponent,
			})
			parts = append(parts, f.FixedVersion)
		}
		source := ""
		if f, ok := lines[msrc.NetFx4Package]; ok {
			source = f.SourcePackage
		} else if f, ok := lines[msrc.NetFx35Package]; ok {
			source = f.SourcePackage
		}
		out = append(out, findings.RemediationGroup{
			GroupID:                remediationGroupID(res.AssetID, pkgs.ScopeHost, findings.ActionInstallUpdate, "netfx|"+kb),
			Scope:                  pkgs.ScopeHost,
			Action:                 findings.ActionInstallUpdate,
			Targets:                targets,
			SourcePackage:          source,
			AdvisoryIDs:            nonNilStrings([]string{kb}),
			Closes:                 closeSet(ids, cves, &count),
			RequiresReboot:         reboot,
			RequiresServiceRestart: []string{},
			Availability:           findings.AvailabilityUnknown,
			CommandHint:            "",
			Notes: []string{
				fmt.Sprintf(".NET Framework update: installing %s (file version %s) or any later .NET Framework update closes all %d findings", kb, strings.Join(parts, " and "), count),
			},
		})
	}
	return out
}

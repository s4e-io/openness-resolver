package msrc

import (
	"regexp"
	"strings"

	"github.com/s4e-io/openness-resolver/internal/rules"
	"github.com/s4e-io/openness-resolver/internal/version/netfx"
)

// .NET Framework products.
//
// MSRC lists .NET Framework fixes per product "Microsoft .NET Framework
// <spec> on <OS>", for example "Microsoft .NET Framework 3.5 AND 4.8 on
// Windows Server 2022", with a FixedBuild that names the file version of each
// framework line the update ships: "2.0.50727.9192 AND 4.8.4813.0". Each
// line becomes its own rule:
//
//   - PackageName NetFx4Package or NetFx35Package (the line),
//   - Release the OS product key, taken from the OS product of the same name
//     in the document, so the rules live next to that OS's build rules,
//   - SourcePackage "netfx-" + the spec tokens ("netfx-3.5-4.8",
//     "netfx-3.5-4.6.2-4.7-4.7.1-4.7.2"); the 4.x tokens are the installed
//     4.x products the rule is for (see NetFxFamilies).
const (
	NetFx4Package  = "netfx4"
	NetFx35Package = "netfx35"
)

var netfxProductRe = regexp.MustCompile(`^Microsoft \.NET Framework (.+?) on (Windows .+)$`)

// netfxPartSep separates FixedBuild parts: " AND " since October 2026, "&"
// before.
var netfxPartSep = regexp.MustCompile(`\s*(?:\bAND\b|&)\s*`)

type netfxProduct struct {
	ID     string
	Key    string // OS product key
	Source string // netfx-<spec tokens>
	Name   string
}

// osNameKey normalizes an OS product name for matching the "on <OS>" part
// of a .NET product: "Windows 10 Version 1607 for x64-based Systems" and
// "Windows 10 version 1607" both become "windows 10 version 1607".
func osNameKey(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, " (server core installation)")
	if i := strings.Index(n, " for "); i > 0 && strings.HasSuffix(n, "systems") {
		n = n[:i]
	}
	return strings.Join(strings.Fields(n), " ")
}

// netfxSource builds the SourcePackage from a spec such as "3.5 AND 4.6.2/4.7".
func netfxSource(spec string) (string, bool) {
	var tokens []string
	for _, part := range strings.Split(spec, " AND ") {
		for _, t := range strings.Split(strings.TrimSpace(part), "/") {
			t = strings.TrimSpace(t)
			if t == "" || strings.ContainsAny(t, " -") {
				return "", false
			}
			tokens = append(tokens, t)
		}
	}
	if len(tokens) == 0 {
		return "", false
	}
	return "netfx-" + strings.Join(tokens, "-"), true
}

// NetFxFamilies returns the 4.x products named in a rule SourcePackage
// ("netfx-3.5-4.8" -> ["4.8"]). A product without 4.x tokens returns nil.
func NetFxFamilies(source string) []string {
	if !strings.HasPrefix(source, "netfx-") {
		return nil
	}
	var out []string
	for _, t := range strings.Split(strings.TrimPrefix(source, "netfx-"), "-") {
		if strings.HasPrefix(t, "4.") {
			out = append(out, t)
		}
	}
	return out
}

// netfxProducts finds the .NET Framework products whose OS is one of the
// Windows OS products of the document. osByName maps osNameKey -> key.
func netfxProducts(names map[string]string, osByName map[string]string, skipped map[string]int) map[string]netfxProduct {
	out := map[string]netfxProduct{}
	for pid, name := range names {
		m := netfxProductRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		key, ok := osByName[osNameKey(m[2])]
		if !ok {
			skipped["netfx_unknown_os"]++
			continue
		}
		src, ok := netfxSource(m[1])
		if !ok {
			skipped["netfx_bad_spec"]++
			continue
		}
		out[pid] = netfxProduct{ID: pid, Key: key, Source: src, Name: name}
	}
	return out
}

// netfxFixedParts splits "2.0.50727.9192 AND 4.8.4813.0" (or "... & ...") into package name
// -> fixed version. ok is false when any part is not a framework version.
//
// Some months add a third part for the 3.0 components that ship with 3.5
// ("2.0.50727.9188 AND 3.0.30729.9171 AND 4.8.4811.0"). Those files are
// updated together with the 2.0.50727 ones, so the 2.0.50727 part decides
// the 3.5 line and the 3.0 part is not a rule of its own.
func netfxFixedParts(fixedBuild string) (map[string]string, bool) {
	out := map[string]string{}
	for _, part := range netfxPartSep.Split(strings.TrimSpace(fixedBuild), -1) {
		v, err := netfx.Parse(part)
		if err != nil {
			return nil, false
		}
		switch {
		case netfx.Line(v) == "3.5":
			out[NetFx35Package] = part
		case netfx.Line(v) == "4":
			out[NetFx4Package] = part
		case v[0] == 3 && v[1] == 0 && v[2] == 30729:
			// 3.0 components of the 3.5 line, see above.
		default:
			return nil, false
		}
	}
	return out, len(out) > 0
}

// netfxRules turns one vendor fix remediation into rules for the .NET
// Framework products it names.
func netfxRules(base rules.PackageVulnerabilityRule, kb string, products []netfxProduct, fixedBuild string, severity map[string]string, skipped map[string]int) []rules.PackageVulnerabilityRule {
	if strings.TrimSpace(fixedBuild) == "" {
		skipped["netfx_no_fixed_build"] += len(products)
		return nil
	}
	parts, ok := netfxFixedParts(fixedBuild)
	if !ok {
		skipped["netfx_bad_fixed_build"] += len(products)
		return nil
	}
	var out []rules.PackageVulnerabilityRule
	for _, p := range products {
		for _, pkg := range []string{NetFx35Package, NetFx4Package} {
			fixed, ok := parts[pkg]
			if !ok {
				continue
			}
			r := base
			r.RuleID = "msrc:" + base.CVEID + ":" + p.ID + ":KB" + kb + ":" + pkg
			r.Ecosystem = netfx.Ecosystem
			r.Comparator = netfx.Ecosystem
			r.Release = p.Key
			r.Architecture = ""
			r.PackageName = pkg
			r.SourcePackage = p.Source
			r.FixedVersion = fixed
			r.Urgency = severity[p.ID]
			r.VendorNotes = base.VendorNotes + " (" + strings.TrimPrefix(p.Name, "Microsoft ") + ")"
			out = append(out, r)
		}
	}
	return out
}

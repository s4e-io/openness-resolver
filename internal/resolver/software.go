package resolver

import (
	"fmt"
	"sort"
	"strings"

	"github.com/s4e-io/openness-resolver/internal/appvuln"
	"github.com/s4e-io/openness-resolver/internal/evidence"
	"github.com/s4e-io/openness-resolver/internal/findings"
	"github.com/s4e-io/openness-resolver/internal/pkgs"
)

// Software resolution statuses. An instance a software entry of the application mapper
// knows is compared with the NVD ranges and Openness advisories of its product
// (appvuln/software.go); the others are passed through with an explicit reason instead of
// a verdict. An instance whose files belong to a distribution package that the
// distribution advisories already judged is not compared again.
const (
	// SoftwareCoveredByPackage: the instance is the content of a distribution
	// package, and that package was evaluated. It is not an unknown.
	SoftwareCoveredByPackage  = "covered_by_package"
	SoftwareNoRules           = "no_rules_for_product"
	SoftwareVersionUnreadable = "version_unreadable"
	SoftwareCatalogUnverified = "catalog_entry_unverified"
	// SoftwareEvaluated: a software entry matched and the version was compared; the
	// findings carry the result (none means no known CVE affects that version).
	SoftwareEvaluated = "evaluated"
	// SoftwareUpdateLevelUnknown: only the base release was read (collector gap
	// update_level_unknown); the CVEs of that release line are potentially_vulnerable.
	SoftwareUpdateLevelUnknown = "update_level_unknown"
	// SoftwareUnsupportedRelease: the release line is older than every line some CVEs
	// name, for a vendor that lists only supported releases; those CVEs are
	// potentially_vulnerable.
	SoftwareUnsupportedRelease = "unsupported_release"
	// SoftwareCoveredByDatabaseHome: an Oracle Grid Infrastructure home on a host that also
	// has a database home of the product; the database home carries the verdict.
	SoftwareCoveredByDatabaseHome = "covered_by_database_home"
	// SoftwareCoveredByApplication: the same product and version was already judged as a
	// Windows application (Add/Remove Programs).
	SoftwareCoveredByApplication = "covered_by_application"
	// SoftwarePackageNotEvaluated: Linux evidence without owner facts (collector schema
	// before 1.7.0): a distribution build may carry backported fixes, so the upstream
	// version is not compared.
	SoftwarePackageNotEvaluated = "package_not_evaluated"
	// SoftwarePossiblyBackported: the files belong to a package no distribution rule
	// judged (a distribution package of a host whose packages were not evaluated, or a
	// package of unknown origin); its build may carry backported fixes, so the findings of
	// the upstream comparison are potentially_vulnerable.
	SoftwarePossiblyBackported = "possibly_backported"
)

// ownerMode is what the owner facts allow.
type ownerMode int

const (
	ownerSkip     ownerMode = iota // do not compare (no owner facts on Linux)
	ownerCovered                   // the owning package was judged
	ownerCompare                   // compare the upstream version
	ownerPossible                  // compare, findings are potentially_vulnerable
)

// RoleGridInfrastructure is the collector role of an Oracle Grid Infrastructure home.
const RoleGridInfrastructure = "grid_infrastructure"

// judgedSoftware are the statuses that are not unknowns: a verdict exists, here or
// elsewhere in the output.
var judgedSoftware = map[string]bool{
	SoftwareCoveredByPackage: true, SoftwareEvaluated: true, SoftwareUnsupportedRelease: true,
	SoftwareCoveredByDatabaseHome: true, SoftwareCoveredByApplication: true,
}

// SoftwareInstanceResult is one collector software_instance carried into the
// output with the resolver's stance on it.
type SoftwareInstanceResult struct {
	EntityID        string               `json:"entity_id"`
	EvidenceID      string               `json:"evidence_id"`
	ProductKey      string               `json:"product_key"`
	Vendor          string               `json:"vendor"`
	Product         string               `json:"product"`
	CPEPrefix       string               `json:"cpe_prefix,omitempty"`
	Scope           string               `json:"scope"`
	InstallPath     string               `json:"install_path,omitempty"`
	Version         string               `json:"version,omitempty"`
	VersionSource   *evidence.VersionHit `json:"version_source,omitempty"`
	Gap             string               `json:"gap,omitempty"`
	Role            string               `json:"role,omitempty"`
	PatchIDs        []string             `json:"patch_ids"`
	Running         bool                 `json:"running"`
	Ports           []int                `json:"ports"`
	Confidence      string               `json:"confidence"`
	CatalogVerified bool                 `json:"catalog_verified"`
	// OwnerPackage is the package owning the instance's files and
	// OwnerPackageStatus what the collector found (owned | not_owned |
	// not_checked); both omitted on evidence older than schema 1.7.0.
	OwnerPackage       *evidence.OwnerPackage `json:"owner_package,omitempty"`
	OwnerPackageStatus string                 `json:"owner_package_status,omitempty"`
	// CatalogEntry is the application mapper's software entry that matched, and CVEs how
	// many findings (vulnerable or potentially_vulnerable) the instance got.
	CatalogEntry string             `json:"catalog_entry,omitempty"`
	CVEs         int                `json:"cves"`
	Resolution   SoftwareResolution `json:"resolution"`

	evaluable    bool // the version may be compared with upstream ranges
	possible     bool // findings of the comparison are potentially_vulnerable (ownerPossible)
	ownerBlocked bool // readable, but package ownership keeps it from being compared
}

// SoftwareResolution says what the resolver did with the instance.
type SoftwareResolution struct {
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
}

// Unknown is one thing the resolver could not judge. The list exists so a
// consumer never has to infer "not evaluated" from missing findings.
type Unknown struct {
	Kind      string `json:"kind"`    // platform | rule_coverage | finding | software | comparator
	Subject   string `json:"subject"` // release, package, product, finding id
	Reason    string `json:"reason"`
	FindingID string `json:"finding_id,omitempty"`
	EntityID  string `json:"entity_id,omitempty"`
}

// buildSoftwareInventory passes collector software instances through with a
// resolution status. Order is deterministic (product_key, install_path).
// hostEvaluated says whether the host packages were compared with
// distribution rules; only then can an owning package cover an instance.
// judged names the host packages that have findings from those rules.
func buildSoftwareInventory(recs []evidence.TypedRecord[evidence.SoftwareInstanceValue], idx *pkgs.Index, distributionID string, hostEvaluated bool, judged map[string]bool) []SoftwareInstanceResult {
	out := make([]SoftwareInstanceResult, 0, len(recs))
	for _, r := range recs {
		v := r.Value
		res := SoftwareInstanceResult{
			EntityID:        v.EntityID,
			EvidenceID:      r.EvidenceID,
			ProductKey:      v.ProductKey,
			Vendor:          v.Vendor,
			Product:         v.Product,
			CPEPrefix:       v.CPEPrefix,
			Scope:           v.Scope,
			InstallPath:     v.InstallPath,
			Version:         v.Version,
			VersionSource:   v.VersionSource,
			Gap:             v.Gap,
			Role:            v.Role,
			PatchIDs:        nonNilStrings(v.PatchIDs),
			Running:         v.Running,
			Ports:           nonNilInts(v.Signals.Ports),
			Confidence:      v.Confidence,
			CatalogVerified: v.CatalogVerified,
			Resolution:      SoftwareResolution{Status: SoftwareNoRules, Reasons: []string{}},

			OwnerPackage:       v.OwnerPackage,
			OwnerPackageStatus: v.OwnerPackageStatus,
		}
		reason, mode := ownerStance(v, idx, distributionID, hostEvaluated, judged)
		if mode == ownerCovered {
			res.Resolution = SoftwareResolution{Status: SoftwareCoveredByPackage, Reasons: []string{reason}}
			out = append(out, res)
			continue
		} else if reason != "" {
			res.Resolution.Reasons = append(res.Resolution.Reasons, reason)
		}
		switch {
		case v.Version == "" || v.Gap != "" && v.Gap != appvuln.GapUpdateLevelUnknown:
			res.Resolution.Status = SoftwareVersionUnreadable
			res.Resolution.Reasons = append(res.Resolution.Reasons, "collector read no version for this install")
		case mode == ownerSkip:
			res.ownerBlocked = true
		default:
			res.evaluable, res.possible = true, mode == ownerPossible
		}
		if !v.CatalogVerified {
			res.Resolution.Reasons = append(res.Resolution.Reasons, SoftwareCatalogUnverified)
		}
		out = append(out, res)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ProductKey != out[j].ProductKey {
			return out[i].ProductKey < out[j].ProductKey
		}
		return out[i].InstallPath < out[j].InstallPath
	})
	return out
}

// resolveSoftware builds the software inventory and compares every instance the
// application mapper has a software entry for: its findings and update cards join the
// host's. Rules that keep one CVE from being reported twice for one host:
//
//   - an instance owned by an evaluated distribution package is covered by that package;
//   - an Oracle Grid Infrastructure home (role grid_infrastructure) is not compared when
//     the host has a database home of the same product: the database home carries the
//     database-server CVEs;
//   - instances of the same entry and version share one set of findings;
//   - on Windows, a product and version already matched as an application is left to it.
func (e *Engine) resolveSoftware(res *RunResult, recs []evidence.TypedRecord[evidence.SoftwareInstanceValue], idx *pkgs.Index, hostEvaluated bool) {
	judged := map[string]bool{}
	if hostEvaluated {
		for _, f := range res.Findings {
			if f.Scope == pkgs.ScopeHost && f.BinaryPackage != "" {
				judged[f.BinaryPackage] = true
			}
		}
	}
	res.SoftwareInventory = buildSoftwareInventory(recs, idx, res.Platform.DistributionID, hostEvaluated, judged)
	dbHome := map[string]bool{}
	for _, s := range res.SoftwareInventory {
		if s.Role != RoleGridInfrastructure {
			dbHome[s.ProductKey] = true
		}
	}
	appSeen := map[string]bool{} // "cpe|version" of the matched Windows applications
	for _, a := range res.Applications {
		if a.Status == appvuln.AppMatched {
			for _, c := range a.CPE {
				appSeen[c+"|"+a.MatchedVersion] = true
			}
		}
	}
	done := map[string]string{} // "entry|version|gap" -> entity id of the instance that reported it
	matched := false
	for i := range res.SoftwareInventory {
		s := &res.SoftwareInventory[i]
		if s.ownerBlocked && e.Apps != nil {
			if r := e.Apps.EvaluateSoftware(appvuln.SoftwareInstance{ProductKey: s.ProductKey, CPEPrefix: s.CPEPrefix,
				Vendor: s.Vendor, Product: s.Product}, e.AppOptions); r.Product != nil {
				s.CatalogEntry = r.Product.ID
				s.Resolution.Status = SoftwarePackageNotEvaluated
			}
		}
		if !s.evaluable {
			continue
		}
		if e.Apps == nil {
			s.Resolution.Reasons = append(s.Resolution.Reasons, "no application mapper was loaded")
			continue
		}
		if s.Role == RoleGridInfrastructure && dbHome[s.ProductKey] {
			s.Resolution.Status = SoftwareCoveredByDatabaseHome
			s.Resolution.Reasons = append(s.Resolution.Reasons, "Grid Infrastructure home; the database home of this host carries the database CVEs")
			continue
		}
		r := e.Apps.EvaluateSoftware(appvuln.SoftwareInstance{ProductKey: s.ProductKey, CPEPrefix: s.CPEPrefix,
			Vendor: s.Vendor, Product: s.Product, Version: s.Version, Gap: s.Gap}, e.AppOptions)
		p := r.Product
		if p == nil {
			if r.Skipped != nil {
				s.Resolution.Status = SoftwareCatalogUnverified
				s.Resolution.Reasons = append(s.Resolution.Reasons, fmt.Sprintf("only the unreviewed software entry %s matches; --app-unverified uses it", r.Skipped.ID))
			} else {
				s.Resolution.Reasons = append(s.Resolution.Reasons, "the application mapper has no software entry for "+s.ProductKey)
			}
			continue
		}
		matched = true
		s.CatalogEntry = p.ID
		if r.Version == "" {
			s.Resolution.Status = SoftwareVersionUnreadable
			s.Resolution.Reasons = append(s.Resolution.Reasons, "the version "+s.Version+" does not fit the entry's version rule")
			continue
		}
		covered := false
		for _, c := range p.CPE {
			covered = covered || appSeen[c+"|"+r.Version]
		}
		if covered {
			s.Resolution.Status = SoftwareCoveredByApplication
			s.Resolution.Reasons = append(s.Resolution.Reasons, p.Name+" "+r.Version+" is already judged as an installed application")
			continue
		}
		if s.possible {
			r = possiblyBackported(r)
		}
		s.CVEs = len(r.Findings)
		s.Resolution.Status = SoftwareEvaluated
		switch {
		case s.possible:
			s.Resolution.Status = SoftwarePossiblyBackported
			s.Resolution.Reasons = append(s.Resolution.Reasons, "the owning package's build may carry backported fixes; the findings of the upstream comparison are potentially_vulnerable")
		case r.UpdateLevelUnknown:
			s.Resolution.Status = SoftwareUpdateLevelUnknown
			s.Resolution.Reasons = append(s.Resolution.Reasons, fmt.Sprintf("only the base release %s was read; %d CVEs of that release line are potentially_vulnerable", r.Version, r.Possible))
		case r.OlderLine:
			s.Resolution.Status = SoftwareUnsupportedRelease
			s.Resolution.Reasons = append(s.Resolution.Reasons, fmt.Sprintf("release %s is older than every release line some CVEs name; %d CVEs are potentially_vulnerable; upgrade to a supported release", r.Version, r.Possible))
		}
		s.Resolution.Reasons = append(s.Resolution.Reasons, fmt.Sprintf("compared with %d CVE records of %s: %d vulnerable, %d potentially_vulnerable",
			r.Rules, p.ID, len(r.Findings)-r.Possible, r.Possible))
		key := p.ID + "|" + r.Version + "|" + s.Gap
		if first, ok := done[key]; ok {
			s.Resolution.Reasons = append(s.Resolution.Reasons, "same product and version as "+first+"; its findings are listed once")
			continue
		}
		done[key] = s.EntityID
		e.addSoftwareFindings(res, s, r)
	}
	if !matched || res.Platform.DistributionID == "windows" {
		return // a Windows host lists the mapper sources with its applications
	}
	res.ApplicationMapper = e.Apps.Version
	if e.AppSource != nil {
		res.RuleCoverage.Sources = append(res.RuleCoverage.Sources, *e.AppSource)
	}
	if e.AdvisorySource != nil {
		res.RuleCoverage.Sources = append(res.RuleCoverage.Sources, *e.AdvisorySource)
	}
}

// possiblyBackported turns the findings of an instance whose package may carry backported
// fixes into potentially_vulnerable ones, without an update card.
func possiblyBackported(r appvuln.SoftwareResult) appvuln.SoftwareResult {
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.State == findings.StateVulnerable {
			f.State, f.FixedVersion = findings.StatePotentiallyVulnerable, ""
			f.Reasons = append(f.Reasons, "the files belong to a package whose build may carry backported fixes: the upstream version alone does not prove it affected")
		}
	}
	r.Possible, r.Remediations = len(r.Findings), nil
	return r
}

// addSoftwareFindings adds one instance's findings and update card to the host's.
func (e *Engine) addSoftwareFindings(res *RunResult, s *SoftwareInstanceResult, r appvuln.SoftwareResult) {
	arch := res.Platform.Architecture
	for _, f := range r.Findings {
		out := mapperFinding(f, res.AssetID, pkgs.ScopeHost, res.Platform.DistributionID, arch)
		if s.EvidenceID != "" {
			out.EvidenceIDs = []string{s.EvidenceID}
		}
		if s.InstallPath != "" {
			out.Reasons = append(out.Reasons, "installed at "+s.InstallPath)
		}
		res.Findings = append(res.Findings, out)
	}
	for _, c := range r.Remediations {
		n := len(c.FindingIDs)
		res.RemediationGroups = append(res.RemediationGroups, findings.RemediationGroup{
			GroupID: remediationGroupID(res.AssetID, pkgs.ScopeHost, findings.ActionUpdateApplication, c.GroupID),
			Scope:   pkgs.ScopeHost,
			Action:  findings.ActionUpdateApplication,
			Targets: []findings.RemediationTarget{{
				Name: c.ProductName, Architecture: arch, InstalledVersion: c.InstalledVersion,
				TargetVersion: c.FixedVersion, Kind: findings.TargetKindApplication,
			}},
			SourcePackage:          c.SourcePackage,
			AdvisoryIDs:            []string{},
			Closes:                 closeSet(c.FindingIDs, c.CVEIDs, &n),
			RequiresServiceRestart: []string{},
			Availability:           findings.AvailabilityAvailable,
			CommandHint:            c.CommandHint,
		})
	}
}

// ownerStance reads the owner facts of an instance and says what they allow,
// with a reason when there is one to state:
//
//   - no package owns the files, or the collector could not ask (Windows, no
//     package database): compare the upstream version;
//   - a distribution package owns them and the host packages were evaluated, or
//     any package owns them that the distribution rules judged (it has
//     findings): covered, its CVEs are the package's;
//   - a third-party package no rule judged owns them: compare;
//   - a distribution package of a host whose packages were not evaluated, a
//     package of unknown origin or one missing from the inventory: compare,
//     but the build may carry backported fixes (ownerPossible);
//   - no owner facts (collector schema before 1.7.0): compare on Windows, where
//     distributions do not repackage software; skip on Linux.
func ownerStance(v evidence.SoftwareInstanceValue, idx *pkgs.Index, distributionID string, hostEvaluated bool, judged map[string]bool) (string, ownerMode) {
	switch v.OwnerPackageStatus {
	case "not_owned":
		return "no installed package owns this install", ownerCompare
	case "not_checked":
		return "", ownerCompare
	case "owned":
	default:
		if strings.EqualFold(distributionID, "windows") {
			return "", ownerCompare
		}
		return "the collector did not report which package owns this install", ownerSkip
	}
	o := v.OwnerPackage
	if o == nil || o.Name == "" {
		return "", ownerPossible
	}
	var p *pkgs.InstalledPackage
	if idx != nil {
		if p = idx.ByEntityID[o.EntityID]; p == nil {
			p = idx.LookupHost(o.Name)
		}
	}
	if p == nil {
		return "owned by package " + o.Name + ", which is not in the package inventory", ownerPossible
	}
	prov := p.Provenance(distributionID)
	switch {
	case prov == pkgs.ProvenanceVendor && hostEvaluated:
		return "installed by distribution package " + p.Name + " " + p.RawVersion + ", which the distribution advisories cover", ownerCovered
	case judged[p.Name]:
		return "installed by package " + p.Name + " " + p.RawVersion + ", which the distribution advisories judged", ownerCovered
	case prov == pkgs.ProvenanceVendor:
		return "owned by distribution package " + p.Name + ", but the host packages were not evaluated", ownerPossible
	case prov == pkgs.ProvenanceThirdParty:
		return "owned by third-party package " + p.Name + " (origin " + p.OriginName() + ")", ownerCompare
	}
	return "owned by package " + p.Name + ", whose origin could not be established", ownerPossible
}

// buildUnknowns collects everything that was seen but not judged.
func buildUnknowns(res *RunResult) []Unknown {
	var out []Unknown
	if res.PlatformSupport != "supported" {
		out = append(out, Unknown{Kind: "platform", Subject: res.Platform.DistributionID + " " + res.Platform.DistributionVersion, Reason: res.SupportReason})
	}
	if res.RuleCoverage.State == CoverageMissing {
		out = append(out, Unknown{Kind: "rule_coverage", Subject: res.RuleCoverage.AssetRelease, Reason: res.RuleCoverage.Reason})
	}
	for _, g := range res.RuleCoverage.Gaps {
		reason := g.Kind
		if g.Kind == GapContainerNotCovered {
			reason += ": " + g.Detail
		}
		out = append(out, Unknown{Kind: "rule_coverage", Subject: g.Release, Reason: reason})
	}
	for _, f := range res.Findings {
		switch f.State {
		case findings.StateUnknown, findings.StateConflictingEvidence, findings.StatePotentiallyVulnerable:
			subject := f.BinaryPackage
			if f.CVEID != "" {
				subject += " " + f.CVEID
			}
			out = append(out, Unknown{Kind: "finding", Subject: subject, Reason: f.State, FindingID: f.FindingID})
		}
	}
	out = append(out, thirdPartyUnknowns(res.PackageOrigins)...)
	for _, s := range res.SoftwareInventory {
		if judgedSoftware[s.Resolution.Status] {
			continue
		}
		out = append(out, Unknown{Kind: "software", Subject: s.ProductKey + " " + s.Version, Reason: s.Resolution.Status, EntityID: s.EntityID})
	}
	if res.Metrics.ComparatorErrors > 0 {
		out = append(out, Unknown{Kind: "comparator", Subject: "version comparison", Reason: "comparator errors occurred; see findings with state unknown"})
	}
	if out == nil {
		out = []Unknown{}
	}
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilInts(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

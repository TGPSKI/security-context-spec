// Copyright 2026 Tyler Pate (TGPSKI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const version = "1.0.0"

// --- Top-level document ---

type SecurityContext struct {
	Metadata           *Metadata           `yaml:"metadata"`
	SecurityProperties *SecurityProperties `yaml:"security_properties"`
	Prerequisites      []Prerequisite      `yaml:"prerequisites"`
	Relationships      []Relationship      `yaml:"relationships"`
	Dependencies       *Dependencies       `yaml:"dependencies"`
	AcceptedRisks      []AcceptedRisk      `yaml:"accepted_risks"`
	ScanningDirectives *ScanningDirectives `yaml:"scanning_directives"`
}

// --- Section structs ---

type Metadata struct {
	SchemaVersion      string `yaml:"schema_version"`
	Repo               string `yaml:"repo"`
	Status             string `yaml:"status"`
	ServiceTier        string `yaml:"service_tier"`
	DataClassification string `yaml:"data_classification"`
	Owner              *Owner `yaml:"owner"`
	LastReviewed       string `yaml:"last_reviewed"`
	Scope              *Scope `yaml:"scope"`
}

type Owner struct {
	Team string `yaml:"team"`
}

type Scope struct {
	OutOfScope []OutOfScope `yaml:"out_of_scope"`
	ForkedFrom []ForkedFrom `yaml:"forked_from"`
}

type OutOfScope struct {
	Path      string `yaml:"path"`
	Owner     string `yaml:"owner"`
	Rationale string `yaml:"rationale"`
}

type ForkedFrom struct {
	Repo         string `yaml:"repo"`
	SyncStrategy string `yaml:"sync_strategy"`
}

type SecurityProperties struct {
	Exposure        string `yaml:"exposure"`
	Platform        string `yaml:"platform"`
	Ephemeral       *bool  `yaml:"ephemeral"`
	RunsAsRoot      *bool  `yaml:"runs_as_root"`
	Privileged      *bool  `yaml:"privileged"`
	ReadOnlyRoot    *bool  `yaml:"read_only_root"`
	HasWAF          *bool  `yaml:"has_waf"`
	NetworkIsolated *bool  `yaml:"network_isolated"`
}

type Prerequisite struct {
	Action   string      `yaml:"action"`
	Requires interface{} `yaml:"requires"`
	Grants   string      `yaml:"grants"`
}

type Relationship struct {
	Repo          string `yaml:"repo"`
	Type          string `yaml:"type"`
	AccessGrants  string `yaml:"access_grants"`
	TrustBoundary string `yaml:"trust_boundary"`
	Description   string `yaml:"description"`
}

type Dependencies struct {
	KnownUnreachable []KnownUnreachable `yaml:"known_unreachable"`
	BaseImages       []BaseImage        `yaml:"base_images"`
}

type KnownUnreachable struct {
	Package          string `yaml:"package"`
	CVE              string `yaml:"cve"`
	Rationale        string `yaml:"rationale"`
	VEXJustification string `yaml:"vex_justification"`
}

type BaseImage struct {
	Image   string `yaml:"image"`
	Pinned  *bool  `yaml:"pinned"`
	EOL     *bool  `yaml:"eol"`
	Context string `yaml:"context"`
}

type AcceptedRisk struct {
	ID               string   `yaml:"id"`
	CWE              []string `yaml:"cwe"`
	FindingPattern   string   `yaml:"finding_pattern"`
	Rationale        string   `yaml:"rationale"`
	Mitigations      []string `yaml:"mitigations"`
	ReviewedBy       string   `yaml:"reviewed_by"`
	ReviewedDate     string   `yaml:"reviewed_date"`
	Expires          string   `yaml:"expires"`
	VEXStatus        string   `yaml:"vex_status"`
	VEXJustification string   `yaml:"vex_justification"`
	VEXDocument      string   `yaml:"vex_document"`
}

type ScanningDirectives struct {
	Suppress                   []Suppress             `yaml:"suppress"`
	PriorityAreas              []PriorityArea         `yaml:"priority_areas"`
	KnownFalsePositivePatterns []FalsePositivePattern `yaml:"known_false_positive_patterns"`
	ExcludeRepos               []ExcludeRepo          `yaml:"exclude_repos"`
}

type Suppress struct {
	CWE       []string `yaml:"cwe"`
	Paths     []string `yaml:"paths"`
	Rationale string   `yaml:"rationale"`
}

type PriorityArea struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

type FalsePositivePattern struct {
	Pattern string   `yaml:"pattern"`
	Paths   []string `yaml:"paths"`
	Context string   `yaml:"context"`
}

type ExcludeRepo struct {
	Repo      string `yaml:"repo"`
	Rationale string `yaml:"rationale"`
}

// --- Enum sets ---

var (
	statusEnum             = set("production", "staging", "dev-only", "deprecated", "archived", "experimental", "demo")
	serviceTierEnum        = set("critical", "standard", "best-effort", "internal-tooling")
	dataClassificationEnum = set("operational", "dev-data", "test-fixtures", "demo", "reference-only")
	syncStrategyEnum       = set("periodic", "on-demand", "frozen")
	exposureEnum           = set("public", "internal", "air-gapped")
	platformEnum           = set("openshift", "kubernetes", "ecs", "lambda", "bare-metal", "ci-only", "not-deployed")
	relationshipTypeEnum   = set("data-source", "deploys-to", "depends-on", "forks", "configures", "upstream")
	trustBoundaryEnum      = set("same-team", "cross-team", "cross-org", "external")
	vexJustificationEnum   = set("component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist")
	vexStatusEnum          = set("not_affected", "affected", "fixed", "under_investigation")

	cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	cwePattern = regexp.MustCompile(`^CWE-\d+$`)
)

func set(vals ...string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}

// --- Validation errors ---

type ValidationError struct {
	Path    string
	Message string
}

func (e ValidationError) String() string {
	return fmt.Sprintf("  %s: %s", e.Path, e.Message)
}

// --- Main ---

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "security-context-validate v%s\n\n", version)
		fmt.Fprintf(os.Stderr, "Usage: security-context-validate <file.yaml>\n")
		fmt.Fprintf(os.Stderr, "\nValidates a .security-context.yaml file against the Security Context Spec v1.0.\n")
		fmt.Fprintf(os.Stderr, "Validation is built into the binary — no external schema file required.\n")
		os.Exit(1)
	}

	yamlPath := os.Args[1]
	errs := validateFile(yamlPath)
	if len(errs) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: %s — %d error(s):\n", yamlPath, len(errs))
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, e)
		}
		os.Exit(1)
	}

	fmt.Printf("OK: %s is valid\n", yamlPath)
}

var knownTopLevelKeys = set("metadata", "security_properties", "prerequisites", "relationships", "dependencies", "accepted_risks", "scanning_directives")

var knownSectionKeys = map[string]map[string]bool{
	"metadata":            set("schema_version", "repo", "status", "service_tier", "data_classification", "owner", "last_reviewed", "scope"),
	"security_properties": set("exposure", "platform", "ephemeral", "runs_as_root", "privileged", "read_only_root", "has_waf", "network_isolated"),
	"owner":               set("team"),
	"scope":               set("out_of_scope", "forked_from"),
	"out_of_scope_item":   set("path", "owner", "rationale"),
	"forked_from_item":    set("repo", "sync_strategy"),
	"prerequisite":        set("action", "requires", "grants"),
	"relationship":        set("repo", "type", "access_grants", "trust_boundary", "description"),
	"dependencies":        set("known_unreachable", "base_images"),
	"known_unreachable":   set("package", "cve", "rationale", "vex_justification"),
	"base_image":          set("image", "pinned", "eol", "context"),
	"accepted_risk":       set("id", "cwe", "finding_pattern", "rationale", "mitigations", "reviewed_by", "reviewed_date", "expires", "vex_status", "vex_justification", "vex_document"),
	"scanning_directives": set("suppress", "priority_areas", "known_false_positive_patterns", "exclude_repos"),
	"suppress":            set("cwe", "paths", "rationale"),
	"priority_area":       set("path", "reason"),
	"false_positive":      set("pattern", "paths", "context"),
	"exclude_repo":        set("repo", "rationale"),
}

func checkUnknownKeys(path string, raw map[string]interface{}, allowed map[string]bool) []ValidationError {
	var errs []ValidationError
	for k := range raw {
		if !allowed[k] {
			errs = append(errs, ValidationError{path + "." + k, "unknown field"})
		}
	}
	return errs
}

func checkUnknownInList(path string, rawList []interface{}, schemaKey string) []ValidationError {
	var errs []ValidationError
	allowed := knownSectionKeys[schemaKey]
	if allowed == nil {
		return nil
	}
	for i, item := range rawList {
		if m, ok := item.(map[string]interface{}); ok {
			errs = append(errs, checkUnknownKeys(fmt.Sprintf("%s[%d]", path, i), m, allowed)...)
		}
	}
	return errs
}

func validateFile(path string) []ValidationError {
	data, err := os.ReadFile(path)
	if err != nil {
		return []ValidationError{{Path: path, Message: fmt.Sprintf("cannot read file: %v", err)}}
	}

	var doc SecurityContext
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return []ValidationError{{Path: "(root)", Message: fmt.Sprintf("invalid YAML: %v", err)}}
	}

	var errs []ValidationError

	// Check for unknown fields via raw map
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err == nil {
		for k := range raw {
			if !knownTopLevelKeys[k] {
				// Unknown top-level keys are intentionally allowed (extensibility)
			}
		}
		if m, ok := raw["metadata"].(map[string]interface{}); ok {
			errs = append(errs, checkUnknownKeys("metadata", m, knownSectionKeys["metadata"])...)
			if owner, ok := m["owner"].(map[string]interface{}); ok {
				errs = append(errs, checkUnknownKeys("metadata.owner", owner, knownSectionKeys["owner"])...)
			}
			if scope, ok := m["scope"].(map[string]interface{}); ok {
				errs = append(errs, checkUnknownKeys("metadata.scope", scope, knownSectionKeys["scope"])...)
				if oos, ok := scope["out_of_scope"].([]interface{}); ok {
					errs = append(errs, checkUnknownInList("metadata.scope.out_of_scope", oos, "out_of_scope_item")...)
				}
				if ff, ok := scope["forked_from"].([]interface{}); ok {
					errs = append(errs, checkUnknownInList("metadata.scope.forked_from", ff, "forked_from_item")...)
				}
			}
		}
		if m, ok := raw["security_properties"].(map[string]interface{}); ok {
			errs = append(errs, checkUnknownKeys("security_properties", m, knownSectionKeys["security_properties"])...)
		}
		if list, ok := raw["prerequisites"].([]interface{}); ok {
			errs = append(errs, checkUnknownInList("prerequisites", list, "prerequisite")...)
		}
		if list, ok := raw["relationships"].([]interface{}); ok {
			errs = append(errs, checkUnknownInList("relationships", list, "relationship")...)
		}
		if m, ok := raw["dependencies"].(map[string]interface{}); ok {
			errs = append(errs, checkUnknownKeys("dependencies", m, knownSectionKeys["dependencies"])...)
			if list, ok := m["known_unreachable"].([]interface{}); ok {
				errs = append(errs, checkUnknownInList("dependencies.known_unreachable", list, "known_unreachable")...)
			}
			if list, ok := m["base_images"].([]interface{}); ok {
				errs = append(errs, checkUnknownInList("dependencies.base_images", list, "base_image")...)
			}
		}
		if list, ok := raw["accepted_risks"].([]interface{}); ok {
			errs = append(errs, checkUnknownInList("accepted_risks", list, "accepted_risk")...)
		}
		if m, ok := raw["scanning_directives"].(map[string]interface{}); ok {
			errs = append(errs, checkUnknownKeys("scanning_directives", m, knownSectionKeys["scanning_directives"])...)
			if list, ok := m["suppress"].([]interface{}); ok {
				errs = append(errs, checkUnknownInList("scanning_directives.suppress", list, "suppress")...)
			}
			if list, ok := m["priority_areas"].([]interface{}); ok {
				errs = append(errs, checkUnknownInList("scanning_directives.priority_areas", list, "priority_area")...)
			}
			if list, ok := m["known_false_positive_patterns"].([]interface{}); ok {
				errs = append(errs, checkUnknownInList("scanning_directives.known_false_positive_patterns", list, "false_positive")...)
			}
			if list, ok := m["exclude_repos"].([]interface{}); ok {
				errs = append(errs, checkUnknownInList("scanning_directives.exclude_repos", list, "exclude_repo")...)
			}
		}
	}

	if doc.Metadata == nil {
		return []ValidationError{{Path: "metadata", Message: "required section is missing"}}
	}

	errs = append(errs, validateMetadata(doc.Metadata)...)
	if doc.SecurityProperties != nil {
		errs = append(errs, validateSecurityProperties(doc.SecurityProperties)...)
	}
	for i, p := range doc.Prerequisites {
		errs = append(errs, validatePrerequisite(p, i)...)
	}
	for i, r := range doc.Relationships {
		errs = append(errs, validateRelationship(r, i)...)
	}
	if doc.Dependencies != nil {
		errs = append(errs, validateDependencies(doc.Dependencies)...)
	}
	for i, ar := range doc.AcceptedRisks {
		errs = append(errs, validateAcceptedRisk(ar, i)...)
	}
	if doc.ScanningDirectives != nil {
		errs = append(errs, validateScanningDirectives(doc.ScanningDirectives)...)
	}

	return errs
}

// --- Section validators ---

func validateMetadata(m *Metadata) []ValidationError {
	var errs []ValidationError
	p := "metadata"

	if m.SchemaVersion == "" {
		errs = append(errs, ValidationError{p + ".schema_version", "required field is missing"})
	} else if m.SchemaVersion != "1.0" {
		errs = append(errs, ValidationError{p + ".schema_version", fmt.Sprintf("must be \"1.0\", got %q", m.SchemaVersion)})
	}

	errs = append(errs, checkEnum(p+".status", m.Status, statusEnum)...)
	errs = append(errs, checkEnum(p+".service_tier", m.ServiceTier, serviceTierEnum)...)
	errs = append(errs, checkEnum(p+".data_classification", m.DataClassification, dataClassificationEnum)...)
	errs = append(errs, checkDate(p+".last_reviewed", m.LastReviewed)...)

	if m.Scope != nil {
		for i, oos := range m.Scope.OutOfScope {
			sp := fmt.Sprintf("%s.scope.out_of_scope[%d]", p, i)
			if oos.Path == "" {
				errs = append(errs, ValidationError{sp + ".path", "required field is missing"})
			}
			if oos.Owner == "" {
				errs = append(errs, ValidationError{sp + ".owner", "required field is missing"})
			}
		}
		for i, ff := range m.Scope.ForkedFrom {
			sp := fmt.Sprintf("%s.scope.forked_from[%d]", p, i)
			if ff.Repo == "" {
				errs = append(errs, ValidationError{sp + ".repo", "required field is missing"})
			}
			errs = append(errs, checkEnum(sp+".sync_strategy", ff.SyncStrategy, syncStrategyEnum)...)
		}
	}

	return errs
}

func validateSecurityProperties(sp *SecurityProperties) []ValidationError {
	var errs []ValidationError
	p := "security_properties"

	errs = append(errs, checkEnum(p+".exposure", sp.Exposure, exposureEnum)...)
	errs = append(errs, checkEnum(p+".platform", sp.Platform, platformEnum)...)

	return errs
}

func validatePrerequisite(pr Prerequisite, idx int) []ValidationError {
	var errs []ValidationError
	p := fmt.Sprintf("prerequisites[%d]", idx)

	if pr.Action == "" {
		errs = append(errs, ValidationError{p + ".action", "required field is missing"})
	}
	if pr.Grants == "" {
		errs = append(errs, ValidationError{p + ".grants", "required field is missing"})
	}

	switch v := pr.Requires.(type) {
	case nil:
		errs = append(errs, ValidationError{p + ".requires", "required field is missing"})
	case string:
		if v == "" {
			errs = append(errs, ValidationError{p + ".requires", "must not be empty"})
		}
	case []interface{}:
		if len(v) == 0 {
			errs = append(errs, ValidationError{p + ".requires", "must have at least one item"})
		}
		for i, item := range v {
			if _, ok := item.(string); !ok {
				errs = append(errs, ValidationError{fmt.Sprintf("%s.requires[%d]", p, i), "must be a string"})
			}
		}
	default:
		errs = append(errs, ValidationError{p + ".requires", "must be a string or array of strings"})
	}

	return errs
}

func validateRelationship(r Relationship, idx int) []ValidationError {
	var errs []ValidationError
	p := fmt.Sprintf("relationships[%d]", idx)

	if r.Repo == "" {
		errs = append(errs, ValidationError{p + ".repo", "required field is missing"})
	}
	if r.Type == "" {
		errs = append(errs, ValidationError{p + ".type", "required field is missing"})
	} else {
		errs = append(errs, checkEnum(p+".type", r.Type, relationshipTypeEnum)...)
	}
	errs = append(errs, checkEnum(p+".trust_boundary", r.TrustBoundary, trustBoundaryEnum)...)

	return errs
}

func validateDependencies(d *Dependencies) []ValidationError {
	var errs []ValidationError

	for i, ku := range d.KnownUnreachable {
		p := fmt.Sprintf("dependencies.known_unreachable[%d]", i)
		if ku.Package == "" {
			errs = append(errs, ValidationError{p + ".package", "required field is missing"})
		}
		if ku.CVE == "" {
			errs = append(errs, ValidationError{p + ".cve", "required field is missing"})
		} else if !cvePattern.MatchString(ku.CVE) {
			errs = append(errs, ValidationError{p + ".cve", fmt.Sprintf("must match CVE-YYYY-NNNNN+ pattern, got %q", ku.CVE)})
		}
		if ku.Rationale == "" {
			errs = append(errs, ValidationError{p + ".rationale", "required field is missing"})
		}
		errs = append(errs, checkEnum(p+".vex_justification", ku.VEXJustification, vexJustificationEnum)...)
	}

	for i, bi := range d.BaseImages {
		p := fmt.Sprintf("dependencies.base_images[%d]", i)
		if bi.Image == "" {
			errs = append(errs, ValidationError{p + ".image", "required field is missing"})
		}
	}

	return errs
}

func validateAcceptedRisk(ar AcceptedRisk, idx int) []ValidationError {
	var errs []ValidationError
	p := fmt.Sprintf("accepted_risks[%d]", idx)

	if ar.ID == "" {
		errs = append(errs, ValidationError{p + ".id", "required field is missing"})
	}
	if ar.FindingPattern == "" {
		errs = append(errs, ValidationError{p + ".finding_pattern", "required field is missing"})
	}
	if ar.Rationale == "" {
		errs = append(errs, ValidationError{p + ".rationale", "required field is missing"})
	}
	if ar.ReviewedBy == "" {
		errs = append(errs, ValidationError{p + ".reviewed_by", "required field is missing"})
	}
	if ar.ReviewedDate == "" {
		errs = append(errs, ValidationError{p + ".reviewed_date", "required field is missing"})
	} else {
		errs = append(errs, checkDate(p+".reviewed_date", ar.ReviewedDate)...)
	}
	if ar.Expires == "" {
		errs = append(errs, ValidationError{p + ".expires", "required field is missing"})
	} else {
		errs = append(errs, checkDate(p+".expires", ar.Expires)...)
	}

	for i, c := range ar.CWE {
		if !cwePattern.MatchString(c) {
			errs = append(errs, ValidationError{fmt.Sprintf("%s.cwe[%d]", p, i), fmt.Sprintf("must match CWE-NNN+ pattern, got %q", c)})
		}
	}

	errs = append(errs, checkEnum(p+".vex_status", ar.VEXStatus, vexStatusEnum)...)
	errs = append(errs, checkEnum(p+".vex_justification", ar.VEXJustification, vexJustificationEnum)...)

	return errs
}

func validateScanningDirectives(sd *ScanningDirectives) []ValidationError {
	var errs []ValidationError

	for i, s := range sd.Suppress {
		p := fmt.Sprintf("scanning_directives.suppress[%d]", i)
		if s.Rationale == "" {
			errs = append(errs, ValidationError{p + ".rationale", "required field is missing"})
		}
		if len(s.CWE) == 0 && len(s.Paths) == 0 {
			errs = append(errs, ValidationError{p, "at least one of cwe or paths must be present"})
		}
		for j, c := range s.CWE {
			if !cwePattern.MatchString(c) {
				errs = append(errs, ValidationError{fmt.Sprintf("%s.cwe[%d]", p, j), fmt.Sprintf("must match CWE-NNN+ pattern, got %q", c)})
			}
		}
	}

	for i, pa := range sd.PriorityAreas {
		p := fmt.Sprintf("scanning_directives.priority_areas[%d]", i)
		if pa.Path == "" {
			errs = append(errs, ValidationError{p + ".path", "required field is missing"})
		}
		if pa.Reason == "" {
			errs = append(errs, ValidationError{p + ".reason", "required field is missing"})
		}
	}

	for i, fp := range sd.KnownFalsePositivePatterns {
		p := fmt.Sprintf("scanning_directives.known_false_positive_patterns[%d]", i)
		if fp.Pattern == "" {
			errs = append(errs, ValidationError{p + ".pattern", "required field is missing"})
		}
		if fp.Context == "" {
			errs = append(errs, ValidationError{p + ".context", "required field is missing"})
		}
	}

	for i, er := range sd.ExcludeRepos {
		p := fmt.Sprintf("scanning_directives.exclude_repos[%d]", i)
		if er.Repo == "" {
			errs = append(errs, ValidationError{p + ".repo", "required field is missing"})
		}
		if er.Rationale == "" {
			errs = append(errs, ValidationError{p + ".rationale", "required field is missing"})
		}
	}

	return errs
}

// --- Helpers ---

func checkEnum(path, value string, allowed map[string]bool) []ValidationError {
	if value == "" {
		return nil
	}
	if !allowed[value] {
		keys := make([]string, 0, len(allowed))
		for k := range allowed {
			keys = append(keys, k)
		}
		return []ValidationError{{path, fmt.Sprintf("invalid value %q; allowed: %s", value, strings.Join(keys, ", "))}}
	}
	return nil
}

func checkDate(path, value string) []ValidationError {
	if value == "" {
		return nil
	}
	if _, err := time.Parse("2006-01-02", value); err != nil {
		return []ValidationError{{path, fmt.Sprintf("invalid date %q; expected YYYY-MM-DD", value)}}
	}
	return nil
}

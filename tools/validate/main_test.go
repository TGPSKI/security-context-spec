// Copyright 2026 Tyler Pate (TGPSKI)
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateMinimal(t *testing.T) {
	errs := validateFile(examplePath(t, "minimal.yaml"))
	if len(errs) > 0 {
		t.Errorf("minimal.yaml should be valid, got %d errors: %v", len(errs), errs)
	}
}

func TestValidateAllExamples(t *testing.T) {
	examples, err := filepath.Glob(examplesDir(t) + "/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(examples) == 0 {
		t.Fatal("no example files found")
	}
	for _, f := range examples {
		t.Run(filepath.Base(f), func(t *testing.T) {
			errs := validateFile(f)
			if len(errs) > 0 {
				for _, e := range errs {
					t.Errorf("%s", e)
				}
			}
		})
	}
}

func TestMissingMetadata(t *testing.T) {
	f := writeTemp(t, "{}")
	errs := validateFile(f)
	requireError(t, errs, "metadata", "required section is missing")
}

func TestMissingSchemaVersion(t *testing.T) {
	f := writeTemp(t, "metadata: {}")
	errs := validateFile(f)
	requireError(t, errs, "metadata.schema_version", "required field is missing")
}

func TestWrongSchemaVersion(t *testing.T) {
	f := writeTemp(t, "metadata:\n  schema_version: \"2.0\"")
	errs := validateFile(f)
	requireError(t, errs, "metadata.schema_version", "must be \"1.0\"")
}

func TestInvalidEnum(t *testing.T) {
	f := writeTemp(t, "metadata:\n  schema_version: \"1.0\"\n  status: bogus")
	errs := validateFile(f)
	requireError(t, errs, "metadata.status", "invalid value")
}

func TestInvalidDate(t *testing.T) {
	f := writeTemp(t, "metadata:\n  schema_version: \"1.0\"\n  last_reviewed: not-a-date")
	errs := validateFile(f)
	requireError(t, errs, "metadata.last_reviewed", "invalid date")
}

func TestPrerequisiteRequiresString(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
prerequisites:
  - action: test
    requires: "a string"
    grants: something
`)
	errs := validateFile(f)
	if len(errs) > 0 {
		t.Errorf("expected valid, got errors: %v", errs)
	}
}

func TestPrerequisiteRequiresArray(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
prerequisites:
  - action: test
    requires: ["one", "two"]
    grants: something
`)
	errs := validateFile(f)
	if len(errs) > 0 {
		t.Errorf("expected valid, got errors: %v", errs)
	}
}

func TestPrerequisiteMissingRequires(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
prerequisites:
  - action: test
    grants: something
`)
	errs := validateFile(f)
	requireError(t, errs, "prerequisites[0].requires", "required field is missing")
}

func TestSuppressNeedsCWEOrPaths(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
scanning_directives:
  suppress:
    - rationale: "just because"
`)
	errs := validateFile(f)
	requireError(t, errs, "scanning_directives.suppress[0]", "at least one of cwe or paths")
}

func TestCVEPattern(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
dependencies:
  known_unreachable:
    - package: foo
      cve: "not-a-cve"
      rationale: "test"
`)
	errs := validateFile(f)
	requireError(t, errs, "dependencies.known_unreachable[0].cve", "must match CVE-")
}

func TestCWEPattern(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
accepted_risks:
  - id: AR-001
    cwe: ["bad-cwe"]
    finding_pattern: test
    rationale: test
    reviewed_by: test
    reviewed_date: "2026-01-01"
    expires: "2027-01-01"
`)
	errs := validateFile(f)
	requireError(t, errs, "accepted_risks[0].cwe[0]", "must match CWE-")
}

func TestAcceptedRiskRequiredFields(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
accepted_risks:
  - id: AR-001
`)
	errs := validateFile(f)
	requireError(t, errs, "accepted_risks[0].finding_pattern", "required field is missing")
	requireError(t, errs, "accepted_risks[0].rationale", "required field is missing")
	requireError(t, errs, "accepted_risks[0].reviewed_by", "required field is missing")
	requireError(t, errs, "accepted_risks[0].reviewed_date", "required field is missing")
	requireError(t, errs, "accepted_risks[0].expires", "required field is missing")
}

func TestUnknownFieldInSection(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
  bogus_field: "should fail"
`)
	errs := validateFile(f)
	requireError(t, errs, "metadata.bogus_field", "unknown field")
}

func TestUnknownFieldInSecurityProperties(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
security_properties:
  exposure: public
  typo_platform: kubernetes
`)
	errs := validateFile(f)
	requireError(t, errs, "security_properties.typo_platform", "unknown field")
}

func TestUnknownTopLevelKeyAllowed(t *testing.T) {
	f := writeTemp(t, `
metadata:
  schema_version: "1.0"
custom_extension:
  foo: bar
`)
	errs := validateFile(f)
	if len(errs) > 0 {
		t.Errorf("unknown top-level keys should be allowed, got: %v", errs)
	}
}

func TestValidYAMLInvalidContent(t *testing.T) {
	f := writeTemp(t, "- this is a list not a map")
	errs := validateFile(f)
	if len(errs) == 0 {
		t.Error("expected errors for non-map YAML")
	}
}

// --- Helpers ---

func examplesDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "examples")
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("examples dir not found at %s", dir)
	}
	return dir
}

func examplePath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(examplesDir(t), name)
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "test.yaml")
	if err := os.WriteFile(f, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return f
}

func requireError(t *testing.T, errs []ValidationError, path, substring string) {
	t.Helper()
	for _, e := range errs {
		if e.Path == path && contains(e.Message, substring) {
			return
		}
	}
	t.Errorf("expected error at %q containing %q, got: %v", path, substring, errs)
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

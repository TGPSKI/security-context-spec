---
name: generate-security-context-phase-03
description: "Collect dependencies (unreachable CVEs, base images), accepted risks, and scanning directives"
parent: generate-security-context
---

# Phase 3: Finding Modifiers

Collect the sections that directly change what scanners report: unreachable CVEs, accepted risk tradeoffs, and portable scanning directives.

**Carry forward from Phase 1**: Base images (from scan), scanner ignore files (from scan), VEX files (from scan).
**Carry forward from Phase 2**: Prerequisites and relationships context.

---

## Step 1: Dependencies

**Inspect**: Read scan output for base images and VEX files. Read current `.security-context.yaml` for existing `dependencies` section.

| Status | Action |
|--------|--------|
| Base images detected by scan | Pre-populate, filter build aliases (`base`, `prod`, `test`, `builder`), confirm with user |
| Base images already in file | Show current, ask if updates needed |
| VEX files found by scan | Offer to import entries |
| No base images or VEX | Ask user directly |

**Decide**:

1. "Here are the base images detected from Dockerfiles:" (show filtered list from scan)
   - "Are any of these end-of-life or deprecated?"
   - Confirm pinned status

2. "Are there CVEs in your dependencies that you know are unreachable?"
   - For each: package, CVE ID (CVE-YYYY-NNNNN), rationale for why it's unreachable
   - Offer VEX justification: `component_not_present` | `vulnerable_code_not_present` | `vulnerable_code_not_in_execute_path` | `vulnerable_code_cannot_be_controlled_by_adversary` | `inline_mitigations_already_exist`

3. If VEX files were found by the scan: "Found VEX documents at `{paths}`. Import entries as `known_unreachable` with VEX justifications?"

**Generate**:

```yaml
dependencies:
  known_unreachable:
    - package: "{package}"
      cve: "CVE-{year}-{id}"
      rationale: "{why_unreachable}"
      vex_justification: {justification}
  base_images:
    - image: "{image_ref}"
      pinned: {true|false}
      eol: {true|false}
```

---

## Step 2: Accepted Risks

**Inspect**: Read current `.security-context.yaml` for existing `accepted_risks`. Check for expired entries.

| Status | Action |
|--------|--------|
| `accepted_risks` exists with expired entries | Flag expired entries, ask to re-review or remove |
| `accepted_risks` exists, all current | Show current, ask if additions needed |
| No `accepted_risks` | Guide user through common patterns |

**Decide**:

Walk through common risk acceptance categories. For each the user confirms, collect the details:

1. "Are there intentional TLS bypasses?" (e.g., `ssl_verify=False` for internal CA)
2. "Are there debug or diagnostic endpoints?" (e.g., `/debug/pprof`, GraphQL introspection)
3. "Are there intentional RBAC escalations?" (e.g., ClusterRole with broad Secret access)
4. "Are there known DoS exposure tradeoffs?" (e.g., no rate limiting on internal endpoints)
5. "Any other findings you've reviewed and accepted?"

For each accepted risk, collect:
- `id` — unique identifier (e.g., `AR-001`)
- `finding_pattern` — what the scanner reports
- `rationale` — why the risk is acceptable
- `mitigations` — compensating controls
- `reviewed_by` — who approved
- `expires` — when this acceptance must be re-reviewed

**Generate**:

```yaml
accepted_risks:
  - id: "{id}"
    cwe: [{cwe_ids}]                    # optional
    finding_pattern: "{pattern}"
    rationale: "{rationale}"
    mitigations: ["{mitigation_1}", "{mitigation_2}"]
    reviewed_by: "{reviewer}"
    reviewed_date: "{today}"
    expires: "{expiry_date}"
```

---

## Step 3: Scanning Directives

**Inspect**: Check scan output for scanner-specific ignore files. Read current `.security-context.yaml` for existing `scanning_directives`.

| Status | Action |
|--------|--------|
| Scanner ignore files found (`.trivyignore`, `.snyk`, `.semgrepignore`) | Offer to migrate entries to portable `suppress` directives |
| `scanning_directives` already exists | Show current, ask if updates needed |
| No scanner ignore files or existing directives | Ask user directly |

### Scanner Ignore File Migration

If scanner-specific ignore files were found, parse them and propose portable equivalents:

| Source Format | Maps To |
|---------------|---------|
| `.trivyignore` CVE entries | `suppress` with `cwe` or `known_unreachable` with `cve` |
| `.snyk` ignores with reason | `suppress` with `rationale` |
| `.semgrepignore` path patterns | `suppress` with `paths` |

**Decide**:

1. If scanner ignore files found: "Found `{files}`. Migrate these to portable scanning directives?"

2. "Are there CWE categories or path patterns where findings should be suppressed?"
   - For each: CWE IDs and/or path globs + rationale

3. "Which areas of the codebase deserve extra scanner scrutiny?"
   - For each: path glob + reason

4. "Are there known false positive patterns?"
   - For each: regex pattern + optional path scope + context

5. "Should any repos be excluded from multi-repo scans?"
   - For each: repo identifier + rationale

**Generate**:

```yaml
scanning_directives:
  suppress:
    - cwe: [{cwe_ids}]
      paths: ["{glob_patterns}"]
      rationale: "{rationale}"
  priority_areas:
    - path: "{path}"
      reason: "{reason}"
  known_false_positive_patterns:
    - pattern: "{regex}"
      context: "{why_false_positive}"
  exclude_repos:
    - repo: "{repo}"
      rationale: "{rationale}"
```

---

## Step 4: Finalize

**Generate**:

1. Read current `.security-context.yaml`
2. Add `dependencies`, `accepted_risks`, and `scanning_directives` sections
3. Update `metadata.last_reviewed` to today
4. Remove placeholder comments from Phase 1

**Validate**: Run the validator:

```bash
security-context-validate .security-context.yaml
```

**Trust model reminder**: `.security-context.yaml` is a declaration of context, not a bypass mechanism. Scanners decide how much weight to give each field. Security teams may audit this file. Expired `accepted_risks` entries should be flagged by consuming scanners.

Present the complete final file for user review before writing.

---

## PR Checkpoint

**Title**: `Update .security-context.yaml — finding modifiers (dependencies, risks, directives)`

**Files to include**:
- `.security-context.yaml`

**Onboarding complete.** The security context file now covers all 7 sections. Future updates: re-invoke the router — it will detect the complete file and run drift detection.

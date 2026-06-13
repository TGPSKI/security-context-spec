# Security Context Spec — v1.0

**Status:** Released
**Version:** 1.0
**Date:** 2026-06-13

## 1. Introduction

When practitioners review security scanner findings, they consistently supply the same missing context: "this runs in an ephemeral container," "this is behind a VPC," "this repo is deprecated," "this is owned by another team." Every scanner — LLM-based or deterministic — burns time and tokens rediscovering this context on every run. The Security Context Spec encodes that context once, in the repo, for every scanner to consume.

SARIF (2020, OASIS) standardized scanner **output**; this spec standardizes scanner **input**.

### 1.1 Design Principle

**Every field must either change a security finding or eliminate a security-relevant discovery step.**

This is not a guideline — it is the acceptance filter for every field in the specification. Fields that model infrastructure mechanism rather than security effect are excluded. Fields that duplicate what `accepted_risks` or `scanning_directives` already express are absorbed into those sections.

### 1.2 What's Novel

Four capabilities that no existing format provides:

1. **Prerequisite access analysis** (`prerequisites`) — captures what an attacker must already have to reach a vulnerability, enabling severity adjustment based on attacker cost
2. **Ownership boundaries** (`metadata.scope`) — declares which paths are owned by other teams, so findings are routed correctly
3. **Scanner-agnostic directives** (`scanning_directives`) — CWE-level suppression with rationale, portable across any scanner
4. **Cross-repo trust analysis** (`relationships.access_grants`) — documents how access to one repo grants power over another system

### 1.3 Trust Model

**The security context file is a declaration of context, not a grant of authority.**

The file is maintained by the team whose code is being scanned. This means the team can suppress findings or declare risk acceptances. Consuming tools and security teams decide how much weight to give each declaration. Specifically:

- Scanners SHOULD consume context to improve accuracy but MAY choose to ignore any section.
- Scanners SHOULD NOT silently suppress findings based on `scanning_directives.suppress` without reporting what was suppressed and why.
- Security teams MAY audit `.security-context.yaml` — the file is declarative evidence, not a bypass mechanism.
- `accepted_risks.expires` and `accepted_risks.reviewed_by` exist to support auditability; scanners SHOULD flag expired risk acceptances.

### 1.4 Prior Art

**Standards with partial overlap (this spec complements, does not replace):**

- **OSCAL SSP** (NIST) — System Security Plans. Comprehensive but heavyweight (XML/JSON, compliance-oriented). This spec is lighter-weight and developer-maintained.
- **VEX** (OASIS) — Vulnerability Exploitability eXchange. `dependencies.known_unreachable` and `accepted_risks` overlap directly. Entries MAY reference VEX document IDs for interop.
- **CycloneDX** (v1.5+) — Build environment metadata and VEX. Complementary; some overlap with potential future expansion sections.
- **SLSA / in-toto** — Supply chain attestation. Complementary; out of scope for v1.0.
- **OpenSSF Security Insights** (`SECURITY-INSIGHTS.yml`) — Repo-level YAML. Overlaps with `metadata.status` and `metadata.owner`.

**Tools with conceptual overlap (not interoperable formats):**

- **DryRun Security** — `AGENTS.md` with free-text guidelines (unstructured, proprietary consumption)
- **ProbablyFine** — `.probablyfine/context.json` (dependency triage only)
- **Scanner-specific ignore files** — `.trivyignore`, `.snyk`, `.semgrepignore` (per-scanner, not portable)

None provide a structured, portable, open schema for repo-level security context that combines access prerequisites, ownership boundaries, and scanner directives in a single file.

### 1.5 Naming

**Kubernetes `securityContext`:** The Kubernetes API uses `securityContext` as a specific Pod/Container field. This spec's `.security-context.yaml` describes the broader security context of a repository and its deployment environment, not the Kubernetes API object.

### 1.6 Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://datatracker.ietf.org/doc/html/rfc2119).

## 2. File Format

- **Filename:** `.security-context.yaml`
- **Location:** Root of the repository
- **Format:** YAML 1.2
- **Validation:** JSON Schema at `schema/security-context-v1.schema.json`
- **Schema URI:** `https://raw.githubusercontent.com/TGPSKI/security-context-spec/main/schema/security-context-v1.schema.json`

A valid `.security-context.yaml` file MUST contain the `metadata` section with at least `schema_version`. All other sections are OPTIONAL.

## 3. Sections

### 3.1 `metadata`

Identity, lifecycle, classification, and ownership scope.

**Scanner value:** Eliminates discovery steps ("is this deployed?", "who owns this?", "is this real data?"), changes severity weighting (`service_tier`), reduces scan scope (`out_of_scope`).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `schema_version` | string | REQUIRED | Schema version. MUST be `"1.0"` for this spec. |
| `repo` | string | RECOMMENDED | Repository identifier (e.g., `"org/repo-name"`) |
| `status` | enum | RECOMMENDED | Lifecycle status. One of: `production`, `staging`, `dev-only`, `deprecated`, `archived`, `experimental`, `demo` |
| `service_tier` | enum | OPTIONAL | Service criticality. One of: `critical`, `standard`, `best-effort`, `internal-tooling` |
| `data_classification` | enum | OPTIONAL | What kind of data this repo handles. One of: `operational`, `dev-data`, `test-fixtures`, `demo`, `reference-only` |
| `owner.team` | string | RECOMMENDED | Team that owns this repository |
| `last_reviewed` | date | RECOMMENDED | ISO 8601 date when this file was last reviewed for accuracy |
| `scope.out_of_scope` | array | OPTIONAL | Paths owned by other teams (see below) |
| `scope.forked_from` | array | OPTIONAL | Upstream repos this was forked from (see below) |

**`scope.out_of_scope` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `path` | string (glob) | REQUIRED | Glob pattern for out-of-scope paths |
| `owner` | string | REQUIRED | Team or entity that owns these paths |
| `rationale` | string | RECOMMENDED | Why these paths are out of scope |

**`scope.forked_from` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `repo` | string | REQUIRED | Upstream repository identifier |
| `sync_strategy` | enum | OPTIONAL | One of: `periodic`, `on-demand`, `frozen` |

### 3.2 `security_properties`

Flat security-relevant facts about the deployment.

**Scanner value:** Every field directly changes severity. "Is this internet-facing?" changes every network finding. "Is this ephemeral?" changes every persistence finding. "Does this run as root?" changes every privilege escalation finding.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `exposure` | enum | RECOMMENDED | Network exposure. One of: `public`, `internal`, `air-gapped` |
| `platform` | enum | OPTIONAL | Deployment platform. One of: `openshift`, `kubernetes`, `ecs`, `lambda`, `bare-metal`, `ci-only`, `not-deployed` |
| `ephemeral` | boolean | OPTIONAL | Container/function destroyed after execution |
| `runs_as_root` | boolean | OPTIONAL | Workload runs as root |
| `privileged` | boolean | OPTIONAL | Container/process is privileged |
| `read_only_root` | boolean | OPTIONAL | Root filesystem is read-only |
| `has_waf` | boolean | OPTIONAL | WAF or service mesh in ingress path |
| `network_isolated` | boolean | OPTIONAL | Workload in private network / VPC |

Infrastructure mechanism details (pod security profiles, admission controllers, container capabilities) are discoverable from manifests; the security-relevant *effects* are what scanners need.

### 3.3 `prerequisites`

What an attacker must already have to exploit vulnerabilities in this repo.

**Scanner value:** Directly changes severity by documenting attacker cost. A vulnerability requiring merge rights + 2 approvals is categorically less severe than one reachable from the internet.

Each prerequisite is an object with:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `action` | string | REQUIRED | What the attacker is trying to do |
| `requires` | string or array of strings | REQUIRED | What the attacker must already possess |
| `grants` | string | REQUIRED | What successful exploitation provides |

### 3.4 `relationships`

Cross-repo blast radius and trust boundaries.

**Scanner value:** Reveals that compromising repo A grants power over system B. This cross-repo trust analysis is not available from any other source.

Each relationship is an object with:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `repo` | string | REQUIRED | Related repository identifier |
| `type` | enum | REQUIRED | Relationship type. One of: `data-source`, `deploys-to`, `depends-on`, `forks`, `configures`, `upstream` |
| `access_grants` | string | OPTIONAL | What access to this repo grants over the related system |
| `trust_boundary` | enum | OPTIONAL | One of: `same-team`, `cross-team`, `cross-org`, `external` |
| `description` | string | OPTIONAL | Human-readable description of the relationship |

### 3.5 `dependencies`

Unreachable CVEs and base image context.

**Scanner value:** Directly waives CVE findings (`known_unreachable`). Provides VEX interop for automated dependency triage.

**`dependencies.known_unreachable` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `package` | string | REQUIRED | Package identifier |
| `cve` | string | REQUIRED | CVE identifier |
| `rationale` | string | REQUIRED | Why the vulnerable code path is not reachable |
| `vex_justification` | enum | OPTIONAL | VEX justification. One of: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist` |

**`dependencies.base_images` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `image` | string | REQUIRED | Image reference |
| `pinned` | boolean | OPTIONAL | Whether the image tag/digest is pinned |
| `eol` | boolean | OPTIONAL | Whether the base image is end-of-life |
| `context` | string | OPTIONAL | Additional context about usage |

### 3.6 `accepted_risks`

Intentional design tradeoffs with expiry and audit trail.

**Scanner value:** Directly waives findings with documented rationale, mitigations, expiry, and reviewer. TLS bypass justifications, debug endpoint inventories, privilege escalations, and credential path exposures are all risk acceptances and belong here.

Each accepted risk is an object with:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | REQUIRED | Unique identifier for this risk acceptance |
| `cwe` | array of strings | OPTIONAL | Applicable CWE identifiers |
| `finding_pattern` | string | REQUIRED | Pattern or description of the finding being accepted |
| `rationale` | string | REQUIRED | Why this risk is acceptable |
| `mitigations` | array of strings | RECOMMENDED | Compensating controls in place |
| `reviewed_by` | string | REQUIRED | Who reviewed and approved this acceptance |
| `reviewed_date` | date | REQUIRED | ISO 8601 date of review |
| `expires` | date | REQUIRED | ISO 8601 date when this acceptance expires and must be re-reviewed |
| `vex_status` | enum | OPTIONAL | VEX status. One of: `not_affected`, `affected`, `fixed`, `under_investigation` |
| `vex_justification` | enum | OPTIONAL | VEX justification (same values as in `dependencies`) |
| `vex_document` | string (URI) | OPTIONAL | Reference to external VEX document |

### 3.7 `scanning_directives`

Direct finding modifiers — suppression, prioritization, false positive patterns, and repo exclusions.

**Scanner value:** Suppress findings by CWE + path, prioritize scan areas, define known false positive patterns, exclude repos from multi-repo scans.

**`scanning_directives.suppress` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `cwe` | array of strings | OPTIONAL | CWE identifiers to suppress |
| `paths` | array of strings (globs) | OPTIONAL | Path patterns where suppression applies |
| `rationale` | string | REQUIRED | Why suppression is justified |

At least one of `cwe` or `paths` MUST be present.

**`scanning_directives.priority_areas` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `path` | string (glob) | REQUIRED | Path pattern to prioritize |
| `reason` | string | REQUIRED | Why this area deserves extra scrutiny |

**`scanning_directives.known_false_positive_patterns` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `pattern` | string (regex) | REQUIRED | Pattern that matches false positive findings |
| `paths` | array of strings (globs) | OPTIONAL | Scope the pattern to specific paths |
| `context` | string | REQUIRED | Why this pattern is a known false positive |

**`scanning_directives.exclude_repos` items:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `repo` | string | REQUIRED | Repository to exclude from multi-repo scans |
| `rationale` | string | REQUIRED | Why this repo should be excluded |

## 4. Extensibility

Additional top-level keys beyond the defined sections MUST be ignored by validators conforming to this specification. This allows forward-compatible experimentation with candidate expansion sections.

## 5. Versioning

The `schema_version` field identifies which version of this specification a file conforms to. Validators MUST reject files with an unrecognized `schema_version`.

Future versions (1.1, 2.0, etc.) will follow semantic versioning:
- Minor versions add optional fields/sections (backward-compatible)
- Major versions may remove or change existing fields (breaking)

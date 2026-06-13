---
name: generate-security-context-phase-01
description: "Run the repo scan, collect metadata, confirm security properties, write initial .security-context.yaml"
parent: generate-security-context
---

# Phase 1: Foundation

Run the deterministic scan script, collect metadata from the practitioner, confirm detected security properties, and write the initial `.security-context.yaml`.

**Carry forward from router**: Scan output (YAML from `scripts/scan.go`), confirmed repo identifier.

---

## Step 1: Run Scan

**Inspect**: The scan script has already been run by the router. Parse the structured YAML output. The scan provides:

- `detected.metadata` — repo identifier (from git remote), owner team (from CODEOWNERS)
- `detected.security_properties` — platform, exposure, ephemeral, runs_as_root, privileged, read_only_root, has_waf, network_isolated — each with source annotation and detection status
- `detected.dependencies.base_images` — image refs, pinned status, EOL status, source file and line
- `existing_context` — whether `.security-context.yaml` already exists, VEX files, scanner ignore files

| Status | Action |
|--------|--------|
| Scan output available | Parse and continue |
| Scan failed or unavailable | Fall back to manual file inspection using the detection rules below |

### Fallback Detection Rules (if scan script unavailable)

| File Pattern | Maps To |
|-------------|---------|
| `Dockerfile` / `Containerfile` anywhere in tree | `platform: kubernetes`, check `USER` for `runs_as_root` |
| `serverless.yml`, `template.yaml` (SAM) | `platform: lambda`, `ephemeral: true` |
| `task-definition.json` | `platform: ecs` |
| K8s manifests with `securityContext` | `privileged`, `runs_as_root`, `read_only_root` |
| `kind: NetworkPolicy` | `network_isolated: true` |
| `kind: Ingress` / `kind: Route` / `kind: VirtualService` | `exposure: public` |
| `kind: Route` or `kind: DeploymentConfig` | `platform: openshift` |
| No deployment files | `platform: not-deployed` |
| `FROM` lines in Dockerfiles | `dependencies.base_images` |
| `CODEOWNERS` | `metadata.owner.team` |

---

## Step 2: Metadata

**Inspect**: Check what the scan detected for metadata fields.

| Status | Action |
|--------|--------|
| Repo name detected from git remote | Pre-fill, confirm with user |
| Owner team detected from CODEOWNERS | Pre-fill, confirm with user |
| Repo name not detected | Ask for repo identifier |
| Owner not detected | Ask for owning team |

**Decide** (batch all metadata questions in one prompt):

Present detected values, then ask for the rest:

1. "Repo: `{detected_repo}` — correct?" (if detected)
2. "Owner team: `{detected_team}` — correct?" (if detected)
3. "Lifecycle status?" — `production` | `staging` | `dev-only` | `deprecated` | `archived` | `experimental` | `demo`
4. "Service criticality?" — `critical` | `standard` | `best-effort` | `internal-tooling`
5. "Data classification?" — `operational` | `dev-data` | `test-fixtures` | `demo` | `reference-only`
6. "Any paths owned by other teams?" — If yes, collect glob + owner + rationale per path
7. "Forked from an upstream repo?" — If yes, collect repo + sync strategy

**Generate**:

```yaml
metadata:
  schema_version: "1.0"
  repo: "{repo}"
  status: {status}
  service_tier: {tier}
  data_classification: {classification}
  owner:
    team: "{team}"
  last_reviewed: "{today}"
```

Add `scope` block only if out_of_scope or forked_from answers were provided.

---

## Step 3: Security Properties

**Inspect**: Present the scan results as a table showing detected vs unknown fields.

| Status | Action |
|--------|--------|
| Field detected with source annotation | Show value + source, ask to confirm |
| Field not detected | Ask user directly |
| Platform is `not-deployed` | Skip runtime properties (ephemeral, runs_as_root, etc.) |

**Decide**:

Present the scan output formatted as a confirmation table:

```
Security properties from scan:
  platform:        kubernetes     (from: helm/Chart.yaml)
  runs_as_root:    false          (from: Dockerfile L14: USER nonroot)
  privileged:      false          (from: deploy/deployment.yaml L28)
  read_only_root:  true           (from: deploy/deployment.yaml L30)
  network_isolated: true          (from: deploy/network-policy.yaml)
  exposure:        [not detected]
  ephemeral:       [not detected]
  has_waf:         [not detected]
```

Ask: "Confirm or adjust detected values. For undetected fields: Is this service public, internal, or air-gapped? Is the workload ephemeral? Is there a WAF or service mesh?"

**Generate**:

```yaml
security_properties:
  exposure: {exposure}
  platform: {platform}
  ephemeral: {ephemeral}
  runs_as_root: {runs_as_root}
  privileged: {privileged}
  read_only_root: {read_only_root}
  has_waf: {has_waf}
  network_isolated: {network_isolated}
```

---

## Step 4: Write and Validate

**Inspect**: Check if base images were detected by the scan.

| Status | Action |
|--------|--------|
| Base images detected | Include `dependencies.base_images` in output (filter multi-stage build aliases like `base`, `prod`, `test`) |
| No base images | Skip dependencies section |

**Generate**:

1. Merge metadata + security_properties (+ optional base_images) into `.security-context.yaml`
2. Add YAML comments marking sections for future phases: `# prerequisites, relationships, accepted_risks, scanning_directives — see Phase 2 and Phase 3`

**Validate**: If the security-context-spec validator is available:

```bash
security-context-validate .security-context.yaml
```

Otherwise verify inline: `schema_version` is `"1.0"`, all enums are valid values, dates are YYYY-MM-DD.

Present the complete file for user review before writing.

---

## PR Checkpoint

**Title**: `Add .security-context.yaml — foundation (metadata + security properties)`

**Files to include**:
- `.security-context.yaml`

**Next phase**: `references/phase-02-threat-model.md` — Prerequisites and cross-repo relationships. This is the highest-value section: it captures what an attacker must already have and what blast radius a compromise creates.

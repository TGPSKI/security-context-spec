---
name: generate-security-context-phase-02
description: "Collect prerequisites (attacker cost) and relationships (cross-repo blast radius)"
parent: generate-security-context
---

# Phase 2: Threat Model

Collect prerequisites and cross-repo relationships. These are the highest-value sections — they capture context that no scanner can discover automatically.

**Carry forward from Phase 1**: Repo identifier, owner team, platform, exposure, security properties.

---

## Step 1: Prerequisites

**Inspect**: Read the existing `.security-context.yaml` from Phase 1. Check whether `prerequisites` already exists.

| Status | Action |
|--------|--------|
| `prerequisites` section exists | Show current entries, ask if updates needed |
| No `prerequisites` section | Guide user through creation |

**Decide**:

Prerequisites cannot be auto-detected. Guide with concrete questions. Present these one batch:

1. "What is the primary way someone modifies this service's behavior?"
   - Example answers: "merge a PR", "push to main", "update a config file in another repo", "call an admin API"
   - This becomes the `action` field

2. "What does an attacker need before they can do that?"
   - Example answers: "merge rights with 2 approvals", "admin API credentials + MFA", "write access to S3 bucket"
   - This becomes the `requires` field

3. "If they succeed, what do they gain beyond this repo?"
   - Example answers: "control over all deployed services", "database read/write access", "code execution in production pods"
   - This becomes the `grants` field

4. "Are there other attack paths? Think about: direct code changes, config injection from other repos, supply chain (dependencies), infrastructure access (cloud console, kubectl), data injection (queues, buckets, APIs)"

For each attack path, collect action + requires + grants.

**Generate**:

```yaml
prerequisites:
  - action: "{action_1}"
    requires: "{requires_1}"    # or ["req1", "req2"] if multiple
    grants: "{grants_1}"
  - action: "{action_2}"
    requires: ["{req_a}", "{req_b}"]
    grants: "{grants_2}"
```

---

## Step 2: Relationships

**Inspect**: Check for existing `relationships` section. Review the repo for clues about cross-repo dependencies:

| Signal | Where to Look |
|--------|---------------|
| Git submodules | `.gitmodules` |
| Import paths | `go.mod` (replace directives), `requirements.txt` (git+ssh://), `package.json` (org-scoped packages) |
| Config references | YAML files referencing other repos |
| CI config | Build triggers, deploy targets |

| Status | Action |
|--------|--------|
| Relationships already exist | Show current entries, ask if updates needed |
| Git submodules or org-scoped deps found | Pre-populate candidates, ask user to confirm |
| No signals found | Ask user directly |

**Decide**:

1. "Does this repo depend on, deploy to, or configure other repos?"
   - For each: repo identifier, relationship type (`data-source` | `deploys-to` | `depends-on` | `forks` | `configures` | `upstream`)

2. "For repos this one configures or deploys to: what does merge access here grant over that system?"
   - This is the `access_grants` field — the cross-repo blast radius

3. "What's the trust boundary?" — `same-team` | `cross-team` | `cross-org` | `external`

**Generate**:

```yaml
relationships:
  - repo: "{repo_1}"
    type: {type}
    access_grants: "{what_merge_rights_grant}"
    trust_boundary: {boundary}
  - repo: "{repo_2}"
    type: {type}
    trust_boundary: {boundary}
    description: "{description}"
```

---

## Step 3: Write and Validate

**Generate**:

1. Read current `.security-context.yaml`
2. Add `prerequisites` and `relationships` sections
3. Update `metadata.last_reviewed` to today

**Validate**: Run the validator or verify inline.

Present the updated file for user review before writing.

---

## PR Checkpoint

**Title**: `Update .security-context.yaml — threat model (prerequisites + relationships)`

**Files to include**:
- `.security-context.yaml`

**Next phase**: `references/phase-03-finding-modifiers.md` — Dependencies, accepted risks, and scanning directives. These sections directly change what scanners report.

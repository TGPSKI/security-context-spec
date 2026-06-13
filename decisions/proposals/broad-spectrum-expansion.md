# Security Context Spec — Broad Draft (Expansion Proposal)

**Status:** Draft / Proposal
**Version:** 1.0-broad
**Date:** 2026-06-13

## Purpose

This document preserves the 5 infrastructure context sections that were cut from the [focused v1.0 specification](../../spec/versions/security-context-v1.0.md). They are candidates for inclusion in a future v1.1+ release, contingent on real scanner feedback demonstrating demand.

Each section was cut from v1.0 because it either models **infrastructure mechanism** rather than **security effect**, or duplicates what `accepted_risks` / `scanning_directives` already express. They are preserved here so that:

1. Scanner authors who want richer context can experiment with these sections now
2. The design work is not lost when demand materializes
3. Future spec revisions have a concrete starting point

**Compatibility:** Files using these sections alongside the v1.0 schema remain valid — the v1.0 JSON Schema and Go validator ignore unknown top-level keys. Scanner authors MAY consume these sections using the same trust model defined in v1.0.

## Relationship to v1.0

The v1.0 spec ships 7 sections. This document adds 5 more, bringing the total to 12. The v1.0 sections are not repeated here — refer to the [normative spec](../../spec/versions/security-context-v1.0.md).

| v1.0 (normative) | Broad draft (proposal) |
|---|---|
| `metadata` | |
| `security_properties` | |
| `prerequisites` | |
| `relationships` | |
| `dependencies` | |
| `accepted_risks` | |
| `scanning_directives` | |
| | `runtime_details` |
| | `network_topology` |
| | `ci_cd` |
| | `secrets_management` |
| | `supply_chain` |

## Expansion Sections

### 8. `runtime_details`

Deep platform configuration that v1.0's `security_properties` flattened into booleans. Useful when scanners need to reason about specific container capabilities, admission controllers, or serverless constraints.

**Why cut from v1.0:** Models infrastructure mechanism (pod security profiles, container capabilities lists, admission controllers) rather than security effect. The security-relevant effects are already captured by `security_properties.privileged`, `security_properties.runs_as_root`, `security_properties.read_only_root`, etc.

**When to promote:** When scanners demonstrate they need specific capability lists or admission controller names to make finding decisions, not just the security-relevant booleans.

```yaml
runtime_details:
  kubernetes:
    pod_security:
      standard: restricted
      admission_controller: pod-security-admission
    container:
      capabilities_drop: [ALL]
      capabilities_add: [NET_BIND_SERVICE]
      host_network: false
      host_pid: false
      host_ipc: false
    resource_limits:
      cpu: "500m"
      memory: "512Mi"
    service_mesh:
      type: istio
      mtls: strict

  lambda:
    runtime: python3.12
    timeout_seconds: 30
    memory_mb: 256
    vpc_attached: true

  ecs:
    launch_type: fargate
    network_mode: awsvpc
    privileged: false
```

### 9. `network_topology`

Full network segmentation, ingress/egress restrictions, and backing service connectivity. v1.0 captures the security-relevant effects (`exposure`, `network_isolated`, `has_waf`) as flat booleans.

**Why cut from v1.0:** Most fields model network mechanism (segmentation zones, specific firewall rules, egress restrictions) rather than security effect. The security-relevant question — "can an attacker reach this?" — is answered by `security_properties.exposure` and `security_properties.network_isolated`. Specific TLS bypass justifications belong in `accepted_risks`.

**When to promote:** When scanners need to reason about specific network paths, egress restrictions, or backing service connectivity to modify findings.

```yaml
network_topology:
  segmentation:
    zone: dmz
    vpc_id: vpc-abc123
    subnet_type: private
  ingress:
    - source: internet
      port: 443
      protocol: https
      waf: cloudflare
    - source: internal-services
      port: 8080
      protocol: http
  egress:
    restricted: true
    allowed_destinations:
      - "*.internal.corp"
      - "api.github.com"
      - "registry.example.com"
  backing_services:
    - name: primary-db
      type: rds-postgresql
      encrypted_in_transit: true
      encrypted_at_rest: true
    - name: cache
      type: elasticache-redis
      encrypted_in_transit: true
  internal_services:
    - name: auth-service
      protocol: grpc
      mtls: true
    - name: notification-service
      protocol: https
      authentication: service-account-token
```

### 10. `ci_cd`

CI/CD pipeline configuration, build isolation, and log access. Useful for supply chain security analysis and build environment hardening assessments.

**Why cut from v1.0:** CI/CD configuration doesn't change code findings. A vulnerability in application code has the same severity regardless of whether the CI pipeline uses GitHub Actions or Jenkins. Pipeline security is its own domain (SLSA, in-toto) with its own attestation formats.

**When to promote:** When scanners begin assessing supply chain risk as part of code scanning (e.g., "this repo has no branch protection, so code injection findings are more severe").

```yaml
ci_cd:
  platform: github-actions
  build_isolation: container
  branch_protection:
    required_reviews: 2
    dismiss_stale_reviews: true
    require_signed_commits: false
    required_status_checks:
      - lint
      - test
      - security-scan
  artifact_signing: false
  log_access: team-only
  secrets_injection: github-secrets
  pipeline_as_code: true
```

### 11. `secrets_management`

Secret provider, injection method, and rotation policy. v1.0 absorbed the security-relevant aspect (dev default patterns that cause false positives) into `scanning_directives.known_false_positive_patterns`.

**Why cut from v1.0:** Knowing *which* secret provider is used (Vault, AWS Secrets Manager, K8s Secrets) doesn't change code findings. The security-relevant questions — "are there hardcoded secrets?" and "are dev defaults causing false positives?" — are handled by existing scanner capabilities and `scanning_directives` respectively. Rotation policy is operational, not finding-relevant.

**When to promote:** When scanners need to distinguish between secret injection methods to assess credential exposure risk (e.g., "environment variable injection is less secure than mounted file injection").

```yaml
secrets_management:
  provider: vault
  injection_method: sidecar
  rotation:
    enabled: true
    frequency_days: 90
  dev_defaults:
    - name: SECRET_KEY
      pattern: "dev-secret-key-change-in-production"
      context: "Framework default, not a real secret"
    - name: DATABASE_URL
      pattern: "postgresql://localhost:5432/dev"
      context: "Local dev database URL"
  credential_paths:
    - path: "config/credentials.yaml.enc"
      encrypted: true
      key_management: vault
    - path: ".env.example"
      contains_secrets: false
      context: "Template file with placeholder values"
```

### 12. `supply_chain`

SLSA attestation level, image signing, dependency pinning, and binary verification. Complements CycloneDX, SLSA, and in-toto rather than replacing them.

**Why cut from v1.0:** Supply chain attestation is about provenance and integrity verification, not about changing code vulnerability findings. A SQL injection vulnerability has the same severity regardless of SLSA level. Supply chain has its own mature standards (SLSA, in-toto, Sigstore) with established tooling.

**When to promote:** When code scanners integrate supply chain risk into vulnerability severity (e.g., "this dependency is unsigned, increasing the risk that its CVE is from a supply chain attack rather than an honest bug").

```yaml
supply_chain:
  slsa_level: 2
  image_signing:
    enabled: true
    method: cosign
    verification: sigstore
  dependency_pinning:
    lockfile: true
    hash_verification: true
  binary_verification:
    enabled: false
    context: "Internal tooling, binary verification not required"
  sbom:
    generated: true
    format: cyclonedx
    location: "sbom/cyclonedx.json"
```

## Adoption Guidance

Scanner authors experimenting with these sections should:

1. Treat them as **optional enrichment** — never require them for basic scanning
2. Follow the same **trust model** as v1.0 (declarations of context, not grants of authority)
3. Report what sections they consume and how they affect findings, to inform v1.1 promotion decisions
4. Provide feedback on which fields are actually useful via GitHub issues on this repository

## Promotion Criteria

A section moves from this broad draft to the normative spec when:

1. At least 2 independent scanners demonstrate they consume the section
2. The section demonstrably changes findings or eliminates discovery steps in practice
3. The field set has stabilized based on real-world feedback
4. Community review confirms the section passes the design principle: **every field must either change a security finding or eliminate a security-relevant discovery step**

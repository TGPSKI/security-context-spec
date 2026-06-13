# Changelog

All notable changes to the Security Context Spec will be documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows major.minor (see [spec §6](spec/versions/security-context-v1.0.md#6-versioning)).

## [Unreleased]

## [1.0] — 2026-06-13

### Added

- Normative specification with 7 sections: `metadata`, `security_properties`, `prerequisites`, `relationships`, `dependencies`, `accepted_risks`, `scanning_directives`
- JSON Schema for IDE autocompletion and CI validation
- Go reference validator (struct-based, single `gopkg.in/yaml.v3` dependency)
- Go repo scanner for deterministic detection of security properties (`skills/generate-security-context/scripts/`)
- Agent skill for guided `.security-context.yaml` generation (agentskills.io compatible)
- 8 example files covering minimal, Kubernetes, Terraform, GitOps, public API, serverless, open-source library, and data pipeline patterns
- Broad spectrum expansion proposal (5 candidate sections for future versions)
- Decision management workflow (proposals → accepted/rejected)
- GitHub rulesets for branch protection, PR reviews, fork-only workflow, and immutable release tags
- Makefile for validation, scanning, versioning, and proposal lifecycle

[Unreleased]: https://github.com/TGPSKI/security-context-spec/compare/v1.0.0...HEAD
[1.0]: https://github.com/TGPSKI/security-context-spec/releases/tag/v1.0.0

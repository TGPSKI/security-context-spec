# Contributing

Contributions are welcome. This document covers the process.

## Types of Contributions

### Bug Reports & Schema Issues

Open an issue using the **Bug Report** template. Include the `.security-context.yaml` that triggered the problem and the validator output.

### New Fields or Sections

Schema changes go through the decision process:

1. `make proposal NAME=your-proposal-name`
2. Fill in the template — especially **Scanner Value** (every field must change a finding or eliminate a discovery step)
3. Open a PR with the proposal in `decisions/proposals/`
4. Discussion happens on the PR
5. Accepted proposals move to `decisions/accepted/` and get implemented

### Examples

New examples that demonstrate common patterns are valuable. Ensure:

- The example passes `make validate`
- It represents a pattern not already covered by existing examples
- No internal/proprietary framing — use generic `acme/` org names

### Validator and Scanner Improvements

The Go validator (`tools/validate/`) uses structs with YAML tags — no JSON Schema library. The repo scanner (`skills/generate-security-context/scripts/`) detects security properties from repo files. Both share the same constraint:

- Pass `make test`
- Pass `make lint`
- Not add dependencies beyond `gopkg.in/yaml.v3`

## Development

```bash
make build      # Build validator binary
make build-scan # Build scanner binary
make validate   # Validate all examples against validator
make test       # Run Go tests (validator + scanner)
make lint       # go vet + JSON schema syntax + symlink integrity
make fmt        # Format Go code
make fmt-check  # Check Go formatting (CI)
make check      # Full CI: lint + fmt-check + test + validate
```

## Pull Requests

- One logical change per PR
- Update `CHANGELOG.md` under `[Unreleased]`
- Update examples if schema changes affect them
- `make check` must pass
- Commits must be signed (GPG or SSH) — branch rulesets enforce this

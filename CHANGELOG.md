# Changelog

## [0.1.0] - 2026-12-16

### Added
- `adcs-audit` command for exported AD CS certificate templates in JSON and CSV.
- JSON input as one template object, a list of templates or `{"templates": [...]}`.
- CSV input with template column names and multiple principals or EKUs per cell.
- ESC-style checks: open enrollment, manager approval disabled, enrollee
  supplies subject, dangerous EKUs, any-purpose and missing EKU, and the ESC1
  combination.
- Text and JSON output with `schema_version` 1.

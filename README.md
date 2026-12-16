# adcs-audit

Audit exported Active Directory Certificate Services (AD CS) certificate
templates offline. Read JSON or CSV template exports and report ESC-style
risky configuration: open enrollment, manager approval disabled, an enrollee
that supplies the subject, dangerous extended key usages (EKU), any-purpose or
missing EKU, and the ESC1 combination of these settings.

## Install

```console
$ python -m pip install -e .
$ adcs-audit --version
adcs-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library.

## Usage

```console
$ adcs-audit [--input auto|json|csv] [--format text|json] FILE ...
```

Example with the included JSON and CSV files:

```console
$ adcs-audit examples/templates.json examples/legacy.csv
Findings:
  [critical] esc1_enrollee_supplies_subject CorpUser: ESC1: the enrollee supplies the subject, manager approval is disabled, enrollment is open and the EKU allows client authentication
  [critical] esc1_enrollee_supplies_subject LegacySmartcard: ESC1: the enrollee supplies the subject, manager approval is disabled, enrollment is open and the EKU allows client authentication
  [high] dangerous_eku CorpUser: EKU Client Authentication (1.3.6.1.5.5.7.3.2) allows logon with the certificate
  [high] dangerous_eku CorpUser: EKU Smart Card Logon (1.3.6.1.4.1.311.20.2.2) allows domain logon with the certificate
  [high] enrollee_supplies_subject CorpUser: the enrollee supplies the subject; any name can be requested in the certificate
  [high] manager_approval_disabled CorpUser: manager approval is not required; a request is issued without review
  [high] open_enrollment CorpUser: 'Domain Users' can enroll; this is a broad principal (open enrollment)
  [high] dangerous_eku EnrollmentAgent: EKU Certificate Request Agent (1.3.6.1.4.1.311.20.2.1) allows enrollment on behalf of other users (ESC3)
  [high] manager_approval_disabled EnrollmentAgent: manager approval is not required; a request is issued without review
  [high] dangerous_eku LegacySmartcard: EKU Smart Card Logon (1.3.6.1.4.1.311.20.2.2) allows domain logon with the certificate
  [high] enrollee_supplies_subject LegacySmartcard: the enrollee supplies the subject; any name can be requested in the certificate
  [high] manager_approval_disabled LegacySmartcard: manager approval is not required; a request is issued without review
  [high] open_enrollment LegacySmartcard: 'Authenticated Users' can enroll; this is a broad principal (open enrollment)
  [high] manager_approval_disabled LegacyVPN: manager approval is not required; a request is issued without review
  [high] missing_eku LegacyVPN: the template has no extended key usage; any purpose is allowed
  [high] dangerous_eku RestrictedAdmin: EKU Client Authentication (1.3.6.1.5.5.7.3.2) allows logon with the certificate
  [high] open_enrollment WebServer: 'Domain Computers' can enroll; this is a broad principal (open enrollment)

Summary: 2 critical, 15 high, 0 medium, 0 low - 17 finding(s)
```

The command exits with 1 because it found critical or high findings. Input
with no findings prints `No findings.` and exits 0. Findings are sorted by
severity, then by template name and code.

`--format json` prints a document with `schema_version` 1, the `findings` list
and a `summary`. One finding object looks like this:

```json
{
  "code": "esc1_enrollee_supplies_subject",
  "severity": "critical",
  "template": "CorpUser",
  "message": "ESC1: the enrollee supplies the subject, manager approval is disabled, enrollment is open and the EKU allows client authentication"
}
```

For the example files the summary is
`{"critical": 2, "high": 15, "medium": 0, "low": 0, "total": 17}`.

## Input formats

A template has these fields. Unknown fields are ignored.

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `name` | string | file stem | Template name used in findings. An empty value uses the default. |
| `enroll_principals` | list of strings or string | empty | Principals that can enroll. In a string, separate names with `;` or `\|`. |
| `eku` | list of strings or string | empty | Extended key usage names or OIDs. In a string, separate entries with `;` or `\|`. |
| `manager_approval` | boolean | false | Whether manager approval is required. |
| `enrollee_supplies_subject` | boolean | false | Whether the enrollee can supply the subject. |

Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`,
`enabled`/`disabled`, `required`/`optional`, `required`/`not required` and
`none` (case-insensitive). An empty value uses the default.

### JSON

One of these shapes:

- A list of template objects.
- An object with a `templates` list: `{"templates": [{...}, ...]}`.
- One template object.

### CSV

The header must contain at least one template field name (case-insensitive).
Empty cells use the default. A blank or missing `name` uses the file stem.
Extra columns are ignored.

```csv
name,enroll_principals,eku,manager_approval,enrollee_supplies_subject
LegacySmartcard,Authenticated Users,Smart Card Logon,no,yes
```

File format detection uses the `.json` and `.csv` extensions and then the
content. Use `--input` for other names.

## Checks

| Code | Severity | Condition |
| --- | --- | --- |
| `open_enrollment` | high | A broad principal is in `enroll_principals`. One finding per principal. |
| `manager_approval_disabled` | high | `manager_approval` is false. |
| `enrollee_supplies_subject` | high | `enrollee_supplies_subject` is true. |
| `missing_eku` | high | `eku` is empty; the template allows any purpose. |
| `dangerous_eku` | high | An EKU allows logon or enrollment on behalf of others. |
| `any_purpose_eku` | high | The EKU Any Purpose (`2.5.29.37.0`) is present (ESC2). |
| `esc1_enrollee_supplies_subject` | critical | `enrollee_supplies_subject` is true, `manager_approval` is false, a broad principal can enroll, and the EKU allows client authentication (or is empty). |

Broad principals (case-insensitive) are `Everyone`, `Authenticated Users`,
`NT AUTHORITY\Authenticated Users`, `Domain Users`, `Users`, `BUILTIN\Users`,
`Domain Computers`, `Guest`, `Guests`, `BUILTIN\Guests`, `Anonymous Logon`,
`NT AUTHORITY\Anonymous Logon`, SIDs `S-1-1-0`, `S-1-5-11`, `S-1-5-32-545`,
`S-1-5-32-546` and `S-1-5-7`, and domain SIDs that end in `-513` (Domain
Users) or `-515` (Domain Computers). `Domain Admins` and named groups are not
broad.

EKU entries are matched as OIDs or as these names, case-insensitive:

| Name | OID | Result |
| --- | --- | --- |
| `Client Authentication` | `1.3.6.1.5.5.7.3.2` | `dangerous_eku` |
| `Smart Card Logon` | `1.3.6.1.4.1.311.20.2.2` | `dangerous_eku` |
| `PKINIT Client Authentication` | `1.3.6.1.5.2.3.4` | `dangerous_eku` |
| `Certificate Request Agent`, `Enrollment Agent` | `1.3.6.1.4.1.311.20.2.1` | `dangerous_eku` (ESC3) |
| `Any Purpose` | `2.5.29.37.0` | `any_purpose_eku` (ESC2) |

Other OIDs and names, such as Server Authentication (`1.3.6.1.5.5.7.3.1`),
are ignored. Duplicate EKUs are reported once. `missing_eku` uses the raw
`eku` list: an empty list means the template has no EKU extension.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, invalid JSON, invalid CSV, invalid field value, unknown format or bad arguments. |

## Limits

- The tool reads plain JSON and CSV exports only. It does not query Active
  Directory, LDAP or AD CS, and it does not parse certificate template
  objects from the configuration partition, `.inf` template files or LDIF
  dumps. Export the template fields first.
- Only the checks in the table are made. CA-level settings such as
  `EDITF_ATTRIBUTESUBJECTALTNAME2` (ESC6), ACLs on templates and OIDs (ESC4,
  ESC5), certificate mapping (ESC9, ESC10), relay settings (ESC8, ESC11) and
  enrollment agent restrictions (ESC3.2) are out of scope.
- `manager_approval` and `enrollee_supplies_subject` default to false when the
  field is absent. This matches the AD CS default for manager approval, but an
  export that omits the field cannot show that a setting is enabled.
- Broad principals are matched by name and by SID pattern. Account SID RIDs
  `-513` and `-515` are treated as Domain Users and Domain Computers; custom
  groups with these names are not distinguished from the built-in groups.
- Template names are not unique in Active Directory. Two templates with the
  same name produce findings with the same template field.
- The rule table is static and heuristic. A finding shows a risky
  configuration in the export, not an exploited path.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=adcs_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12 on branches and on `v*`
tags. The `Release` workflow checks the tag against `pyproject.toml`, builds
the wheel and sdist, and creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).

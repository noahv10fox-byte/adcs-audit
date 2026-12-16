"""Audit AD CS certificate template exports from JSON and CSV files offline."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")

OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
OID_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
OID_PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
OID_CERTIFICATE_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
OID_ANY_PURPOSE = "2.5.29.37.0"

EKU_ALIASES: dict[str, str] = {
    "client authentication": OID_CLIENT_AUTH,
    "smart card logon": OID_SMART_CARD_LOGON,
    "pkinit client authentication": OID_PKINIT_CLIENT_AUTH,
    "certificate request agent": OID_CERTIFICATE_REQUEST_AGENT,
    "enrollment agent": OID_CERTIFICATE_REQUEST_AGENT,
    "any purpose": OID_ANY_PURPOSE,
    "anypurpose": OID_ANY_PURPOSE,
}

EKU_RULES: dict[str, tuple[str, str]] = {
    OID_CLIENT_AUTH: (
        "dangerous_eku",
        "EKU Client Authentication (1.3.6.1.5.5.7.3.2) allows logon with the certificate",
    ),
    OID_SMART_CARD_LOGON: (
        "dangerous_eku",
        "EKU Smart Card Logon (1.3.6.1.4.1.311.20.2.2) allows domain logon with the certificate",
    ),
    OID_PKINIT_CLIENT_AUTH: (
        "dangerous_eku",
        "EKU PKINIT Client Authentication (1.3.6.1.5.2.3.4) allows domain logon with the "
        "certificate",
    ),
    OID_CERTIFICATE_REQUEST_AGENT: (
        "dangerous_eku",
        "EKU Certificate Request Agent (1.3.6.1.4.1.311.20.2.1) allows enrollment on behalf of "
        "other users (ESC3)",
    ),
    OID_ANY_PURPOSE: (
        "any_purpose_eku",
        "EKU Any Purpose (2.5.29.37.0) allows any use of the certificate (ESC2)",
    ),
}
CLIENT_AUTH_OIDS = frozenset(
    {OID_CLIENT_AUTH, OID_SMART_CARD_LOGON, OID_PKINIT_CLIENT_AUTH, OID_ANY_PURPOSE}
)

BROAD_PRINCIPALS = frozenset(
    {
        "everyone",
        "authenticated users",
        "nt authority\\authenticated users",
        "domain users",
        "users",
        "builtin\\users",
        "domain computers",
        "guest",
        "guests",
        "builtin\\guests",
        "anonymous logon",
        "nt authority\\anonymous logon",
    }
)
BROAD_SIDS = frozenset({"s-1-1-0", "s-1-5-11", "s-1-5-32-545", "s-1-5-32-546"})
BROAD_SID_SUFFIXES = ("-513", "-515")
ANONYMOUS_SIDS = frozenset({"s-1-5-7"})

TRUE_WORDS = frozenset({"1", "true", "yes", "enabled", "on", "required"})
FALSE_WORDS = frozenset(
    {"0", "false", "no", "disabled", "off", "optional", "none", "not required", "notrequired"}
)
TEMPLATE_FIELDS = frozenset(
    {"name", "enroll_principals", "eku", "manager_approval", "enrollee_supplies_subject"}
)


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class Template:
    name: str
    enroll_principals: list[str] = field(default_factory=list)
    eku: list[str] = field(default_factory=list)
    manager_approval: bool = False
    enrollee_supplies_subject: bool = False


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    template: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "template": self.template,
            "message": self.message,
        }


def normalize_eku(value: str) -> str | None:
    """Map an EKU name or OID to a known OID. Unknown EKUs return None."""
    key = value.strip().lower()
    if not key:
        return None
    if key in EKU_ALIASES:
        return EKU_ALIASES[key]
    if key in EKU_RULES:
        return key
    return None


def is_broad_principal(principal: str) -> bool:
    """Return True for principals that represent broad or anonymous enrollment."""
    key = re.sub(r"\s+", " ", principal.strip().lower())
    if key in ANONYMOUS_SIDS:
        return True
    if key in BROAD_PRINCIPALS or key in BROAD_SIDS:
        return True
    return key.startswith("s-1-") and key.endswith(BROAD_SID_SUFFIXES)


def _split_list(value: object, field_name: str, context: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [part.strip() for part in re.split(r"[;|]", value)]
        return [item for item in items if item]
    if isinstance(value, list):
        items = []
        for entry in value:
            if not isinstance(entry, str):
                raise AuditError(f"{context}: invalid {field_name} entry {entry!r}")
            stripped = entry.strip()
            if stripped:
                items.append(stripped)
        return items
    raise AuditError(f"{context}: invalid {field_name} value")


def _parse_bool(value: object, field_name: str, context: str, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise AuditError(f"{context}: invalid {field_name} value {value!r}")
    if isinstance(value, str):
        word = re.sub(r"\s+", " ", value.strip().lower())
        if not word:
            return default
        if word in TRUE_WORDS:
            return True
        if word in FALSE_WORDS:
            return False
    raise AuditError(f"{context}: invalid {field_name} value {value!r}")


def build_template(
    mapping: Mapping[str, object],
    default_name: str,
    context: str,
) -> Template:
    """Build and validate one template from a mapping of field names to raw values."""
    lowered: dict[str, object] = {}
    for key, raw in mapping.items():
        lowered[str(key).strip().lower()] = raw
    if not any(key in TEMPLATE_FIELDS for key in lowered):
        raise AuditError(f"{context}: template has no recognized fields")
    raw_name = lowered.get("name")
    name = default_name
    if raw_name is not None:
        if not isinstance(raw_name, str):
            raise AuditError(f"{context}: invalid name value {raw_name!r}")
        if raw_name.strip():
            name = raw_name.strip()
    return Template(
        name=name,
        enroll_principals=_split_list(
            lowered.get("enroll_principals"), "enroll_principals", context
        ),
        eku=_split_list(lowered.get("eku"), "eku", context),
        manager_approval=_parse_bool(
            lowered.get("manager_approval"), "manager_approval", context, False
        ),
        enrollee_supplies_subject=_parse_bool(
            lowered.get("enrollee_supplies_subject"),
            "enrollee_supplies_subject",
            context,
            False,
        ),
    )


def parse_templates_json(text: str, source: str, default_name: str) -> list[Template]:
    """Parse one template object, a list of templates or an object with a templates list."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"{source}: invalid JSON: {exc.msg}") from exc
    if isinstance(data, Mapping) and "templates" in data:
        raw_items = data["templates"]
        if not isinstance(raw_items, list):
            raise AuditError(f"{source}: 'templates' must be a list")
        items: list[object] = raw_items
    elif isinstance(data, list):
        items = data
    elif isinstance(data, Mapping):
        items = [data]
    else:
        raise AuditError(f"{source}: cannot find certificate templates")
    templates: list[Template] = []
    for number, item in enumerate(items, start=1):
        context = f"{source}: template {number}"
        if not isinstance(item, Mapping):
            raise AuditError(f"{context}: template is not an object")
        templates.append(build_template(item, default_name, context))
    return templates


def parse_templates_csv(text: str, source: str, default_name: str) -> list[Template]:
    """Parse CSV rows with template field names in the header."""
    reader = csv.reader(io.StringIO(text))
    header: list[str] | None = None
    templates: list[Template] = []
    number = 0
    for row in reader:
        if not row or not any(cell.strip() for cell in row):
            continue
        if header is None:
            header = [cell.strip().lower() for cell in row]
            if not any(column in TEMPLATE_FIELDS for column in header):
                raise AuditError(f"{source}: CSV needs a header with at least one template column")
            continue
        mapping: dict[str, object] = {}
        for position, column in enumerate(header):
            if column and position < len(row):
                mapping[column] = row[position]
        number += 1
        templates.append(build_template(mapping, default_name, f"{source}: template {number}"))
    if header is None:
        raise AuditError(f"{source}: empty CSV")
    return templates


def detect_format(source: str, text: str) -> str:
    """Detect json or csv from the file extension and then from the content."""
    suffix = Path(source).suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".csv":
        return "csv"
    stripped = text.strip()
    if not stripped:
        raise AuditError(f"{source}: cannot detect format of empty file")
    if stripped.startswith(("[", "{")):
        return "json"
    return "csv"


def audit_template(template: Template) -> list[Finding]:
    """Run every ESC-style check on one template."""
    findings: list[Finding] = []

    def add(code: str, severity: str, message: str) -> None:
        findings.append(Finding(code, severity, template.name, message))

    broad = [principal for principal in template.enroll_principals if is_broad_principal(principal)]
    for principal in broad:
        add(
            "open_enrollment",
            "high",
            f"{principal!r} can enroll; this is a broad principal (open enrollment)",
        )
    if not template.manager_approval:
        add(
            "manager_approval_disabled",
            "high",
            "manager approval is not required; a request is issued without review",
        )
    if template.enrollee_supplies_subject:
        add(
            "enrollee_supplies_subject",
            "high",
            "the enrollee supplies the subject; any name can be requested in the certificate",
        )
    canonical_ekus: list[str] = []
    for entry in template.eku:
        canonical = normalize_eku(entry)
        if canonical is not None and canonical not in canonical_ekus:
            canonical_ekus.append(canonical)
    if not template.eku:
        add(
            "missing_eku",
            "high",
            "the template has no extended key usage; any purpose is allowed",
        )
    for canonical in canonical_ekus:
        code, message = EKU_RULES[canonical]
        add(code, "high", message)
    client_auth = not template.eku or any(oid in CLIENT_AUTH_OIDS for oid in canonical_ekus)
    if (
        template.enrollee_supplies_subject
        and not template.manager_approval
        and broad
        and client_auth
    ):
        add(
            "esc1_enrollee_supplies_subject",
            "critical",
            "ESC1: the enrollee supplies the subject, manager approval is disabled, "
            "enrollment is open and the EKU allows client authentication",
        )
    return findings


def audit_templates(templates: Sequence[Template]) -> list[Finding]:
    findings: list[Finding] = []
    for template in templates:
        findings.extend(audit_template(template))
    return findings


def audit_text(
    text: str, fmt: str, source: str = "<input>", default_name: str = "<input>"
) -> list[Finding]:
    """Parse text in the given format and audit the templates."""
    if fmt == "json":
        templates = parse_templates_json(text, source, default_name)
    elif fmt == "csv":
        templates = parse_templates_csv(text, source, default_name)
    else:
        raise AuditError(f"{source}: unknown input format {fmt!r}")
    return audit_templates(templates)


def audit_file(path: str, fmt: str = "auto") -> list[Finding]:
    """Read a file, detect its format when needed and audit its templates."""
    path_obj = Path(path)
    name = path_obj.name
    try:
        text = path_obj.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    selected = detect_format(name, text) if fmt == "auto" else fmt
    return audit_text(text, selected, name, path_obj.stem)

"""Tests for adcs-audit checks, parsers and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from adcs_audit import __version__
from adcs_audit.cli import main
from adcs_audit.core import (
    OID_ANY_PURPOSE,
    OID_CERTIFICATE_REQUEST_AGENT,
    OID_CLIENT_AUTH,
    OID_PKINIT_CLIENT_AUTH,
    OID_SMART_CARD_LOGON,
    AuditError,
    Template,
    audit_file,
    audit_template,
    audit_templates,
    audit_text,
    build_template,
    detect_format,
    is_broad_principal,
    normalize_eku,
    parse_templates_csv,
    parse_templates_json,
)


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def test_esc1_combination_is_critical() -> None:
    template = Template(
        name="CorpUser",
        enroll_principals=["Domain Users"],
        eku=["Client Authentication"],
        manager_approval=False,
        enrollee_supplies_subject=True,
    )
    findings = audit_template(template)
    assert [(f.code, f.severity) for f in findings] == [
        ("open_enrollment", "high"),
        ("manager_approval_disabled", "high"),
        ("enrollee_supplies_subject", "high"),
        ("dangerous_eku", "high"),
        ("esc1_enrollee_supplies_subject", "critical"),
    ]
    assert findings[0].message == (
        "'Domain Users' can enroll; this is a broad principal (open enrollment)"
    )
    esc1 = findings[-1]
    assert esc1.template == "CorpUser"
    assert esc1.message.startswith("ESC1: ")
    assert esc1.to_dict() == {
        "code": "esc1_enrollee_supplies_subject",
        "severity": "critical",
        "template": "CorpUser",
        "message": esc1.message,
    }


@pytest.mark.parametrize(
    "overrides",
    [
        {"manager_approval": True},
        {"enrollee_supplies_subject": False},
        {"enroll_principals": ["Domain Admins"]},
        {"eku": ["1.3.6.1.5.5.7.3.1"]},
    ],
)
def test_esc1_requires_all_conditions(overrides: dict[str, object]) -> None:
    values: dict[str, object] = {
        "name": "T",
        "enroll_principals": ["Everyone"],
        "eku": ["Client Authentication"],
        "manager_approval": False,
        "enrollee_supplies_subject": True,
    }
    values.update(overrides)
    template = Template(**values)  # type: ignore[arg-type]
    assert "esc1_enrollee_supplies_subject" not in codes(audit_template(template))


def test_esc1_with_missing_or_any_purpose_eku() -> None:
    missing = Template("T", ["Everyone"], [], False, True)
    assert [(f.code, f.severity) for f in audit_template(missing)] == [
        ("open_enrollment", "high"),
        ("manager_approval_disabled", "high"),
        ("enrollee_supplies_subject", "high"),
        ("missing_eku", "high"),
        ("esc1_enrollee_supplies_subject", "critical"),
    ]
    any_purpose = Template("T", ["Everyone"], ["Any Purpose"], False, True)
    assert [(f.code, f.severity) for f in audit_template(any_purpose)] == [
        ("open_enrollment", "high"),
        ("manager_approval_disabled", "high"),
        ("enrollee_supplies_subject", "high"),
        ("any_purpose_eku", "high"),
        ("esc1_enrollee_supplies_subject", "critical"),
    ]
    privileged = Template("T", ["Domain Admins"], ["Any Purpose"], False, True)
    assert codes(audit_template(privileged)) == [
        "manager_approval_disabled",
        "enrollee_supplies_subject",
        "any_purpose_eku",
    ]


def test_safe_template_is_clean() -> None:
    template = Template(
        name="RestrictedAdmin",
        enroll_principals=["Domain Admins"],
        eku=["1.3.6.1.5.5.7.3.1", "Server Authentication"],
        manager_approval=True,
        enrollee_supplies_subject=False,
    )
    assert audit_template(template) == []
    assert audit_templates([]) == []


@pytest.mark.parametrize(
    "principal",
    [
        "Everyone",
        "Authenticated Users",
        "NT AUTHORITY\\Authenticated Users",
        "Domain Users",
        "domain users",
        "Users",
        "BUILTIN\\Users",
        "Domain Computers",
        "Guest",
        "Guests",
        "Anonymous Logon",
        "s-1-1-0",
        "S-1-5-11",
        "s-1-5-32-545",
        "s-1-5-32-546",
        "s-1-5-7",
        "S-1-5-21-1000-2000-3000-513",
        "S-1-5-21-1-2-3-515",
    ],
)
def test_broad_principals(principal: str) -> None:
    assert is_broad_principal(principal)


@pytest.mark.parametrize(
    "principal",
    ["Domain Admins", "Helpdesk", "S-1-5-32-544", "VPN Users", "WebAdmins", " "],
)
def test_privileged_or_named_principals_are_not_broad(principal: str) -> None:
    assert not is_broad_principal(principal)


def test_normalize_eku() -> None:
    assert normalize_eku(" Client Authentication ") == OID_CLIENT_AUTH
    assert normalize_eku("1.3.6.1.5.5.7.3.2") == OID_CLIENT_AUTH
    assert normalize_eku("smart card logon") == OID_SMART_CARD_LOGON
    assert normalize_eku("PKINIT Client Authentication") == OID_PKINIT_CLIENT_AUTH
    assert normalize_eku("Enrollment Agent") == OID_CERTIFICATE_REQUEST_AGENT
    assert normalize_eku("Any Purpose") == OID_ANY_PURPOSE
    assert normalize_eku("Server Authentication") is None
    assert normalize_eku("   ") is None


def test_dangerous_and_duplicate_ekus() -> None:
    template = Template(
        name="Agent",
        enroll_principals=["Helpdesk"],
        eku=[
            "Certificate Request Agent",
            "certificate request agent",
            "2.5.29.37.0",
            "Smart Card Logon",
            "1.3.6.1.5.2.3.4",
        ],
        manager_approval=True,
    )
    findings = audit_template(template)
    assert [(f.code, f.severity) for f in findings] == [
        ("dangerous_eku", "high"),
        ("any_purpose_eku", "high"),
        ("dangerous_eku", "high"),
        ("dangerous_eku", "high"),
    ]
    assert "ESC3" in findings[0].message
    assert "ESC2" in findings[1].message
    assert "Smart Card Logon" in findings[2].message
    assert "PKINIT" in findings[3].message


def test_build_template_defaults_and_parsing() -> None:
    assert build_template({"Name": "  CorpUser  "}, "fallback", "ctx") == Template(name="CorpUser")
    fallback = build_template({"eku": "Client Authentication|Smart Card Logon"}, "export", "ctx")
    assert fallback.name == "export"
    assert fallback.eku == ["Client Authentication", "Smart Card Logon"]
    assert fallback.manager_approval is False
    assert fallback.enrollee_supplies_subject is False
    full = build_template(
        {
            "name": "   ",
            "enroll_principals": [" Domain Users ", "", "Helpdesk"],
            "eku": "any purpose; 1.3.6.1.5.5.7.3.2",
            "manager_approval": "not required",
            "enrollee_supplies_subject": 1,
        },
        "fallback",
        "ctx",
    )
    assert full.name == "fallback"
    assert full.enroll_principals == ["Domain Users", "Helpdesk"]
    assert full.eku == ["any purpose", "1.3.6.1.5.5.7.3.2"]
    assert full.manager_approval is False
    assert full.enrollee_supplies_subject is True
    words = build_template(
        {"name": "T", "manager_approval": "Required", "enrollee_supplies_subject": "TRUE"},
        "f",
        "c",
    )
    assert words.manager_approval is True
    assert words.enrollee_supplies_subject is True
    empty = build_template({"name": "T", "manager_approval": "", "eku": []}, "f", "c")
    assert empty.manager_approval is False
    assert empty.eku == []
    assert build_template({"name": "T", "enrollee_supplies_subject": 0}, "f", "c") == Template("T")


@pytest.mark.parametrize(
    ("mapping", "match"),
    [
        ({}, "template has no recognized fields"),
        ({"name": 5}, "invalid name value"),
        ({"enroll_principals": {"a": 1}}, "invalid enroll_principals value"),
        ({"enroll_principals": ["ok", 5]}, "invalid enroll_principals entry"),
        ({"eku": 5}, "invalid eku value"),
        ({"eku": [["x"]]}, "invalid eku entry"),
        ({"manager_approval": "maybe"}, "invalid manager_approval value"),
        ({"manager_approval": 2}, "invalid manager_approval value"),
        ({"enrollee_supplies_subject": ["yes"]}, "invalid enrollee_supplies_subject value"),
    ],
)
def test_build_template_errors(mapping: dict[str, object], match: str) -> None:
    with pytest.raises(AuditError, match=match):
        build_template(mapping, "fallback", "ctx")


def test_parse_templates_json_shapes() -> None:
    items = [
        {
            "name": "CorpUser",
            "enroll_principals": ["Domain Users"],
            "eku": ["Client Authentication"],
        },
        {"enroll_principals": "Everyone|Helpdesk", "manager_approval": True},
    ]
    for text in (json.dumps(items), json.dumps({"templates": items})):
        templates = parse_templates_json(text, "templates.json", "export")
        assert templates == [
            Template("CorpUser", ["Domain Users"], ["Client Authentication"], False, False),
            Template("export", ["Everyone", "Helpdesk"], [], True, False),
        ]
    single = parse_templates_json('{"name": "Solo", "eku": "Any Purpose"}', "one.json", "one")
    assert single == [Template("Solo", [], ["Any Purpose"], False, False)]
    assert parse_templates_json("[]", "templates.json", "x") == []
    assert parse_templates_json('{"templates": []}', "templates.json", "x") == []


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("{broken", "invalid JSON"),
        ('"text"', "cannot find certificate templates"),
        ("42", "cannot find certificate templates"),
        ('{"templates": {}}', "'templates' must be a list"),
        ('{"templates": ["bad"]}', "template 1: template is not an object"),
        ('[{"name": "T"}, 5]', "template 2: template is not an object"),
        ('[{"other": 1}]', "template 1: template has no recognized fields"),
        ('{"templates": [{"name": "T", "eku": 5}]}', "template 1: invalid eku value"),
    ],
)
def test_parse_templates_json_errors(text: str, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        parse_templates_json(text, "t.json", "export")


def test_parse_templates_csv() -> None:
    text = (
        "name,enroll_principals,eku,manager_approval,enrollee_supplies_subject,note\n"
        "LegacySmartcard,Authenticated Users,Smart Card Logon,no,yes,x\n"
        ',Everyone;Helpdesk,"Client Authentication;Smart Card Logon",Required,0,\n'
        "\n"
        "Plain,Domain Admins,,yes,no,\n"
    )
    templates = parse_templates_csv(text, "legacy.csv", "export")
    assert templates == [
        Template("LegacySmartcard", ["Authenticated Users"], ["Smart Card Logon"], False, True),
        Template(
            "export",
            ["Everyone", "Helpdesk"],
            ["Client Authentication", "Smart Card Logon"],
            True,
            False,
        ),
        Template("Plain", ["Domain Admins"], [], True, False),
    ]
    findings = audit_templates(templates)
    assert [(f.template, f.code) for f in findings] == [
        ("LegacySmartcard", "open_enrollment"),
        ("LegacySmartcard", "manager_approval_disabled"),
        ("LegacySmartcard", "enrollee_supplies_subject"),
        ("LegacySmartcard", "dangerous_eku"),
        ("LegacySmartcard", "esc1_enrollee_supplies_subject"),
        ("export", "open_enrollment"),
        ("export", "dangerous_eku"),
        ("export", "dangerous_eku"),
        ("Plain", "missing_eku"),
    ]


def test_parse_templates_csv_errors() -> None:
    with pytest.raises(AuditError, match="empty CSV"):
        parse_templates_csv("  \n\n", "legacy.csv", "x")
    with pytest.raises(AuditError, match="needs a header with at least one template column"):
        parse_templates_csv("host,status\nDC01,up\n", "legacy.csv", "x")
    with pytest.raises(
        AuditError, match="legacy.csv: template 1: invalid manager_approval value 'maybe'"
    ):
        parse_templates_csv("name,manager_approval\nT,maybe\n", "legacy.csv", "x")
    with pytest.raises(
        AuditError, match="legacy.csv: template 1: invalid enrollee_supplies_subject value"
    ):
        parse_templates_csv("name,enrollee_supplies_subject\nT,perhaps\n", "legacy.csv", "x")
    assert parse_templates_csv("name\n\n", "legacy.csv", "x") == []


def test_detect_format() -> None:
    assert detect_format("templates.json", "") == "json"
    assert detect_format("templates.csv", "") == "csv"
    assert detect_format("export.txt", '[{"name": "T"}]') == "json"
    assert detect_format("export.txt", '{"templates": []}') == "json"
    assert detect_format("export.txt", "name,eku\nT,\n") == "csv"
    with pytest.raises(AuditError, match="cannot detect format of empty file"):
        detect_format("export.txt", "  \n")


def test_audit_text_and_file_overrides_errors(tmp_path: Path) -> None:
    text = (
        '{"name": "CorpUser", "enroll_principals": ["Domain Users"], '
        '"eku": ["Client Authentication"], "enrollee_supplies_subject": true}'
    )
    findings = audit_text(text, "json", "x.json", "x")
    assert codes(findings) == [
        "open_enrollment",
        "manager_approval_disabled",
        "enrollee_supplies_subject",
        "dangerous_eku",
        "esc1_enrollee_supplies_subject",
    ]
    with pytest.raises(AuditError, match="unknown input format"):
        audit_text(text, "xml", "x.xml")
    dummy = tmp_path / "dummy.json"
    dummy.write_text(text, encoding="utf-8")
    with pytest.raises(AuditError, match="unknown input format"):
        audit_file(str(dummy), "xml")
    notes = tmp_path / "notes.txt"
    notes.write_text('{"enroll_principals": ["Everyone"]}\n', encoding="utf-8")
    defaults = audit_file(str(notes))
    assert [f.template for f in defaults] == ["notes", "notes", "notes"]
    assert codes(audit_file(str(notes), "json")) == [
        "open_enrollment",
        "manager_approval_disabled",
        "missing_eku",
    ]
    mismatched = tmp_path / "table.json"
    mismatched.write_text("name,eku\nT,Any Purpose\n", encoding="utf-8")
    assert codes(audit_file(str(mismatched), "csv")) == [
        "manager_approval_disabled",
        "any_purpose_eku",
    ]
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.json"))
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    templates = tmp_path / "templates.json"
    templates.write_text(
        json.dumps(
            {
                "templates": [
                    {
                        "name": "CorpUser",
                        "enroll_principals": ["Domain Users"],
                        "eku": ["Client Authentication"],
                        "enrollee_supplies_subject": True,
                    },
                    {
                        "name": "RestrictedAdmin",
                        "enroll_principals": ["Domain Admins"],
                        "eku": "1.3.6.1.5.5.7.3.1",
                        "manager_approval": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    table = tmp_path / "legacy.csv"
    table.write_text(
        "name,enroll_principals,eku,manager_approval,enrollee_supplies_subject\n"
        "LegacySmartcard,Authenticated Users,Smart Card Logon,no,yes\n",
        encoding="utf-8",
    )
    assert main([str(table), str(templates)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("Findings:\n")
    assert (
        "  [critical] esc1_enrollee_supplies_subject CorpUser: ESC1: the enrollee supplies the "
        "subject, manager approval is disabled, enrollment is open and the EKU allows client "
        "authentication" in out
    )
    assert "  [critical] esc1_enrollee_supplies_subject LegacySmartcard: ESC1: " in out
    assert (
        "  [high] dangerous_eku CorpUser: EKU Client Authentication (1.3.6.1.5.5.7.3.2) "
        "allows logon with the certificate" in out
    )
    assert (
        "  [high] enrollee_supplies_subject CorpUser: the enrollee supplies the subject; "
        "any name can be requested in the certificate" in out
    )
    assert (
        "  [high] manager_approval_disabled CorpUser: manager approval is not required; "
        "a request is issued without review" in out
    )
    assert (
        "  [high] open_enrollment CorpUser: 'Domain Users' can enroll; "
        "this is a broad principal (open enrollment)" in out
    )
    assert "EKU Smart Card Logon (1.3.6.1.4.1.311.20.2.2)" in out
    assert "Summary: 2 critical, 8 high, 0 medium, 0 low - 10 finding(s)" in out
    assert "RestrictedAdmin" not in out

    assert main([str(templates), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"][0] == {
        "code": "esc1_enrollee_supplies_subject",
        "severity": "critical",
        "template": "CorpUser",
        "message": "ESC1: the enrollee supplies the subject, manager approval is disabled, "
        "enrollment is open and the EKU allows client authentication",
    }
    assert payload["findings"][1]["code"] == "dangerous_eku"
    assert payload["findings"][1]["template"] == "CorpUser"
    assert payload["summary"] == {"critical": 1, "high": 4, "medium": 0, "low": 0, "total": 5}


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps(
            {
                "name": "RestrictedAdmin",
                "enroll_principals": ["Domain Admins"],
                "eku": ["1.3.6.1.5.5.7.3.1"],
                "manager_approval": True,
            }
        ),
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    assert main([str(bad)]) == 2
    err = capsys.readouterr().err
    assert "adcs-audit: error:" in err
    assert "invalid JSON" in err
    assert main([str(tmp_path / "missing.json")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_input_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    table = tmp_path / "export.dat"
    table.write_text("name,eku\nLegacy,Any Purpose\n", encoding="utf-8")
    assert main([str(table), "--input", "csv"]) == 1
    out = capsys.readouterr().out
    assert (
        "  [high] any_purpose_eku Legacy: EKU Any Purpose (2.5.29.37.0) "
        "allows any use of the certificate (ESC2)" in out
    )
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "adcs-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "adcs_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "adcs-audit 0.1.0" in completed.stdout

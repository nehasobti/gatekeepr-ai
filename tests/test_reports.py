"""Unit tests for report generation (JSON, Markdown, HTML, SARIF)."""

import json
from pathlib import Path

from gatekeeper.config import BanditConfig, SemgrepConfig
from gatekeeper.engine.merge import merge_and_dedupe_findings
from gatekeeper.models import (
    AuditMetadata,
    AuditResult,
    AuditSummary,
    Category,
    Confidence,
    Finding,
    Severity,
    Verdict,
)
from gatekeeper.report import (
    generate_html_report,
    generate_json_report,
    generate_markdown_content,
    generate_markdown_report,
    generate_sarif_report,
)
from gatekeeper.report.html import generate_html_content
from gatekeeper.report.sarif import generate_sarif_dict
from gatekeeper.scanners.bandit import BanditScanner
from gatekeeper.scanners.semgrep import SemgrepScanner


def create_sample_result() -> AuditResult:
    f = Finding.create(
        file="src/app.py",
        start_line=12,
        end_line=12,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        owasp="A03:2021 Injection",
        cwe="CWE-89",
        title="SQL Injection vulnerability",
        explanation="Direct user input in SQL statement.",
        suggested_fix="Use parameterized queries.",
        source=["claude"],
    )
    return AuditResult(
        verdict=Verdict.FAIL,
        findings=[f],
        summary=AuditSummary.from_findings([f]),
        metadata=AuditMetadata(
            tool_version="0.1.0",
            prompt_version="1.0.0",
            model="claude-sonnet-latest",
            duration_seconds=1.23,
            input_tokens=1000,
            output_tokens=200,
            cached_tokens=400,
            estimated_cost_usd=0.0055,
        ),
    )


def test_markdown_report(tmp_path: Path) -> None:
    res = create_sample_result()
    content = generate_markdown_content(res)
    assert "## Gatekeeper AI Quality Gate: 🔴 **FAIL**" in content
    assert "SQL Injection vulnerability" in content
    assert "A03:2021" not in content or "src/app.py:12" in content

    out_file = tmp_path / "report.md"
    generate_markdown_report(res, out_file)
    assert out_file.exists()


def test_json_report(tmp_path: Path) -> None:
    res = create_sample_result()
    out_file = tmp_path / "report.json"
    generate_json_report(res, out_file)
    assert out_file.exists()

    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["verdict"] == "FAIL"
    assert len(data["findings"]) == 1
    assert data["findings"][0]["severity"] == "critical"


def test_html_report(tmp_path: Path) -> None:
    res = create_sample_result()
    out_file = tmp_path / "report.html"
    generate_html_report(res, out_file)
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "SQL Injection vulnerability" in content
    assert "filterFindings" in content


def test_sarif_report(tmp_path: Path) -> None:
    res = create_sample_result()
    out_file = tmp_path / "report.sarif"
    generate_sarif_report(res, out_file)
    assert out_file.exists()

    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Gatekeeper AI"
    assert len(run["results"]) == 1
    assert run["results"][0]["level"] == "error"
    assert (
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "src/app.py"
    )


def test_sarif_distinct_rule_ids_and_single_result_per_merged_finding() -> None:
    sqli = Finding.create(
        file="app/orders.py",
        start_line=23,
        end_line=24,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-89",
        title="SQL Injection via f-string",
        explanation="User input interpolated into SQL.",
        suggested_fix="Use parameterized SQL.",
        source=["claude"],
    )
    cmdi_claude = Finding.create(
        file="app/orders.py",
        start_line=30,
        end_line=31,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-78",
        title="OS Command Injection via shell=True",
        explanation="Unsanitized batch_name passed to shell.",
        suggested_fix="Pass list arguments with shell=False.",
        source=["claude"],
    )
    cmdi_bandit = Finding.create(
        file="app/orders.py",
        start_line=31,
        end_line=31,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-78",
        title="B602: Subprocess Popen With Shell Equals True",
        explanation="subprocess call with shell=True identified.",
        suggested_fix="",
        source=["bandit"],
    )

    merged = merge_and_dedupe_findings([[sqli, cmdi_claude], [cmdi_bandit]])
    result = AuditResult(
        verdict=Verdict.FAIL,
        findings=merged,
        summary=AuditSummary.from_findings(merged),
        metadata=AuditMetadata(),
    )
    sarif = generate_sarif_dict(result)
    run = sarif["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = run["results"]

    assert len(results) == 2
    assert "GK-INJECTION-CWE-89" in rules
    assert "GK-INJECTION-CWE-78" in rules
    assert rules["GK-INJECTION-CWE-89"]["name"] == "SQL Injection via f-string"
    assert rules["GK-INJECTION-CWE-78"]["name"] == "OS Command Injection via shell=True"
    assert {r["ruleId"] for r in results} == {"GK-INJECTION-CWE-89", "GK-INJECTION-CWE-78"}


def test_scanner_omits_bad_or_placeholder_fix_and_reports_omit_fix_section(tmp_path: Path) -> None:
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.subprocess-shell-true",
                    "path": "app/orders.py",
                    "start": {"line": 31},
                    "end": {"line": 31},
                    "extra": {
                        "message": "Found subprocess with shell=True.",
                        "severity": "ERROR",
                        "fix": "False",
                        "metadata": {"cwe": ["CWE-78"]},
                    },
                }
            ]
        }
    )
    semgrep_findings = SemgrepScanner(SemgrepConfig())._parse_json_output(semgrep_json, tmp_path)
    assert len(semgrep_findings) == 1
    assert semgrep_findings[0].suggested_fix == ""

    bandit_json = json.dumps(
        {
            "results": [
                {
                    "filename": "app/orders.py",
                    "line_number": 31,
                    "line_range": [31],
                    "test_id": "B602",
                    "test_name": "subprocess_popen_with_shell_equals_true",
                    "issue_text": "subprocess call with shell=True identified.",
                    "issue_severity": "HIGH",
                    "issue_confidence": "HIGH",
                    "issue_cwe": {"id": 78},
                }
            ]
        }
    )
    bandit_findings = BanditScanner(BanditConfig())._parse_json_output(bandit_json, tmp_path)
    assert len(bandit_findings) == 1
    assert bandit_findings[0].suggested_fix == ""

    res = AuditResult(
        verdict=Verdict.FAIL,
        findings=bandit_findings,
        summary=AuditSummary.from_findings(bandit_findings),
        metadata=AuditMetadata(),
    )
    html_out = generate_html_content(res)
    assert "Suggested Fix:" not in html_out
    sarif_out = generate_sarif_dict(res)
    assert "Suggested Fix:" not in sarif_out["runs"][0]["results"][0]["message"]["text"]

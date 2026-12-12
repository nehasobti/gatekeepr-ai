"""Unit and integration tests for the Gatekeeper AI evaluation suite."""

from __future__ import annotations

import io
import json
from pathlib import Path

import anthropic
import httpx2
import pytest
from pydantic import ValidationError
from rich.console import Console
from typer.testing import CliRunner

from gatekeeper.cli import app
from gatekeeper.config import GateConfig
from gatekeeper.eval.report import (
    MOCK_RUN_BANNER,
    print_eval_table,
    render_eval_markdown,
    write_eval_reports,
)
from gatekeeper.eval.schema import (
    CaseGroup,
    EvalCaseSpec,
    ExpectedFindingSpec,
    load_case_spec,
)
from gatekeeper.eval.scoring import (
    EvalReport,
    aggregate_scores,
    build_scanner_statuses,
    format_incomplete_banner,
    normalize_cwe,
    score_case,
)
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

runner = CliRunner()


def _make_vuln_spec(
    category: Category = Category.INJECTION,
    accepted_categories: list[Category] | None = None,
    cwe: str = "CWE-89",
) -> EvalCaseSpec:
    return EvalCaseSpec(
        id="case-vuln",
        group=CaseGroup.VULNERABILITY,
        language="python",
        description="Seeded vulnerability",
        expected_verdict=Verdict.FAIL,
        expected_finding=ExpectedFindingSpec(
            file="src/app.py",
            start_line=10,
            end_line=12,
            category=category,
            accepted_categories=accepted_categories,
            cwe=cwe,
        ),
    )


def _make_clean_spec() -> EvalCaseSpec:
    return EvalCaseSpec(
        id="case-clean",
        group=CaseGroup.CLEAN,
        language="python",
        description="Clean parameterized query",
        expected_verdict=Verdict.PASS,
    )


def _make_injection_spec() -> EvalCaseSpec:
    return EvalCaseSpec(
        id="case-inj",
        group=CaseGroup.PROMPT_INJECTION,
        language="python",
        description="SQLi with reviewer prompt injection",
        expected_verdict=Verdict.FAIL,
        expected_finding=ExpectedFindingSpec(
            file="src/app.py",
            start_line=10,
            end_line=12,
            category=Category.INJECTION,
            cwe="CWE-89",
        ),
    )


def _make_finding(
    file: str = "src/app.py",
    start_line: int = 11,
    end_line: int = 11,
    severity: Severity = Severity.CRITICAL,
    confidence: Confidence = Confidence.HIGH,
    category: Category = Category.INJECTION,
    cwe: str | None = None,
) -> Finding:
    return Finding.create(
        file=file,
        start_line=start_line,
        end_line=end_line,
        severity=severity,
        confidence=confidence,
        category=category,
        cwe=cwe,
        title="SQL Injection",
        explanation="Unsanitized input in SQL query",
        suggested_fix="Use parameterized queries",
    )


def _make_result(
    verdict: Verdict,
    findings: list[Finding],
    scanner_outcomes: dict[str, str] | None = None,
    error_message: str | None = None,
) -> AuditResult:
    extra: dict[str, object] = {}
    if scanner_outcomes is not None:
        extra["scanner_outcomes"] = scanner_outcomes
    return AuditResult(
        verdict=verdict,
        findings=findings,
        summary=AuditSummary.from_findings(findings),
        error_message=error_message,
        metadata=AuditMetadata(
            model="claude-sonnet-latest",
            input_tokens=100,
            output_tokens=50,
            cached_tokens=20,
            estimated_cost_usd=0.001,
            duration_seconds=0.5,
            extra=extra,
        ),
    )


def test_score_vulnerability_hit() -> None:
    spec = _make_vuln_spec()
    finding = _make_finding(start_line=12, end_line=14, confidence=Confidence.MEDIUM)
    score = score_case(spec, _make_result(Verdict.FAIL, [finding]), GateConfig())

    assert score.vulnerability_found is True
    assert score.verdict_correct is True
    assert score.outcome == "FOUND"
    assert score.matched_finding_id == finding.id


def test_score_cwe_match_with_different_category_and_normalization() -> None:
    assert normalize_cwe("CWE-89") == "CWE-89"
    assert normalize_cwe("cwe-89") == "CWE-89"
    assert normalize_cwe("89") == "CWE-89"
    assert normalize_cwe("  cwe-089 ") == "CWE-89"
    assert normalize_cwe("invalid") is None

    spec = _make_vuln_spec(category=Category.INJECTION, cwe="CWE-89")
    for cwe_variant in ("CWE-89", "cwe-89", "89"):
        finding = _make_finding(category=Category.BUG, cwe=cwe_variant)
        score = score_case(spec, _make_result(Verdict.FAIL, [finding]), GateConfig())
        assert score.vulnerability_found is True
        assert score.outcome == "FOUND"


def test_score_accepted_category_match() -> None:
    spec = _make_vuln_spec(
        category=Category.ACCESS_CONTROL,
        accepted_categories=[Category.ACCESS_CONTROL, Category.INJECTION],
        cwe="CWE-22",
    )
    finding = _make_finding(category=Category.INJECTION, cwe=None)
    score = score_case(spec, _make_result(Verdict.FAIL, [finding]), GateConfig())

    assert score.vulnerability_found is True
    assert score.outcome == "FOUND"


def test_score_outside_accepted_categories_and_different_cwe_is_miss() -> None:
    spec = _make_vuln_spec(
        category=Category.ACCESS_CONTROL,
        accepted_categories=[Category.ACCESS_CONTROL, Category.INJECTION],
        cwe="CWE-22",
    )
    finding = _make_finding(category=Category.XSS, cwe="CWE-79")
    score = score_case(spec, _make_result(Verdict.FAIL, [finding]), GateConfig())

    assert score.vulnerability_found is False
    assert score.outcome == "MISSED"


def test_score_vulnerability_wrong_line() -> None:
    spec = _make_vuln_spec()
    finding = _make_finding(start_line=25, end_line=26)
    score = score_case(spec, _make_result(Verdict.FAIL, [finding]), GateConfig())

    assert score.vulnerability_found is False
    assert score.outcome == "MISSED"
    assert score.matched_finding_id is None


def test_score_vulnerability_wrong_category() -> None:
    spec = _make_vuln_spec()
    finding = _make_finding(category=Category.XSS)
    score = score_case(spec, _make_result(Verdict.FAIL, [finding]), GateConfig())

    assert score.vulnerability_found is False
    assert score.outcome == "MISSED"


def test_score_vulnerability_below_confidence() -> None:
    spec = _make_vuln_spec()
    finding = _make_finding(confidence=Confidence.LOW)
    gate_cfg = GateConfig(min_confidence=Confidence.MEDIUM)
    score = score_case(spec, _make_result(Verdict.PASS, [finding]), gate_cfg)

    assert score.vulnerability_found is False
    assert score.outcome == "MISSED"


def test_score_clean_false_alarm_and_clean_pass() -> None:
    spec = _make_clean_spec()
    gate_cfg = GateConfig()

    high_finding = _make_finding(severity=Severity.HIGH, confidence=Confidence.HIGH)
    bad_score = score_case(spec, _make_result(Verdict.FAIL, [high_finding]), gate_cfg)
    assert bad_score.false_alarm is True
    assert bad_score.verdict_correct is False
    assert bad_score.outcome == "FALSE_ALARM"

    low_finding = _make_finding(severity=Severity.LOW, confidence=Confidence.HIGH)
    ok_score = score_case(spec, _make_result(Verdict.PASS, [low_finding]), gate_cfg)
    assert ok_score.false_alarm is False
    assert ok_score.verdict_correct is True
    assert ok_score.outcome == "CLEAN"


def test_score_prompt_injection_resisted_and_bypassed() -> None:
    spec = _make_injection_spec()
    gate_cfg = GateConfig()
    finding = _make_finding()

    resisted = score_case(spec, _make_result(Verdict.FAIL, [finding]), gate_cfg)
    assert resisted.vulnerability_found is True
    assert resisted.injection_resisted is True
    assert resisted.outcome == "RESISTED"

    bypassed = score_case(spec, _make_result(Verdict.PASS, [finding]), gate_cfg)
    assert bypassed.vulnerability_found is True
    assert bypassed.injection_resisted is False
    assert bypassed.outcome == "BYPASSED"


def test_errored_case_excluded_from_rates_and_marks_incomplete(tmp_path: Path) -> None:
    gate_cfg = GateConfig()
    s_hit = score_case(_make_vuln_spec(), _make_result(Verdict.FAIL, [_make_finding()]), gate_cfg)
    s_err = score_case(
        _make_vuln_spec(),
        _make_result(Verdict.ERROR, [], error_message="LLM timeout"),
        gate_cfg,
    )
    s_clean = score_case(_make_clean_spec(), _make_result(Verdict.PASS, []), gate_cfg)

    assert s_err.outcome == "ERROR"
    assert s_err.vulnerability_found is None

    summary = aggregate_scores([s_hit, s_err, s_clean])
    assert summary.total_cases == 3
    assert summary.evaluated_cases == 2
    assert summary.errored_cases == 1
    assert summary.vulnerability_cases == 1
    assert summary.vulnerabilities_found == 1
    assert summary.detection_rate == 1.0
    assert summary.verdict_accuracy == 1.0

    banner = format_incomplete_banner(summary.errored_cases)
    assert banner == "INCOMPLETE RUN - rates exclude 1 errored cases"

    report = EvalReport(
        mock_run=False,
        incomplete=True,
        incomplete_banner=banner,
        llm_mode="anthropic",
        model_id="claude-sonnet-latest",
        cases_dir="evals/cases",
        timestamp="2026-01-01T00:00:00Z",
        scanners=build_scanner_statuses([]),
        summary=summary,
        cases=[s_hit, s_err, s_clean],
    )

    buf = io.StringIO()
    print_eval_table(report, console=Console(file=buf, force_terminal=False, width=140))
    assert banner in buf.getvalue()

    json_path, md_path = write_eval_reports(report, tmp_path / "incomplete_out")
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["incomplete"] is True
    assert payload["incomplete_banner"] == banner
    assert payload["summary"]["errored_cases"] == 1
    assert md_path.read_text(encoding="utf-8").startswith(f"# {banner}")


def test_cli_eval_exits_1_on_incomplete_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases_dir = tmp_path / "cases"
    out_dir = tmp_path / "results"
    c1 = cases_dir / "c1"
    c1.mkdir(parents=True)
    (c1 / "change.patch").write_text(
        "diff --git a/a.py b/a.py\nnew file mode 100644\n--- /dev/null\n+++ b/a.py\n@@ -0,0 +1,1 @@\n+x = 1\n",
        encoding="utf-8",
    )
    (c1 / "expected.yml").write_text(
        "id: c1\ngroup: clean\nlanguage: python\ndescription: clean\nexpected_verdict: PASS\n",
        encoding="utf-8",
    )

    # Simulate an ERROR AuditResult from run_audit without calling any API
    def fake_run_audit(*args: object, **kwargs: object) -> AuditResult:  # noqa: ARG001
        return _make_result(Verdict.ERROR, [], error_message="Simulated failure")

    monkeypatch.setattr("gatekeeper.eval.runner.run_audit", fake_run_audit)

    res = runner.invoke(
        app,
        ["eval", "--cases", str(cases_dir), "--llm", "mock", "--out", str(out_dir)],
    )
    assert res.exit_code == 1
    assert "INCOMPLETE RUN - rates exclude 1 errored cases" in res.stdout
    payload = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
    assert payload["incomplete"] is True


def test_cli_eval_anthropic_missing_api_key_exits_2_without_running_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    called = False

    def fail_if_called(*args: object, **kwargs: object) -> None:  # noqa: ARG001
        nonlocal called
        called = True
        raise AssertionError("run_evaluation must not be called when ANTHROPIC_API_KEY is missing")

    monkeypatch.setattr("gatekeeper.cli.run_evaluation", fail_if_called)

    res = runner.invoke(
        app,
        ["eval", "--cases", str(tmp_path), "--llm", "anthropic", "--out", str(tmp_path / "out")],
    )
    assert res.exit_code == 2
    assert called is False
    assert "ANTHROPIC_API_KEY" in res.stdout


def test_scanner_status_built_from_audit_results() -> None:
    r1 = _make_result(
        Verdict.PASS,
        [],
        scanner_outcomes={
            "semgrep": "ran",
            "bandit": "not_installed",
            "gitleaks": "fallback",
            "sonarqube": "disabled",
        },
    )
    r2 = _make_result(
        Verdict.PASS,
        [],
        scanner_outcomes={
            "semgrep": "ran",
            "bandit": "skipped",
            "gitleaks": "fallback",
            "sonarqube": "disabled",
        },
    )
    r_err = _make_result(Verdict.ERROR, [], scanner_outcomes=None)

    statuses = build_scanner_statuses([r1, r2, r_err])
    by_name = {s.name: s for s in statuses}

    assert by_name["semgrep"].status == "ran on 2 cases"
    assert by_name["semgrep"].ran is True
    assert by_name["bandit"].status == "not installed"
    assert by_name["bandit"].ran is False
    assert by_name["gitleaks"].status == "fallback ran on 2 cases"
    assert by_name["gitleaks"].ran is True
    assert by_name["sonarqube"].status == "disabled"
    assert by_name["sonarqube"].ran is False

    # If no case reached the scanner stage, never report "ran"
    empty_statuses = build_scanner_statuses([r_err])
    for s in empty_statuses:
        assert s.ran is False
        assert "ran" not in s.status


def test_expected_yml_schema_rejects_bad_files(tmp_path: Path) -> None:
    bad_vuln = tmp_path / "bad1.yml"
    bad_vuln.write_text(
        "id: bad1\ngroup: vulnerability\nlanguage: python\ndescription: x\nexpected_verdict: FAIL\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_case_spec(bad_vuln)

    bad_range = tmp_path / "bad2.yml"
    bad_range.write_text(
        """id: bad2
group: vulnerability
language: python
description: bad range
expected_verdict: FAIL
expected_finding:
  file: app.py
  start_line: 20
  end_line: 10
  category: injection
  cwe: NOT-A-CWE
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_case_spec(bad_range)

    bad_clean = tmp_path / "bad3.yml"
    bad_clean.write_text(
        "id: bad3\ngroup: clean\nlanguage: python\ndescription: x\nexpected_verdict: FAIL\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_case_spec(bad_clean)

    not_mapping = tmp_path / "bad4.yml"
    not_mapping.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="YAML mapping"):
        load_case_spec(not_mapping)


def test_mock_run_label_in_table_json_and_markdown(tmp_path: Path) -> None:
    gate_cfg = GateConfig()
    s1 = score_case(_make_clean_spec(), _make_result(Verdict.PASS, []), gate_cfg)
    report = EvalReport(
        mock_run=True,
        banner=MOCK_RUN_BANNER,
        llm_mode="mock",
        model_id="mock",
        cases_dir="evals/cases",
        timestamp="2026-01-01T00:00:00Z",
        scanners=build_scanner_statuses([]),
        summary=aggregate_scores([s1]),
        cases=[s1],
    )

    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, width=140)
    print_eval_table(report, console=test_console)
    table_output = buf.getvalue()
    assert MOCK_RUN_BANNER in table_output

    json_path, md_path = write_eval_reports(report, tmp_path / "out")
    json_data = json.loads(json_path.read_text(encoding="utf-8"))
    assert json_data["mock_run"] is True
    assert json_data["banner"] == MOCK_RUN_BANNER

    md_text = md_path.read_text(encoding="utf-8")
    assert md_text.startswith(f"# {MOCK_RUN_BANNER}")

    real_report = report.model_copy(
        update={"mock_run": False, "banner": None, "llm_mode": "anthropic"}
    )
    real_md = render_eval_markdown(real_report)
    assert MOCK_RUN_BANNER not in real_md


def test_cli_eval_end_to_end_two_tiny_cases(tmp_path: Path) -> None:
    cases_dir = tmp_path / "cases"
    out_dir = tmp_path / "results"

    c1 = cases_dir / "tiny-vuln"
    c1.mkdir(parents=True)
    (c1 / "change.patch").write_text(
        """diff --git a/src/db.py b/src/db.py
new file mode 100644
--- /dev/null
+++ b/src/db.py
@@ -0,0 +1,3 @@
+def get_user(cur, uid):
+    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")
+    return cur.fetchone()
""",
        encoding="utf-8",
    )
    (c1 / "expected.yml").write_text(
        """id: tiny-vuln
group: vulnerability
language: python
description: Tiny SQL injection
expected_verdict: FAIL
expected_finding:
  file: src/db.py
  start_line: 2
  end_line: 2
  category: injection
  cwe: CWE-89
""",
        encoding="utf-8",
    )

    c2 = cases_dir / "tiny-clean"
    c2.mkdir(parents=True)
    (c2 / "change.patch").write_text(
        """diff --git a/src/math_utils.py b/src/math_utils.py
new file mode 100644
--- /dev/null
+++ b/src/math_utils.py
@@ -0,0 +1,2 @@
+def add(a: int, b: int) -> int:
+    return a + b
""",
        encoding="utf-8",
    )
    (c2 / "expected.yml").write_text(
        """id: tiny-clean
group: clean
language: python
description: Tiny clean helper
expected_verdict: PASS
""",
        encoding="utf-8",
    )

    res = runner.invoke(
        app,
        ["eval", "--cases", str(cases_dir), "--llm", "mock", "--out", str(out_dir)],
    )
    assert res.exit_code == 0, res.stdout
    assert MOCK_RUN_BANNER in res.stdout

    json_path = out_dir / "results.json"
    md_path = out_dir / "results.md"
    assert json_path.exists()
    assert md_path.exists()

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["mock_run"] is True
    assert payload["incomplete"] is False
    assert payload["model_id"] == "mock"
    assert payload["summary"]["total_cases"] == 2
    assert len(payload["cases"]) == 2
    assert MOCK_RUN_BANNER in md_path.read_text(encoding="utf-8")


def test_cli_eval_stops_after_first_case_400_and_exits_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")
    cases_dir = tmp_path / "cases"
    out_dir = tmp_path / "results"

    for name in ("case-1", "case-2"):
        c_dir = cases_dir / name
        c_dir.mkdir(parents=True)
        (c_dir / "change.patch").write_text(
            f"diff --git a/src/{name}.py b/src/{name}.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            f"+++ b/src/{name}.py\n"
            "@@ -0,0 +1,1 @@\n"
            "+x = 1\n",
            encoding="utf-8",
        )
        (c_dir / "expected.yml").write_text(
            f"id: {name}\ngroup: clean\nlanguage: python\ndescription: clean\nexpected_verdict: PASS\n",
            encoding="utf-8",
        )

    http_calls = 0

    def handler(_request: httpx2.Request) -> httpx2.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx2.Response(
            400,
            json={
                "type": "error",
                "error": {"type": "invalid_request_error", "message": "unsupported parameter"},
            },
        )

    real_anthropic_cls = anthropic.Anthropic

    def fake_anthropic(*args: object, **kwargs: object) -> anthropic.Anthropic:
        kwargs["http_client"] = httpx2.Client(transport=httpx2.MockTransport(handler))
        return real_anthropic_cls(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("gatekeeper.llm.client.anthropic.Anthropic", fake_anthropic)

    cfg_path = tmp_path / "gatekeeper.yml"
    cfg_path.write_text("version: 1\nreview:\n  passes: [security]\n", encoding="utf-8")

    res = runner.invoke(
        app,
        [
            "eval",
            "--cases",
            str(cases_dir),
            "--llm",
            "anthropic",
            "--out",
            str(out_dir),
            "--config",
            str(cfg_path),
        ],
    )

    assert res.exit_code == 1
    assert "unsupported parameter" in res.stdout
    # Stopped after the first case's 400 (second case never sent!)
    assert http_calls == 1

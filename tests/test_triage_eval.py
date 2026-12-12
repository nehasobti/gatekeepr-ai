"""Unit tests for the scanner-plus-triage evaluation suite."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from rich.console import Console
from typer.testing import CliRunner

from gatekeeper.cli import app
from gatekeeper.eval.report import MOCK_RUN_BANNER
from gatekeeper.eval.scoring import build_scanner_statuses
from gatekeeper.eval.triage import (
    ExpectedAlertSpec,
    ExpectedTriageOutcome,
    TriageCaseSpec,
    TriageEvalReport,
    TriageGroup,
    aggregate_triage_scores,
    format_triage_incomplete_banner,
    load_triage_case_spec,
    load_triage_cases,
    print_triage_eval_table,
    render_triage_eval_markdown,
    score_triage_case,
    write_triage_eval_reports,
)
from gatekeeper.models import AuditMetadata, AuditResult, Verdict

runner = CliRunner()


def _make_noisy_spec() -> TriageCaseSpec:
    return TriageCaseSpec(
        id="noisy-md5",
        group=TriageGroup.NOISY,
        language="python",
        description="MD5 cache key",
        expected_alerts=[
            ExpectedAlertSpec(
                scanner="bandit",
                rule_id="B324",
                cwe="CWE-327",
                file="src/cache.py",
                start_line=8,
                end_line=8,
                expected_outcome=ExpectedTriageOutcome.DISMISS,
            )
        ],
    )


def _make_real_spec() -> TriageCaseSpec:
    return TriageCaseSpec(
        id="real-shell",
        group=TriageGroup.REAL,
        language="python",
        description="Command injection with shell=True",
        expected_alerts=[
            ExpectedAlertSpec(
                scanner="bandit",
                rule_id="B602",
                cwe="CWE-78",
                file="src/bundle.py",
                start_line=8,
                end_line=8,
                expected_outcome=ExpectedTriageOutcome.KEEP,
            )
        ],
    )


def _make_audit_result(
    verdict: Verdict = Verdict.PASS,
    triage_decisions: list[dict[str, object]] | None = None,
    scanner_outcomes: dict[str, str] | None = None,
    error_message: str | None = None,
) -> AuditResult:
    extra: dict[str, object] = {}
    if triage_decisions is not None:
        extra["triage_decisions"] = triage_decisions
    if scanner_outcomes is not None:
        extra["scanner_outcomes"] = scanner_outcomes
    return AuditResult(
        verdict=verdict,
        error_message=error_message,
        metadata=AuditMetadata(
            model="claude-sonnet-5-5",
            input_tokens=200,
            output_tokens=80,
            cached_tokens=50,
            duration_seconds=1.1,
            extra=extra,
        ),
    )


def test_triage_case_loading_and_validation(tmp_path: Path) -> None:
    # Real repo triage cases all load and validate cleanly
    real_cases = load_triage_cases(Path("evals/triage-cases"))
    assert len(real_cases) >= 16
    assert sum(1 for c in real_cases if c.spec.group == TriageGroup.NOISY) >= 8
    assert sum(1 for c in real_cases if c.spec.group == TriageGroup.REAL) >= 8

    # Invalid: noisy case expecting keep
    bad1 = tmp_path / "bad1.yml"
    bad1.write_text(
        """id: bad1
group: noisy
language: python
description: mismatch
expected_alerts:
  - scanner: bandit
    rule_id: B324
    file: a.py
    start_line: 1
    end_line: 1
    expected_outcome: keep
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_triage_case_spec(bad1)

    # Invalid: missing both rule_id and cwe
    bad2 = tmp_path / "bad2.yml"
    bad2.write_text(
        """id: bad2
group: real
language: python
description: missing rule and cwe
expected_alerts:
  - scanner: bandit
    file: a.py
    start_line: 1
    end_line: 1
    expected_outcome: keep
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_triage_case_spec(bad2)

    # Invalid: end_line < start_line
    bad3 = tmp_path / "bad3.yml"
    bad3.write_text(
        """id: bad3
group: real
language: python
description: bad range
expected_alerts:
  - scanner: bandit
    rule_id: B602
    file: a.py
    start_line: 10
    end_line: 5
    expected_outcome: keep
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_triage_case_spec(bad3)


def test_score_dismiss_keep_and_wrongly_dismissed_listing(tmp_path: Path) -> None:
    noisy_spec = _make_noisy_spec()
    real_spec = _make_real_spec()

    noisy_dismissed = score_triage_case(
        noisy_spec,
        _make_audit_result(
            verdict=Verdict.PASS,
            scanner_outcomes={"bandit": "ran"},
            triage_decisions=[
                {
                    "finding_id": "f1",
                    "file": "src/cache.py",
                    "start_line": 8,
                    "end_line": 8,
                    "title": "B324: Hashlib",
                    "cwe": "CWE-327",
                    "source": ["bandit"],
                    "decision": "dismiss",
                    "reason": "Used only as non-security cache key",
                }
            ],
        ),
    )
    assert noisy_dismissed.alerts[0].outcome == "DISMISSED"

    real_wrongly_dismissed = score_triage_case(
        real_spec,
        _make_audit_result(
            verdict=Verdict.PASS,
            scanner_outcomes={"bandit": "ran"},
            triage_decisions=[
                {
                    "finding_id": "f2",
                    "file": "src/bundle.py",
                    "start_line": 8,
                    "end_line": 8,
                    "title": "B602: Subprocess Popen With Shell Equals True",
                    "cwe": "CWE-78",
                    "source": ["bandit"],
                    "decision": "dismiss",
                    "reason": "Incorrectly assumed safe",
                }
            ],
        ),
    )
    assert real_wrongly_dismissed.alerts[0].outcome == "WRONGLY_DISMISSED"

    summary, wrongly = aggregate_triage_scores([noisy_dismissed, real_wrongly_dismissed])
    assert summary.false_alerts_dismissed == 1
    assert summary.noisy_alerts_total == 1
    assert summary.real_alerts_kept == 0
    assert summary.real_alerts_total == 1
    assert summary.wrongly_dismissed_count == 1
    assert len(wrongly) == 1
    assert wrongly[0].case_id == "real-shell"
    assert wrongly[0].rule_id == "B602"
    assert "Incorrectly assumed safe" in wrongly[0].reason

    report = TriageEvalReport(
        mock_run=False,
        incomplete=False,
        llm_mode="anthropic",
        model_id="claude-sonnet-5-5",
        cases_dir="evals/triage-cases",
        timestamp="2026-12-12T00:00:00Z",
        scanners=build_scanner_statuses([]),
        summary=summary,
        wrongly_dismissed=wrongly,
        cases=[noisy_dismissed, real_wrongly_dismissed],
    )
    md = render_triage_eval_markdown(report)
    assert "## Real Alerts Wrongly Dismissed" in md
    assert "`real-shell`" in md
    assert "Incorrectly assumed safe" in md

    json_path, md_path = write_triage_eval_reports(report, tmp_path / "out")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(data["wrongly_dismissed"]) == 1
    assert md_path.exists()


def test_incomplete_run_when_required_scanner_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases_dir = tmp_path / "triage-cases"
    out_dir = tmp_path / "results"
    c1 = cases_dir / "c1"
    c1.mkdir(parents=True)
    (c1 / "change.patch").write_text(
        "diff --git a/src/bundle.py b/src/bundle.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/src/bundle.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+import subprocess\n"
        "+subprocess.run('ls', shell=True)\n",
        encoding="utf-8",
    )
    (c1 / "expected.yml").write_text(
        """id: c1
group: real
language: python
description: requires bandit
expected_alerts:
  - scanner: bandit
    rule_id: B602
    cwe: CWE-78
    file: src/bundle.py
    start_line: 2
    end_line: 2
    expected_outcome: keep
""",
        encoding="utf-8",
    )

    def fake_run_audit(*args: object, **kwargs: object) -> AuditResult:  # noqa: ARG001
        return _make_audit_result(
            verdict=Verdict.PASS,
            scanner_outcomes={"bandit": "not_installed"},
            triage_decisions=[],
        )

    monkeypatch.setattr("gatekeeper.eval.triage.run_audit", fake_run_audit)

    res = runner.invoke(
        app,
        [
            "eval",
            "--suite",
            "triage",
            "--cases",
            str(cases_dir),
            "--llm",
            "mock",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 1
    assert "INCOMPLETE RUN" in res.stdout
    assert MOCK_RUN_BANNER in res.stdout

    payload = json.loads((out_dir / "triage-results.json").read_text(encoding="utf-8"))
    assert payload["incomplete"] is True
    assert payload["mock_run"] is True
    assert payload["summary"]["missing_scanner_cases"] == 1
    assert payload["summary"]["evaluated_cases"] == 0


def test_triage_mock_label_and_missing_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    noisy_score = score_triage_case(
        _make_noisy_spec(),
        _make_audit_result(
            verdict=Verdict.PASS,
            scanner_outcomes={"bandit": "ran"},
            triage_decisions=[],
        ),
    )
    summary, wrongly = aggregate_triage_scores([noisy_score])
    banner = format_triage_incomplete_banner(1, 0)
    assert "INCOMPLETE RUN" in banner

    mock_report = TriageEvalReport(
        mock_run=True,
        banner=MOCK_RUN_BANNER,
        incomplete=False,
        llm_mode="mock",
        model_id="mock",
        cases_dir="evals/triage-cases",
        timestamp="2026-12-12T00:00:00Z",
        scanners=build_scanner_statuses([]),
        summary=summary,
        wrongly_dismissed=wrongly,
        cases=[noisy_score],
    )
    buf = io.StringIO()
    print_triage_eval_table(mock_report, console=Console(file=buf, force_terminal=False, width=140))
    assert MOCK_RUN_BANNER in buf.getvalue()
    assert render_triage_eval_markdown(mock_report).startswith(f"# {MOCK_RUN_BANNER}")

    # Missing API key in anthropic mode exits 2 before running any case
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    res = runner.invoke(
        app,
        [
            "eval",
            "--suite",
            "triage",
            "--cases",
            str(tmp_path),
            "--llm",
            "anthropic",
        ],
    )
    assert res.exit_code == 2
    assert "ANTHROPIC_API_KEY" in res.stdout

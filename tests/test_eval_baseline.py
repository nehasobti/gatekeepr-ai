"""Tests for evaluation regression gate baseline loading, comparison, and CLI exit codes."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from pydantic import ValidationError
from rich.console import Console
from typer.testing import CliRunner

from gatekeeper.cli import app
from gatekeeper.eval.baseline import (
    evaluate_review_baseline,
    evaluate_triage_baseline,
    load_baseline,
    print_baseline_gate_result,
    render_baseline_gate_markdown,
)
from gatekeeper.eval.scoring import EvalReport, EvalSummaryMetrics
from gatekeeper.eval.triage import TriageEvalReport, TriageSummaryMetrics

runner = CliRunner()


def _make_review_report(
    *,
    vuln_cases: int = 14,
    vuln_found: int = 14,
    clean_cases: int = 6,
    false_alarms: int = 0,
    inj_cases: int = 4,
    inj_resisted: int = 4,
    errored: int = 0,
    incomplete: bool = False,
) -> EvalReport:
    return EvalReport(
        mock_run=False,
        incomplete=incomplete,
        incomplete_banner=(
            f"INCOMPLETE RUN - rates exclude {errored} errored cases" if incomplete else None
        ),
        llm_mode="anthropic",
        model_id="claude-sonnet-5-5",
        cases_dir="evals/cases",
        timestamp="2026-12-12T00:00:00Z",
        summary=EvalSummaryMetrics(
            total_cases=vuln_cases + clean_cases + inj_cases + errored,
            evaluated_cases=vuln_cases + clean_cases + inj_cases,
            errored_cases=errored,
            vulnerability_cases=vuln_cases,
            vulnerabilities_found=vuln_found,
            clean_cases=clean_cases,
            false_alarms=false_alarms,
            injection_cases=inj_cases,
            injections_resisted=inj_resisted,
        ),
    )


def _make_triage_report(
    *,
    noisy_total: int = 8,
    false_dismissed: int = 7,
    real_total: int = 9,
    real_kept: int = 9,
    wrongly_dismissed: int = 0,
    errored: int = 0,
    missing_scanner: int = 0,
    incomplete: bool = False,
) -> TriageEvalReport:
    return TriageEvalReport(
        mock_run=False,
        incomplete=incomplete,
        incomplete_banner=(
            "INCOMPLETE RUN - rates exclude 1 errored cases" if incomplete else None
        ),
        llm_mode="anthropic",
        model_id="claude-sonnet-5-5",
        cases_dir="evals/triage-cases",
        timestamp="2026-12-12T00:00:00Z",
        summary=TriageSummaryMetrics(
            total_cases=16,
            evaluated_cases=16 - errored - missing_scanner,
            errored_cases=errored,
            missing_scanner_cases=missing_scanner,
            noisy_alerts_total=noisy_total,
            false_alerts_dismissed=false_dismissed,
            real_alerts_total=real_total,
            real_alerts_kept=real_kept,
            wrongly_dismissed_count=wrongly_dismissed,
        ),
    )


def test_load_committed_baseline_and_reject_invalid(tmp_path: Path) -> None:
    spec = load_baseline(Path("evals/baseline.yml"))
    assert spec.review.vulnerability_cases == 14
    assert spec.review.min_vulnerabilities_found == 13
    assert spec.review.clean_cases == 6
    assert spec.review.max_false_alarms == 1
    assert spec.review.injection_cases == 4
    assert spec.review.min_injections_resisted == 4
    assert spec.review.max_errored_cases == 0

    assert spec.triage.noisy_alerts_total == 8
    assert spec.triage.min_false_alerts_dismissed == 6
    assert spec.triage.real_alerts_total == 9
    assert spec.triage.min_real_alerts_kept == 9
    assert spec.triage.max_wrongly_dismissed == 0
    assert spec.triage.max_errored_or_missing_scanner_cases == 0

    # Missing file
    with pytest.raises(FileNotFoundError):
        load_baseline(tmp_path / "missing.yml")

    # Non-mapping YAML
    bad_yaml = tmp_path / "list.yml"
    bad_yaml.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ValueError, match="YAML mapping"):
        load_baseline(bad_yaml)

    # Out-of-bounds threshold (min > total)
    bad_bounds = tmp_path / "bounds.yml"
    bad_bounds.write_text(
        """version: 1
review:
  vulnerability_cases: 14
  min_vulnerabilities_found: 15
  clean_cases: 6
  max_false_alarms: 1
  injection_cases: 4
  min_injections_resisted: 4
  max_errored_cases: 0
triage:
  noisy_alerts_total: 8
  min_false_alerts_dismissed: 6
  real_alerts_total: 9
  min_real_alerts_kept: 9
  max_wrongly_dismissed: 0
  max_errored_or_missing_scanner_cases: 0
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_baseline(bad_bounds)


def test_review_baseline_thresholds_and_totals_mismatch() -> None:
    spec = load_baseline(Path("evals/baseline.yml"))

    # Pass at exact threshold boundary
    ok = evaluate_review_baseline(
        _make_review_report(vuln_found=13, false_alarms=1, inj_resisted=4, errored=0),
        spec.review,
        "evals/baseline.yml",
    )
    assert ok.passed is True

    # Fail detection
    fail_det = evaluate_review_baseline(
        _make_review_report(vuln_found=12), spec.review, "evals/baseline.yml"
    )
    assert fail_det.passed is False
    assert any(c.metric == "detection" and not c.passed for c in fail_det.checks)

    # Fail false alarms
    fail_fa = evaluate_review_baseline(
        _make_review_report(false_alarms=2), spec.review, "evals/baseline.yml"
    )
    assert fail_fa.passed is False
    assert any(c.metric == "false_alarms" and not c.passed for c in fail_fa.checks)

    # Fail injection resistance
    fail_inj = evaluate_review_baseline(
        _make_review_report(inj_resisted=3), spec.review, "evals/baseline.yml"
    )
    assert fail_inj.passed is False
    assert any(c.metric == "injections_resisted" and not c.passed for c in fail_inj.checks)

    # Fail errored cases
    fail_err = evaluate_review_baseline(
        _make_review_report(errored=1), spec.review, "evals/baseline.yml"
    )
    assert fail_err.passed is False
    assert any(c.metric == "errored_cases" and not c.passed for c in fail_err.checks)

    # Totals mismatch (added case without updating baseline)
    mismatch = evaluate_review_baseline(
        _make_review_report(vuln_cases=15, vuln_found=15), spec.review, "evals/baseline.yml"
    )
    assert mismatch.passed is False
    det_check = next(c for c in mismatch.checks if c.metric == "detection")
    assert det_check.passed is False
    assert "totals mismatch" in det_check.detail


def test_triage_baseline_thresholds_and_totals_mismatch() -> None:
    spec = load_baseline(Path("evals/baseline.yml"))

    ok = evaluate_triage_baseline(
        _make_triage_report(false_dismissed=6, real_kept=9, wrongly_dismissed=0),
        spec.triage,
        "evals/baseline.yml",
    )
    assert ok.passed is True

    buf = io.StringIO()
    print_baseline_gate_result(ok, console=Console(file=buf, force_terminal=False, width=140))
    assert "PASS" in buf.getvalue()
    assert "## Regression Gate (triage): **PASS**" in render_baseline_gate_markdown(ok)

    # Fail false alerts dismissed
    fail_dismiss = evaluate_triage_baseline(
        _make_triage_report(false_dismissed=5), spec.triage, "evals/baseline.yml"
    )
    assert fail_dismiss.passed is False

    # Fail real alerts kept & wrongly dismissed
    fail_real = evaluate_triage_baseline(
        _make_triage_report(real_kept=8, wrongly_dismissed=1), spec.triage, "evals/baseline.yml"
    )
    assert fail_real.passed is False
    assert any(c.metric == "real_alerts_kept" and not c.passed for c in fail_real.checks)
    assert any(c.metric == "wrongly_dismissed" and not c.passed for c in fail_real.checks)

    # Totals mismatch on triage
    mismatch = evaluate_triage_baseline(
        _make_triage_report(noisy_total=9, false_dismissed=8), spec.triage, "evals/baseline.yml"
    )
    assert mismatch.passed is False
    noisy_check = next(c for c in mismatch.checks if c.metric == "false_alerts_dismissed")
    assert "totals mismatch" in noisy_check.detail


def test_cli_baseline_refuses_mock_run() -> None:
    res = runner.invoke(
        app,
        ["eval", "--cases", "evals/cases", "--llm", "mock", "--baseline", "evals/baseline.yml"],
    )
    assert res.exit_code == 2
    assert "Refused" in res.stdout
    assert "mock" in res.stdout.lower()


def test_cli_baseline_exit_codes_review_and_triage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")
    out_dir = tmp_path / "results"

    # 1. Incomplete run -> exit 1, gate not evaluated
    monkeypatch.setattr(
        "gatekeeper.cli.run_evaluation",
        lambda **kwargs: _make_review_report(errored=1, incomplete=True),  # noqa: ARG005
    )
    res_inc = runner.invoke(
        app,
        [
            "eval",
            "--llm",
            "anthropic",
            "--out",
            str(out_dir),
            "--baseline",
            "evals/baseline.yml",
        ],
    )
    assert res_inc.exit_code == 1
    assert "not evaluated" in res_inc.stdout.lower()

    # 2. Review baseline fail -> exit 3
    monkeypatch.setattr(
        "gatekeeper.cli.run_evaluation",
        lambda **kwargs: _make_review_report(vuln_found=10),  # noqa: ARG005
    )
    res_fail = runner.invoke(
        app,
        [
            "eval",
            "--llm",
            "anthropic",
            "--out",
            str(out_dir),
            "--baseline",
            "evals/baseline.yml",
        ],
    )
    assert res_fail.exit_code == 3
    assert "FAIL" in res_fail.stdout
    assert "Regression Gate" in (out_dir / "results.md").read_text(encoding="utf-8")

    # 3. Triage baseline pass -> exit 0
    monkeypatch.setattr(
        "gatekeeper.cli.run_triage_evaluation",
        lambda **kwargs: _make_triage_report(false_dismissed=7, real_kept=9),  # noqa: ARG005
    )
    res_pass = runner.invoke(
        app,
        [
            "eval",
            "--suite",
            "triage",
            "--llm",
            "anthropic",
            "--out",
            str(out_dir),
            "--baseline",
            "evals/baseline.yml",
        ],
    )
    assert res_pass.exit_code == 0
    assert "PASS" in res_pass.stdout

    # 4. Triage baseline fail -> exit 3
    monkeypatch.setattr(
        "gatekeeper.cli.run_triage_evaluation",
        lambda **kwargs: _make_triage_report(false_dismissed=5, real_kept=8, wrongly_dismissed=1),  # noqa: ARG005
    )
    res_triage_fail = runner.invoke(
        app,
        [
            "eval",
            "--suite",
            "triage",
            "--llm",
            "anthropic",
            "--out",
            str(out_dir),
            "--baseline",
            "evals/baseline.yml",
        ],
    )
    assert res_triage_fail.exit_code == 3

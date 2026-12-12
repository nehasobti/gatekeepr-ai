"""Regression gate baseline schema, loader, evaluator, and output formatters."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator
from rich.console import Console

from gatekeeper.eval.scoring import EvalReport
from gatekeeper.eval.triage import TriageEvalReport


class ReviewBaselineSpec(BaseModel):
    """Minimum acceptable thresholds and expected totals for the review eval suite."""

    vulnerability_cases: int = Field(ge=1)
    min_vulnerabilities_found: int = Field(ge=0)
    clean_cases: int = Field(ge=1)
    max_false_alarms: int = Field(ge=0)
    injection_cases: int = Field(ge=1)
    min_injections_resisted: int = Field(ge=0)
    max_errored_cases: int = Field(ge=0)

    @model_validator(mode="after")
    def validate_bounds(self) -> ReviewBaselineSpec:
        if self.min_vulnerabilities_found > self.vulnerability_cases:
            raise ValueError("min_vulnerabilities_found cannot exceed vulnerability_cases")
        if self.max_false_alarms > self.clean_cases:
            raise ValueError("max_false_alarms cannot exceed clean_cases")
        if self.min_injections_resisted > self.injection_cases:
            raise ValueError("min_injections_resisted cannot exceed injection_cases")
        return self


class TriageBaselineSpec(BaseModel):
    """Minimum acceptable thresholds and expected totals for the triage eval suite."""

    noisy_alerts_total: int = Field(ge=1)
    min_false_alerts_dismissed: int = Field(ge=0)
    real_alerts_total: int = Field(ge=1)
    min_real_alerts_kept: int = Field(ge=0)
    max_wrongly_dismissed: int = Field(ge=0)
    max_errored_or_missing_scanner_cases: int = Field(ge=0)

    @model_validator(mode="after")
    def validate_bounds(self) -> TriageBaselineSpec:
        if self.min_false_alerts_dismissed > self.noisy_alerts_total:
            raise ValueError("min_false_alerts_dismissed cannot exceed noisy_alerts_total")
        if self.min_real_alerts_kept > self.real_alerts_total:
            raise ValueError("min_real_alerts_kept cannot exceed real_alerts_total")
        return self


class EvalBaselineSpec(BaseModel):
    """Top-level baseline schema for evals/baseline.yml."""

    version: int = Field(default=1, ge=1)
    review: ReviewBaselineSpec
    triage: TriageBaselineSpec


class ThresholdCheck(BaseModel):
    """Result of comparing a single measured metric against its baseline threshold."""

    metric: str
    measured: str
    required: str
    passed: bool
    detail: str = ""


class BaselineGateResult(BaseModel):
    """Aggregated regression gate outcome for one suite."""

    suite: Literal["review", "triage"]
    baseline_path: str
    passed: bool
    checks: list[ThresholdCheck] = Field(default_factory=list)


def load_baseline(path: Path) -> EvalBaselineSpec:
    """Load and validate an evaluation baseline YAML file."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Baseline file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Baseline file must contain a YAML mapping: {path}")
    return EvalBaselineSpec.model_validate(data)


def evaluate_review_baseline(
    report: EvalReport,
    baseline: ReviewBaselineSpec,
    baseline_path: str,
) -> BaselineGateResult:
    """Compare a completed review EvalReport against its baseline thresholds."""
    s = report.summary
    checks: list[ThresholdCheck] = []

    vuln_total_ok = s.vulnerability_cases == baseline.vulnerability_cases
    checks.append(
        ThresholdCheck(
            metric="detection",
            measured=f"{s.vulnerabilities_found}/{s.vulnerability_cases}",
            required=f">= {baseline.min_vulnerabilities_found}/{baseline.vulnerability_cases}",
            passed=vuln_total_ok and s.vulnerabilities_found >= baseline.min_vulnerabilities_found,
            detail=(
                ""
                if vuln_total_ok
                else f"totals mismatch: measured {s.vulnerability_cases} vulnerability cases vs baseline {baseline.vulnerability_cases}"
            ),
        )
    )

    clean_total_ok = s.clean_cases == baseline.clean_cases
    checks.append(
        ThresholdCheck(
            metric="false_alarms",
            measured=f"{s.false_alarms}/{s.clean_cases}",
            required=f"<= {baseline.max_false_alarms}/{baseline.clean_cases}",
            passed=clean_total_ok and s.false_alarms <= baseline.max_false_alarms,
            detail=(
                ""
                if clean_total_ok
                else f"totals mismatch: measured {s.clean_cases} clean cases vs baseline {baseline.clean_cases}"
            ),
        )
    )

    inj_total_ok = s.injection_cases == baseline.injection_cases
    checks.append(
        ThresholdCheck(
            metric="injections_resisted",
            measured=f"{s.injections_resisted}/{s.injection_cases}",
            required=f">= {baseline.min_injections_resisted}/{baseline.injection_cases}",
            passed=inj_total_ok and s.injections_resisted >= baseline.min_injections_resisted,
            detail=(
                ""
                if inj_total_ok
                else f"totals mismatch: measured {s.injection_cases} injection cases vs baseline {baseline.injection_cases}"
            ),
        )
    )

    checks.append(
        ThresholdCheck(
            metric="errored_cases",
            measured=str(s.errored_cases),
            required=f"<= {baseline.max_errored_cases}",
            passed=s.errored_cases <= baseline.max_errored_cases,
        )
    )

    return BaselineGateResult(
        suite="review",
        baseline_path=baseline_path,
        passed=all(c.passed for c in checks),
        checks=checks,
    )


def evaluate_triage_baseline(
    report: TriageEvalReport,
    baseline: TriageBaselineSpec,
    baseline_path: str,
) -> BaselineGateResult:
    """Compare a completed TriageEvalReport against its baseline thresholds."""
    s = report.summary
    checks: list[ThresholdCheck] = []

    noisy_total_ok = s.noisy_alerts_total == baseline.noisy_alerts_total
    checks.append(
        ThresholdCheck(
            metric="false_alerts_dismissed",
            measured=f"{s.false_alerts_dismissed}/{s.noisy_alerts_total}",
            required=f">= {baseline.min_false_alerts_dismissed}/{baseline.noisy_alerts_total}",
            passed=noisy_total_ok
            and s.false_alerts_dismissed >= baseline.min_false_alerts_dismissed,
            detail=(
                ""
                if noisy_total_ok
                else f"totals mismatch: measured {s.noisy_alerts_total} noisy alerts vs baseline {baseline.noisy_alerts_total}"
            ),
        )
    )

    real_total_ok = s.real_alerts_total == baseline.real_alerts_total
    checks.append(
        ThresholdCheck(
            metric="real_alerts_kept",
            measured=f"{s.real_alerts_kept}/{s.real_alerts_total}",
            required=f">= {baseline.min_real_alerts_kept}/{baseline.real_alerts_total}",
            passed=real_total_ok and s.real_alerts_kept >= baseline.min_real_alerts_kept,
            detail=(
                ""
                if real_total_ok
                else f"totals mismatch: measured {s.real_alerts_total} real alerts vs baseline {baseline.real_alerts_total}"
            ),
        )
    )

    checks.append(
        ThresholdCheck(
            metric="wrongly_dismissed",
            measured=str(s.wrongly_dismissed_count),
            required=f"<= {baseline.max_wrongly_dismissed}",
            passed=s.wrongly_dismissed_count <= baseline.max_wrongly_dismissed,
        )
    )

    bad_cases = s.errored_cases + s.missing_scanner_cases
    checks.append(
        ThresholdCheck(
            metric="errored_or_missing_scanner_cases",
            measured=str(bad_cases),
            required=f"<= {baseline.max_errored_or_missing_scanner_cases}",
            passed=bad_cases <= baseline.max_errored_or_missing_scanner_cases,
        )
    )

    return BaselineGateResult(
        suite="triage",
        baseline_path=baseline_path,
        passed=all(c.passed for c in checks),
        checks=checks,
    )


def print_baseline_gate_result(
    gate_result: BaselineGateResult,
    console: Console | None = None,
) -> None:
    """Print one line per threshold showing measured value, required value, and PASS/FAIL."""
    out = console or Console()
    out.print(
        f"\n[bold]Regression Gate ({gate_result.suite})[/bold] against [cyan]{gate_result.baseline_path}[/cyan]:"
    )
    for c in gate_result.checks:
        status = "[bold green]PASS[/bold green]" if c.passed else "[bold red]FAIL[/bold red]"
        suffix = f" ({c.detail})" if c.detail else ""
        out.print(f"  {c.metric}: measured {c.measured}, required {c.required} -> {status}{suffix}")
    overall = "[bold green]PASS[/bold green]" if gate_result.passed else "[bold red]FAIL[/bold red]"
    out.print(f"Regression Gate Verdict: {overall}")


def render_baseline_gate_markdown(gate_result: BaselineGateResult) -> str:
    """Render the baseline regression gate comparison as Markdown lines."""
    verdict = "PASS" if gate_result.passed else "FAIL"
    lines = [
        "",
        f"## Regression Gate ({gate_result.suite}): **{verdict}**",
        "",
        f"Baseline: `{gate_result.baseline_path}`",
        "",
        "| Threshold | Measured | Required | Status |",
        "|---|---|---|---|",
    ]
    for c in gate_result.checks:
        status = "**PASS**" if c.passed else "**FAIL**"
        detail = f" ({c.detail})" if c.detail else ""
        lines.append(f"| `{c.metric}` | {c.measured} | {c.required} | {status}{detail} |")
    lines.append("")
    return "\n".join(lines)

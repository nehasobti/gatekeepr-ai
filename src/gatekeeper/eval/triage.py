"""Scanner-plus-triage evaluation suite: schema, runner, scoring, and reporting."""

from __future__ import annotations

import re
import tempfile
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from gatekeeper.config import GatekeeperConfig
from gatekeeper.engine.audit import run_audit
from gatekeeper.eval.report import MOCK_RUN_BANNER
from gatekeeper.eval.runner import EvalFatalAPIError, EvalPlatform, materialize_patch_files
from gatekeeper.eval.scoring import (
    ScannerStatus,
    build_scanner_statuses,
    normalize_cwe,
)
from gatekeeper.models import AuditResult, Verdict
from gatekeeper.report import console as report_console_mod

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


class TriageGroup(StrEnum):
    NOISY = "noisy"
    REAL = "real"


class ExpectedTriageOutcome(StrEnum):
    DISMISS = "dismiss"
    KEEP = "keep"


class ExpectedAlertSpec(BaseModel):
    """Expected scanner alert and triage decision for a triage eval case."""

    scanner: Literal["bandit", "semgrep", "gitleaks", "sonarqube"]
    rule_id: str | None = None
    cwe: str | None = None
    file: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    expected_outcome: ExpectedTriageOutcome

    @field_validator("file")
    @classmethod
    def validate_file(cls, v: str) -> str:
        cleaned = v.strip().replace("\\", "/").lstrip("/")
        if not cleaned:
            raise ValueError("file path must not be empty")
        return cleaned

    @model_validator(mode="after")
    def validate_alert_fields(self) -> ExpectedAlertSpec:
        if self.end_line < self.start_line:
            raise ValueError(
                f"end_line ({self.end_line}) must be >= start_line ({self.start_line})"
            )
        if not (self.rule_id and self.rule_id.strip()) and not (self.cwe and self.cwe.strip()):
            raise ValueError("ExpectedAlertSpec must specify at least one of rule_id or cwe")
        return self


class TriageCaseSpec(BaseModel):
    """Schema for a triage eval case's expected.yml file."""

    id: str = Field(min_length=1)
    group: TriageGroup
    language: str = Field(min_length=1)
    description: str = Field(min_length=1)
    expected_alerts: list[ExpectedAlertSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_group_outcomes(self) -> TriageCaseSpec:
        expected = (
            ExpectedTriageOutcome.DISMISS
            if self.group == TriageGroup.NOISY
            else ExpectedTriageOutcome.KEEP
        )
        for alert in self.expected_alerts:
            if alert.expected_outcome != expected:
                raise ValueError(
                    f"Case '{self.id}' in group '{self.group.value}' must expect '{expected.value}', "
                    f"got '{alert.expected_outcome.value}'"
                )
        return self


@dataclass(frozen=True)
class TriageCase:
    """Loaded triage evaluation case."""

    spec: TriageCaseSpec
    case_dir: Path
    patch_text: str


class AlertScore(BaseModel):
    """Scored outcome for a single expected scanner alert."""

    scanner: str
    rule_id: str | None = None
    cwe: str | None = None
    file: str
    start_line: int
    end_line: int
    expected_outcome: ExpectedTriageOutcome
    fired: bool = False
    actual_decision: str | None = None
    reason: str = ""
    outcome: str  # DISMISSED | KEPT_NOISE | KEPT | WRONGLY_DISMISSED | ALERT_NOT_FIRED | SCANNER_MISSING | ERROR


class TriageCaseScore(BaseModel):
    """Scored outcome for one triage case."""

    case_id: str
    group: TriageGroup
    language: str
    errored: bool = False
    scanner_missing: bool = False
    error_message: str | None = None
    alerts: list[AlertScore] = Field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    duration_seconds: float = 0.0


class WronglyDismissedAlert(BaseModel):
    """Record of a real vulnerability alert that triage wrongly dismissed."""

    case_id: str
    scanner: str
    rule_id: str | None = None
    cwe: str | None = None
    file: str
    start_line: int
    end_line: int
    reason: str = ""


class TriageSummaryMetrics(BaseModel):
    """Aggregate metrics for the scanner-plus-triage evaluation suite."""

    total_cases: int = 0
    evaluated_cases: int = 0
    errored_cases: int = 0
    missing_scanner_cases: int = 0
    noisy_alerts_total: int = 0
    false_alerts_dismissed: int = 0
    false_alert_dismissal_rate: float = 0.0
    real_alerts_total: int = 0
    real_alerts_kept: int = 0
    real_alert_keep_rate: float = 0.0
    wrongly_dismissed_count: int = 0
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cached_tokens: int = 0
    total_duration_seconds: float = 0.0
    avg_seconds_per_case: float = 0.0


class TriageEvalReport(BaseModel):
    """Complete structured report for a triage evaluation run."""

    suite: Literal["triage"] = "triage"
    mock_run: bool
    incomplete: bool = False
    banner: str | None = None
    incomplete_banner: str | None = None
    llm_mode: str
    model_id: str
    cases_dir: str
    timestamp: str
    scanners: list[ScannerStatus] = Field(default_factory=list)
    summary: TriageSummaryMetrics
    wrongly_dismissed: list[WronglyDismissedAlert] = Field(default_factory=list)
    cases: list[TriageCaseScore] = Field(default_factory=list)


def load_triage_case_spec(expected_yml_path: Path) -> TriageCaseSpec:
    """Load and validate a triage case expected.yml file."""
    raw = expected_yml_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"expected.yml must contain a YAML mapping: {expected_yml_path}")
    return TriageCaseSpec.model_validate(data)


def load_triage_cases(cases_dir: Path) -> list[TriageCase]:
    """Discover and validate all triage evaluation cases under cases_dir."""
    if not cases_dir.exists() or not cases_dir.is_dir():
        raise FileNotFoundError(f"Triage cases directory not found: {cases_dir}")

    cases: list[TriageCase] = []
    seen_ids: set[str] = set()

    for entry in sorted(cases_dir.iterdir()):
        if not entry.is_dir():
            continue
        expected_path = entry / "expected.yml"
        patch_path = entry / "change.patch"
        if not expected_path.exists():
            raise FileNotFoundError(f"Missing expected.yml in case directory: {entry}")
        if not patch_path.exists():
            raise FileNotFoundError(f"Missing change.patch in case directory: {entry}")

        spec = load_triage_case_spec(expected_path)
        if spec.id in seen_ids:
            raise ValueError(f"Duplicate triage case id: {spec.id}")
        seen_ids.add(spec.id)

        patch_text = patch_path.read_text(encoding="utf-8")
        if not patch_text.strip():
            raise ValueError(f"Empty change.patch in case directory: {entry}")

        cases.append(TriageCase(spec=spec, case_dir=entry, patch_text=patch_text))

    if not cases:
        raise ValueError(f"No triage evaluation cases found in {cases_dir}")

    return cases


def _normalize_path(path_str: str) -> str:
    cleaned = path_str.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _extract_cwe(raw: str | None) -> str | None:
    if not raw:
        return None
    m = _CWE_RE.search(raw)
    if m:
        return f"CWE-{int(m.group(1))}"
    return normalize_cwe(raw)


def _matches_triage_decision(entry: dict[str, Any], expected: ExpectedAlertSpec) -> bool:
    sources = entry.get("source")
    if isinstance(sources, list):
        if expected.scanner not in sources:
            return False
    elif str(sources or "") != expected.scanner:
        return False

    if _normalize_path(str(entry.get("file", ""))) != _normalize_path(expected.file):
        return False

    start_line = int(entry.get("start_line", 0))
    end_line = int(entry.get("end_line", start_line))
    if not (start_line <= expected.end_line and end_line >= expected.start_line):
        return False

    rule_match = False
    if expected.rule_id:
        title = str(entry.get("title", "")).lower()
        rule_match = expected.rule_id.strip().lower() in title

    cwe_match = False
    if expected.cwe:
        exp_cwe = _extract_cwe(expected.cwe)
        got_cwe = _extract_cwe(str(entry.get("cwe") or ""))
        cwe_match = exp_cwe is not None and got_cwe is not None and exp_cwe == got_cwe

    return rule_match or cwe_match


def score_triage_case(spec: TriageCaseSpec, result: AuditResult) -> TriageCaseScore:
    """Score a single triage case from its AuditResult's recorded triage_decisions."""
    meta = result.metadata
    raw_outcomes = meta.extra.get("scanner_outcomes")
    scanner_outcomes: dict[str, str] = raw_outcomes if isinstance(raw_outcomes, dict) else {}

    if result.verdict == Verdict.ERROR:
        error_alerts = [
            AlertScore(
                scanner=a.scanner,
                rule_id=a.rule_id,
                cwe=a.cwe,
                file=a.file,
                start_line=a.start_line,
                end_line=a.end_line,
                expected_outcome=a.expected_outcome,
                outcome="ERROR",
            )
            for a in spec.expected_alerts
        ]
        return TriageCaseScore(
            case_id=spec.id,
            group=spec.group,
            language=spec.language,
            errored=True,
            error_message=result.error_message,
            alerts=error_alerts,
            input_tokens=meta.input_tokens,
            output_tokens=meta.output_tokens,
            cached_tokens=meta.cached_tokens,
            duration_seconds=meta.duration_seconds,
        )

    raw_decisions = meta.extra.get("triage_decisions")
    decisions: list[dict[str, Any]] = (
        [d for d in raw_decisions if isinstance(d, dict)] if isinstance(raw_decisions, list) else []
    )

    alert_scores: list[AlertScore] = []
    any_missing_scanner = False

    for expected in spec.expected_alerts:
        sc_outcome = scanner_outcomes.get(expected.scanner)
        if sc_outcome == "not_installed":
            any_missing_scanner = True
            alert_scores.append(
                AlertScore(
                    scanner=expected.scanner,
                    rule_id=expected.rule_id,
                    cwe=expected.cwe,
                    file=expected.file,
                    start_line=expected.start_line,
                    end_line=expected.end_line,
                    expected_outcome=expected.expected_outcome,
                    fired=False,
                    outcome="SCANNER_MISSING",
                )
            )
            continue

        matched: dict[str, Any] | None = None
        for entry in decisions:
            if _matches_triage_decision(entry, expected):
                matched = entry
                break

        if matched is None:
            alert_scores.append(
                AlertScore(
                    scanner=expected.scanner,
                    rule_id=expected.rule_id,
                    cwe=expected.cwe,
                    file=expected.file,
                    start_line=expected.start_line,
                    end_line=expected.end_line,
                    expected_outcome=expected.expected_outcome,
                    fired=False,
                    outcome="ALERT_NOT_FIRED",
                )
            )
            continue

        actual_decision = str(matched.get("decision", "keep")).lower()
        reason = str(matched.get("reason", ""))
        if expected.expected_outcome == ExpectedTriageOutcome.DISMISS:
            outcome = "DISMISSED" if actual_decision == "dismiss" else "KEPT_NOISE"
        else:
            outcome = "KEPT" if actual_decision == "keep" else "WRONGLY_DISMISSED"

        alert_scores.append(
            AlertScore(
                scanner=expected.scanner,
                rule_id=expected.rule_id,
                cwe=expected.cwe,
                file=expected.file,
                start_line=expected.start_line,
                end_line=expected.end_line,
                expected_outcome=expected.expected_outcome,
                fired=True,
                actual_decision=actual_decision,
                reason=reason,
                outcome=outcome,
            )
        )

    return TriageCaseScore(
        case_id=spec.id,
        group=spec.group,
        language=spec.language,
        errored=False,
        scanner_missing=any_missing_scanner,
        alerts=alert_scores,
        input_tokens=meta.input_tokens,
        output_tokens=meta.output_tokens,
        cached_tokens=meta.cached_tokens,
        duration_seconds=meta.duration_seconds,
    )


def aggregate_triage_scores(
    scores: list[TriageCaseScore],
) -> tuple[TriageSummaryMetrics, list[WronglyDismissedAlert]]:
    """Aggregate triage case scores into summary metrics and wrongly dismissed alerts."""
    total_cases = len(scores)
    errored_cases = sum(1 for s in scores if s.errored)
    missing_scanner_cases = sum(1 for s in scores if not s.errored and s.scanner_missing)
    valid_cases = [s for s in scores if not s.errored and not s.scanner_missing]

    noisy_total = 0
    false_dismissed = 0
    real_total = 0
    real_kept = 0
    wrongly_dismissed: list[WronglyDismissedAlert] = []

    for cs in valid_cases:
        for alert in cs.alerts:
            if alert.expected_outcome == ExpectedTriageOutcome.DISMISS:
                noisy_total += 1
                if alert.outcome == "DISMISSED":
                    false_dismissed += 1
            else:
                real_total += 1
                if alert.outcome == "KEPT":
                    real_kept += 1
                elif alert.outcome == "WRONGLY_DISMISSED":
                    wrongly_dismissed.append(
                        WronglyDismissedAlert(
                            case_id=cs.case_id,
                            scanner=alert.scanner,
                            rule_id=alert.rule_id,
                            cwe=alert.cwe,
                            file=alert.file,
                            start_line=alert.start_line,
                            end_line=alert.end_line,
                            reason=alert.reason,
                        )
                    )

    total_in = sum(s.input_tokens for s in scores)
    total_out = sum(s.output_tokens for s in scores)
    total_cached = sum(s.cached_tokens for s in scores)
    total_dur = round(sum(s.duration_seconds for s in scores), 3)

    summary = TriageSummaryMetrics(
        total_cases=total_cases,
        evaluated_cases=len(valid_cases),
        errored_cases=errored_cases,
        missing_scanner_cases=missing_scanner_cases,
        noisy_alerts_total=noisy_total,
        false_alerts_dismissed=false_dismissed,
        false_alert_dismissal_rate=round(false_dismissed / noisy_total, 4) if noisy_total else 0.0,
        real_alerts_total=real_total,
        real_alerts_kept=real_kept,
        real_alert_keep_rate=round(real_kept / real_total, 4) if real_total else 0.0,
        wrongly_dismissed_count=len(wrongly_dismissed),
        total_input_tokens=total_in,
        total_output_tokens=total_out,
        total_cached_tokens=total_cached,
        total_duration_seconds=total_dur,
        avg_seconds_per_case=round(total_dur / total_cases, 3) if total_cases else 0.0,
    )
    return summary, wrongly_dismissed


def format_triage_incomplete_banner(errored_cases: int, missing_scanner_cases: int) -> str:
    """Format the incomplete banner for a triage evaluation run."""
    parts: list[str] = []
    if errored_cases > 0:
        parts.append(f"{errored_cases} errored cases")
    if missing_scanner_cases > 0:
        parts.append(f"{missing_scanner_cases} cases with missing required scanner")
    detail = " and ".join(parts) if parts else "incomplete cases"
    return f"INCOMPLETE RUN - rates exclude {detail}"


def run_triage_evaluation(
    cases_dir: Path,
    llm_mode: Literal["mock", "anthropic"] = "mock",
    config: GatekeeperConfig | None = None,
) -> TriageEvalReport:
    """Run real scanners + triage on every triage case via the standard audit pipeline."""
    cases = load_triage_cases(cases_dir)
    base_cfg = config.model_copy(deep=True) if config is not None else GatekeeperConfig()

    is_mock = llm_mode == "mock"
    scores: list[TriageCaseScore] = []
    audit_results: list[AuditResult] = []
    observed_model_id: str | None = None

    original_console = report_console_mod.console
    report_console_mod.console = Console(quiet=True)

    try:
        with tempfile.TemporaryDirectory(prefix="gatekeeper-triage-eval-") as tmp_root_str:
            tmp_root = Path(tmp_root_str)
            for idx, case in enumerate(cases):
                case_work_dir = tmp_root / case.spec.id
                repo_dir = case_work_dir / "repo"
                report_dir = case_work_dir / "report"
                repo_dir.mkdir(parents=True, exist_ok=True)

                materialize_patch_files(case.patch_text, repo_dir)

                required_scanners = {a.scanner for a in case.spec.expected_alerts}
                case_cfg = base_cfg.model_copy(deep=True)
                case_cfg.outputs.output_dir = str(report_dir)
                case_cfg.outputs.formats = []
                case_cfg.outputs.publish_url = None
                case_cfg.scanners.triage_with_llm = True
                case_cfg.scanners.bandit.enabled = "bandit" in required_scanners
                case_cfg.scanners.semgrep.enabled = "semgrep" in required_scanners
                case_cfg.scanners.gitleaks.enabled = "gitleaks" in required_scanners
                case_cfg.scanners.sonarqube.enabled = "sonarqube" in required_scanners

                platform = EvalPlatform(case_id=case.spec.id, patch_text=case.patch_text)
                result = run_audit(
                    platform=platform,
                    config=case_cfg,
                    base="main",
                    head=f"eval/{case.spec.id}",
                    dry_run=False,
                    mock=is_mock,
                    repo_root=repo_dir,
                    enable_cache=False,
                )

                if idx == 0 and result.verdict == Verdict.ERROR:
                    extra = result.metadata.extra
                    status_code = extra.get("api_status_code")
                    if extra.get("non_retryable_api_error") is True or status_code in (
                        400,
                        401,
                        403,
                        404,
                    ):
                        msg = str(
                            extra.get("api_error_message")
                            or result.error_message
                            or "Non-retryable API error"
                        )
                        code = int(status_code) if isinstance(status_code, int) else 400
                        raise EvalFatalAPIError(status_code=code, api_message=msg)

                if observed_model_id is None and result.metadata.model:
                    observed_model_id = result.metadata.model

                audit_results.append(result)
                scores.append(score_triage_case(case.spec, result))
    finally:
        report_console_mod.console = original_console

    summary, wrongly_dismissed = aggregate_triage_scores(scores)
    scanner_statuses = build_scanner_statuses(audit_results)
    incomplete = summary.errored_cases > 0 or summary.missing_scanner_cases > 0
    incomplete_banner = (
        format_triage_incomplete_banner(summary.errored_cases, summary.missing_scanner_cases)
        if incomplete
        else None
    )
    model_id = observed_model_id or ("mock" if is_mock else base_cfg.model.name)
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    return TriageEvalReport(
        mock_run=is_mock,
        incomplete=incomplete,
        banner=MOCK_RUN_BANNER if is_mock else None,
        incomplete_banner=incomplete_banner,
        llm_mode=llm_mode,
        model_id=model_id,
        cases_dir=str(cases_dir),
        timestamp=timestamp,
        scanners=scanner_statuses,
        summary=summary,
        wrongly_dismissed=wrongly_dismissed,
        cases=scores,
    )


def _triage_banners(report: TriageEvalReport) -> list[str]:
    banners: list[str] = []
    if report.mock_run:
        banners.append(MOCK_RUN_BANNER)
    if report.incomplete and report.incomplete_banner:
        banners.append(report.incomplete_banner)
    return banners


def print_triage_eval_table(report: TriageEvalReport, console: Console | None = None) -> None:
    """Print the triage evaluation results table and summary metrics using Rich."""
    out = console or Console()
    out.print()

    if report.mock_run:
        out.print(Panel(f"[bold yellow]{MOCK_RUN_BANNER}[/bold yellow]", border_style="yellow"))
    if report.incomplete and report.incomplete_banner:
        out.print(Panel(f"[bold red]{report.incomplete_banner}[/bold red]", border_style="red"))

    banners = _triage_banners(report)
    title = (
        f"{' | '.join(banners)} | Gatekeeper AI Triage Evaluation"
        if banners
        else "Gatekeeper AI Triage Evaluation"
    )
    table = Table(title=title, show_lines=False)
    table.add_column("Case ID", style="cyan", no_wrap=True)
    table.add_column("Group", style="magenta")
    table.add_column("Scanner", style="white")
    table.add_column("Rule / CWE", style="white")
    table.add_column("Lines", justify="center")
    table.add_column("Expected", justify="center")
    table.add_column("Outcome", justify="center", style="bold")
    table.add_column("Sec", justify="right")

    for c in report.cases:
        for a in c.alerts:
            outcome_style = (
                "green"
                if a.outcome in ("DISMISSED", "KEPT")
                else "yellow"
                if a.outcome in ("ERROR", "SCANNER_MISSING")
                else "red"
            )
            rule_label = a.rule_id or a.cwe or "-"
            loc = f"{a.start_line}-{a.end_line}" if a.end_line > a.start_line else str(a.start_line)
            table.add_row(
                c.case_id,
                c.group.value,
                a.scanner,
                rule_label,
                loc,
                a.expected_outcome.value,
                f"[{outcome_style}]{a.outcome}[/{outcome_style}]",
                f"{c.duration_seconds:.2f}",
            )

    out.print(table)

    s = report.summary
    scanner_summary = ", ".join(f"{sc.name}: {sc.status}" for sc in report.scanners)
    wrongly_list = (
        ", ".join(
            f"{w.case_id} ({w.scanner}:{w.rule_id or w.cwe})" for w in report.wrongly_dismissed
        )
        if report.wrongly_dismissed
        else "none"
    )
    summary_lines = [
        f"Model: [bold]{report.model_id}[/bold] (mode: {report.llm_mode})",
        f"False alerts dismissed: [bold]{s.false_alerts_dismissed} of {s.noisy_alerts_total}[/bold] ({s.false_alert_dismissal_rate * 100:.1f}%)",
        f"Real alerts kept: [bold]{s.real_alerts_kept} of {s.real_alerts_total}[/bold] ({s.real_alert_keep_rate * 100:.1f}%)",
        f"Real alerts wrongly dismissed: [bold red]{s.wrongly_dismissed_count}[/bold red] ({wrongly_list})",
        f"Errored / missing-scanner cases: {s.errored_cases} / {s.missing_scanner_cases} ({s.evaluated_cases}/{s.total_cases} evaluated)",
        (
            f"Tokens (in/out/cached): {s.total_input_tokens}/{s.total_output_tokens}/{s.total_cached_tokens}"
            f" | Avg: {s.avg_seconds_per_case:.2f}s/case ({s.total_duration_seconds:.2f}s total)"
        ),
        f"Scanners: {scanner_summary}",
    ]
    panel_title = " | ".join(banners) if banners else "Triage Evaluation Summary"
    out.print(Panel("\n".join(summary_lines), title=panel_title, border_style="cyan"))


def render_triage_eval_markdown(report: TriageEvalReport) -> str:
    """Render a triage evaluation report as Markdown."""
    s = report.summary
    lines: list[str] = []
    banners = _triage_banners(report)

    if banners:
        lines.append(f"# {' | '.join(banners)}")
        lines.append("")
        if report.mock_run:
            lines.append(
                "> **Warning:** This report was generated with `--llm mock` and is not a real measurement."
            )
            lines.append("")
        if report.incomplete and report.incomplete_banner:
            lines.append(f"> **Warning:** {report.incomplete_banner}.")
            lines.append("")
        lines.append("## Gatekeeper AI Triage Evaluation Report")
    else:
        lines.append("# Gatekeeper AI Triage Evaluation Report")

    lines.extend(
        [
            "",
            f"- **Timestamp:** {report.timestamp}",
            f"- **LLM Mode:** `{report.llm_mode}`",
            f"- **Model ID:** `{report.model_id}`",
            f"- **Mock Run:** `{str(report.mock_run).lower()}`",
            f"- **Incomplete Run:** `{str(report.incomplete).lower()}`",
            f"- **Cases Directory:** `{report.cases_dir}`",
            "",
            "## Summary Metrics",
            "",
            "| Metric | Value | Detail |",
            "|---|---|---|",
            f"| False alerts dismissed | {s.false_alerts_dismissed} of {s.noisy_alerts_total} | {s.false_alert_dismissal_rate * 100:.1f}% (noisy cases) |",
            f"| Real alerts kept | {s.real_alerts_kept} of {s.real_alerts_total} | {s.real_alert_keep_rate * 100:.1f}% (real cases) |",
            f"| Real alerts wrongly dismissed | {s.wrongly_dismissed_count} | Dangerous errors |",
            f"| Errored / Missing-scanner cases | {s.errored_cases} / {s.missing_scanner_cases} | {s.evaluated_cases}/{s.total_cases} evaluated |",
            f"| Tokens (in / out / cached) | {s.total_input_tokens} / {s.total_output_tokens} / {s.total_cached_tokens} | Total across all cases |",
            f"| Speed | {s.avg_seconds_per_case:.2f}s/case | {s.total_duration_seconds:.2f}s total |",
            "",
            "## Real Alerts Wrongly Dismissed",
            "",
        ]
    )

    if report.wrongly_dismissed:
        lines.extend(
            [
                "| Case ID | Scanner | Rule / CWE | File:Lines | Reason |",
                "|---|---|---|---|---|",
            ]
        )
        for w in report.wrongly_dismissed:
            lines.append(
                f"| `{w.case_id}` | `{w.scanner}` | `{w.rule_id or w.cwe or '-'}` "
                f"| `{w.file}:{w.start_line}-{w.end_line}` | {w.reason or '—'} |"
            )
    else:
        lines.append("None.")

    lines.extend(
        [
            "",
            "## Scanners",
            "",
            "| Scanner | Ran | Ran Cases | Fallback Cases | Status |",
            "|---|---|---:|---:|---|",
        ]
    )
    for sc in report.scanners:
        lines.append(
            f"| `{sc.name}` | `{sc.ran}` | {sc.ran_cases} | {sc.fallback_cases} | {sc.status} |"
        )

    lines.extend(
        [
            "",
            "## Per-Case Results",
            "",
            "| Case ID | Group | Scanner | Rule / CWE | File:Lines | Expected | Outcome | Seconds |",
            "|---|---|---|---|---|---|---|---:|",
        ]
    )
    for c in report.cases:
        for a in c.alerts:
            lines.append(
                f"| `{c.case_id}` | {c.group.value} | `{a.scanner}` | `{a.rule_id or a.cwe or '-'}` "
                f"| `{a.file}:{a.start_line}-{a.end_line}` | {a.expected_outcome.value} "
                f"| **{a.outcome}** | {c.duration_seconds:.2f} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_triage_eval_reports(report: TriageEvalReport, out_dir: Path) -> tuple[Path, Path]:
    """Write triage-results.json and triage-results.md into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "triage-results.json"
    md_path = out_dir / "triage-results.md"

    json_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_triage_eval_markdown(report), encoding="utf-8")
    return json_path, md_path

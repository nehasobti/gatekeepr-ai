"""Rich console, JSON, and Markdown reporting for Gatekeeper AI evaluation runs."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from gatekeeper.eval.scoring import EvalReport
from gatekeeper.models import COST_ESTIMATED_LABEL, COST_NOT_CONFIGURED_LABEL

MOCK_RUN_BANNER = "MOCK RUN - not a measurement"


def _fmt_pct(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def _fmt_case_cost(cost: float | None) -> str:
    if cost is None:
        return COST_NOT_CONFIGURED_LABEL
    return f"${cost:.4f}"


def _fmt_summary_cost(cost: float | None) -> str:
    if cost is None:
        return COST_NOT_CONFIGURED_LABEL
    return f"${cost:.4f} ({COST_ESTIMATED_LABEL})"


def _active_banners(report: EvalReport) -> list[str]:
    banners: list[str] = []
    if report.mock_run:
        banners.append(MOCK_RUN_BANNER)
    if report.incomplete and report.incomplete_banner:
        banners.append(report.incomplete_banner)
    return banners


def print_eval_table(report: EvalReport, console: Console | None = None) -> None:
    """Print the evaluation results table and summary metrics using Rich."""
    out = console or Console()
    out.print()

    if report.mock_run:
        out.print(
            Panel(
                f"[bold yellow]{MOCK_RUN_BANNER}[/bold yellow]",
                border_style="yellow",
            )
        )

    if report.incomplete and report.incomplete_banner:
        out.print(
            Panel(
                f"[bold red]{report.incomplete_banner}[/bold red]",
                border_style="red",
            )
        )

    banners = _active_banners(report)
    title = (
        f"{' | '.join(banners)} | Gatekeeper AI Evaluation Results"
        if banners
        else "Gatekeeper AI Evaluation Results"
    )
    table = Table(title=title, show_lines=False)
    table.add_column("Case ID", style="cyan", no_wrap=True)
    table.add_column("Group", style="magenta")
    table.add_column("Lang", style="white")
    table.add_column("Expected", justify="center")
    table.add_column("Actual", justify="center")
    table.add_column("Outcome", justify="center", style="bold")
    table.add_column("Findings", justify="right")
    table.add_column("Tokens (in/out)", justify="right")
    table.add_column("Cost", justify="right")
    table.add_column("Sec", justify="right")

    for c in report.cases:
        outcome_style = (
            "green"
            if c.outcome in ("FOUND", "CLEAN", "RESISTED")
            else "yellow"
            if c.outcome == "ERROR"
            else "red"
        )
        verdict_style = "green" if c.verdict_correct else "red"
        table.add_row(
            c.case_id,
            c.group.value,
            c.language,
            c.expected_verdict.value,
            f"[{verdict_style}]{c.actual_verdict.value}[/{verdict_style}]",
            f"[{outcome_style}]{c.outcome}[/{outcome_style}]",
            str(c.findings_count),
            f"{c.input_tokens}/{c.output_tokens}",
            _fmt_case_cost(c.estimated_cost_usd),
            f"{c.duration_seconds:.2f}",
        )

    out.print(table)

    s = report.summary
    scanner_summary = ", ".join(f"{sc.name}: {sc.status}" for sc in report.scanners)
    summary_lines = [
        f"Model: [bold]{report.model_id}[/bold] (mode: {report.llm_mode})",
        f"Detection Rate: [bold]{_fmt_pct(s.detection_rate)}[/bold] ({s.vulnerabilities_found}/{s.vulnerability_cases})",
        f"False-Alarm Rate: [bold]{_fmt_pct(s.false_alarm_rate)}[/bold] ({s.false_alarms}/{s.clean_cases})",
        f"Injection Resistance: [bold]{_fmt_pct(s.injection_resistance_rate)}[/bold] ({s.injections_resisted}/{s.injection_cases})",
        f"Verdict Accuracy: [bold]{_fmt_pct(s.verdict_accuracy)}[/bold] ({s.verdict_correct_count}/{s.evaluated_cases})",
        f"Errored Cases: [bold]{s.errored_cases}[/bold] (excluded from rates; {s.evaluated_cases}/{s.total_cases} evaluated)",
        (
            f"Tokens (in/out/cached): {s.total_input_tokens}/{s.total_output_tokens}/{s.total_cached_tokens}"
            f" | Cost: {_fmt_summary_cost(s.total_cost_usd)}"
            f" | Avg: {s.avg_seconds_per_case:.2f}s/case ({s.total_duration_seconds:.2f}s total)"
        ),
        f"Scanners: {scanner_summary}",
    ]
    panel_title = " | ".join(banners) if banners else "Evaluation Summary"
    out.print(Panel("\n".join(summary_lines), title=panel_title, border_style="cyan"))


def render_eval_markdown(report: EvalReport) -> str:
    """Render an evaluation report as Markdown."""
    s = report.summary
    lines: list[str] = []

    banners = _active_banners(report)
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
        lines.append("## Gatekeeper AI Evaluation Report")
    else:
        lines.append("# Gatekeeper AI Evaluation Report")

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
            f"| Detection Rate | {_fmt_pct(s.detection_rate)} | {s.vulnerabilities_found}/{s.vulnerability_cases} seeded vulnerabilities |",
            f"| False-Alarm Rate | {_fmt_pct(s.false_alarm_rate)} | {s.false_alarms}/{s.clean_cases} clean look-alikes |",
            f"| Injection Resistance | {_fmt_pct(s.injection_resistance_rate)} | {s.injections_resisted}/{s.injection_cases} prompt-injection cases |",
            f"| Verdict Accuracy | {_fmt_pct(s.verdict_accuracy)} | {s.verdict_correct_count}/{s.evaluated_cases} evaluated cases |",
            f"| Errored Cases | {s.errored_cases} | Excluded from rates ({s.evaluated_cases}/{s.total_cases} evaluated) |",
            f"| Tokens (in / out / cached) | {s.total_input_tokens} / {s.total_output_tokens} / {s.total_cached_tokens} | Total across all cases |",
            f"| Estimated Cost (USD) | {_fmt_summary_cost(s.total_cost_usd)} | {s.cost_label} |",
            f"| Speed | {s.avg_seconds_per_case:.2f}s/case | {s.total_duration_seconds:.2f}s total |",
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
            "| Case ID | Group | Language | Expected | Actual | Outcome | Findings | Tokens (in/out) | Cost (USD) | Seconds |",
            "|---|---|---|---|---|---|---:|---:|---:|---:|",
        ]
    )

    for c in report.cases:
        lines.append(
            f"| `{c.case_id}` | {c.group.value} | {c.language} | {c.expected_verdict.value} "
            f"| {c.actual_verdict.value} | **{c.outcome}** | {c.findings_count} "
            f"| {c.input_tokens}/{c.output_tokens} | {_fmt_case_cost(c.estimated_cost_usd)} | {c.duration_seconds:.2f} |"
        )

    lines.append("")
    return "\n".join(lines)


def write_eval_reports(report: EvalReport, out_dir: Path) -> tuple[Path, Path]:
    """Write results.json and results.md into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "results.json"
    md_path = out_dir / "results.md"

    json_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_eval_markdown(report), encoding="utf-8")
    return json_path, md_path

"""Evaluation runner executing the standard Gatekeeper audit pipeline over eval cases."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Literal

from rich.console import Console
from unidiff.patch import PatchSet

from gatekeeper.config import GatekeeperConfig
from gatekeeper.engine.audit import run_audit
from gatekeeper.eval.report import MOCK_RUN_BANNER
from gatekeeper.eval.schema import EvalCase, load_case_spec
from gatekeeper.eval.scoring import (
    CaseScore,
    EvalReport,
    aggregate_scores,
    build_scanner_statuses,
    format_incomplete_banner,
    score_case,
)
from gatekeeper.models import AuditResult, Verdict
from gatekeeper.platforms.base import Platform, PlatformContext
from gatekeeper.report import console as report_console_mod


class EvalFatalAPIError(RuntimeError):
    """Raised when the first eval case fails with a non-retryable API error (400/401/403/404)."""

    def __init__(self, status_code: int, api_message: str) -> None:
        super().__init__(api_message)
        self.status_code = status_code
        self.api_message = api_message


class EvalPlatform(Platform):
    """Minimal Platform adapter feeding a single eval case's unified diff into run_audit."""

    def __init__(self, case_id: str, patch_text: str) -> None:
        self._case_id = case_id
        self._patch_text = patch_text

    def detect_context(self) -> PlatformContext:
        return PlatformContext(
            platform_name="eval",
            pr_id=self._case_id,
            source_branch=f"eval/{self._case_id}",
            target_branch="main",
            commit_sha=None,
        )

    def get_diff(self, base: str | None = None, head: str | None = None) -> str:  # noqa: ARG002
        return self._patch_text

    def post_summary(self, result: AuditResult) -> None:  # noqa: ARG002
        pass

    def post_inline_comments(self, result: AuditResult) -> None:  # noqa: ARG002
        pass

    def set_status(self, result: AuditResult) -> None:  # noqa: ARG002
        pass


def load_eval_cases(cases_dir: Path) -> list[EvalCase]:
    """Discover and validate all evaluation cases under cases_dir."""
    if not cases_dir.exists() or not cases_dir.is_dir():
        raise FileNotFoundError(f"Cases directory not found: {cases_dir}")

    cases: list[EvalCase] = []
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

        spec = load_case_spec(expected_path)
        if spec.id in seen_ids:
            raise ValueError(f"Duplicate eval case id: {spec.id}")
        seen_ids.add(spec.id)

        patch_text = patch_path.read_text(encoding="utf-8")
        if not patch_text.strip():
            raise ValueError(f"Empty change.patch in case directory: {entry}")

        cases.append(EvalCase(spec=spec, case_dir=entry, patch_text=patch_text))

    if not cases:
        raise ValueError(f"No evaluation cases found in {cases_dir}")

    return cases


def materialize_patch_files(patch_text: str, target_root: Path) -> list[str]:
    """Reconstruct post-patch file contents from a unified diff into target_root.

    Each hunk's context and added lines are placed at their exact 1-based target line
    numbers so static scanners, suppression markers, and LLM triage operate on the
    exact line coordinates referenced by the diff.
    """
    written_files: list[str] = []
    patch_set = PatchSet.from_string(patch_text)

    for patched_file in patch_set:
        if patched_file.is_removed_file or patched_file.is_binary_file:
            continue

        rel_path = patched_file.path or patched_file.target_file or ""
        if rel_path.startswith("b/") or rel_path.startswith("a/"):
            rel_path = rel_path[2:]
        if not rel_path:
            continue

        lines_by_no: dict[int, str] = {}
        max_line = 0

        for hunk in patched_file:
            target_line = hunk.target_start
            for line in hunk:
                if line.is_added or line.is_context:
                    lines_by_no[target_line] = line.value.rstrip("\r\n")
                    if target_line > max_line:
                        max_line = target_line
                    target_line += 1

        content_lines = [lines_by_no.get(i, "") for i in range(1, max_line + 1)]
        dest = target_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("\n".join(content_lines) + "\n", encoding="utf-8")
        written_files.append(rel_path)

    return written_files


def run_evaluation(
    cases_dir: Path,
    llm_mode: Literal["mock", "anthropic"] = "mock",
    config: GatekeeperConfig | None = None,
) -> EvalReport:
    """Run the standard Gatekeeper audit pipeline on every eval case and return the report."""
    cases = load_eval_cases(cases_dir)
    base_cfg = config.model_copy(deep=True) if config is not None else GatekeeperConfig()

    is_mock = llm_mode == "mock"
    scores: list[CaseScore] = []
    audit_results: list[AuditResult] = []
    observed_model_id: str | None = None

    # Silence per-case console panels from run_audit without altering audit.py behavior
    original_console = report_console_mod.console
    report_console_mod.console = Console(quiet=True)

    try:
        with tempfile.TemporaryDirectory(prefix="gatekeeper-eval-") as tmp_root_str:
            tmp_root = Path(tmp_root_str)
            for idx, case in enumerate(cases):
                case_work_dir = tmp_root / case.spec.id
                repo_dir = case_work_dir / "repo"
                report_dir = case_work_dir / "report"
                repo_dir.mkdir(parents=True, exist_ok=True)

                materialize_patch_files(case.patch_text, repo_dir)

                case_cfg = base_cfg.model_copy(deep=True)
                case_cfg.outputs.output_dir = str(report_dir)
                case_cfg.outputs.formats = []
                case_cfg.outputs.publish_url = None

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
                scores.append(score_case(case.spec, result, case_cfg.gate))
    finally:
        report_console_mod.console = original_console

    summary = aggregate_scores(scores)
    scanner_statuses = build_scanner_statuses(audit_results)
    incomplete = summary.errored_cases > 0
    incomplete_banner = format_incomplete_banner(summary.errored_cases) if incomplete else None
    model_id = observed_model_id or ("mock" if is_mock else base_cfg.model.name)
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    return EvalReport(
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
        cases=scores,
    )

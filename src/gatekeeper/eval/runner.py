"""Evaluation runner executing the standard Gatekeeper audit pipeline over eval cases."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Literal

from rich.console import Console
from unidiff.patch import PatchSet

from gatekeeper.config import GatekeeperConfig, ScannersConfig
from gatekeeper.engine.audit import run_audit
from gatekeeper.eval.report import MOCK_RUN_BANNER
from gatekeeper.eval.schema import EvalCase, load_case_spec
from gatekeeper.eval.scoring import (
    CaseScore,
    EvalReport,
    ScannerStatus,
    aggregate_scores,
    score_case,
)
from gatekeeper.models import AuditResult
from gatekeeper.platforms.base import Platform, PlatformContext
from gatekeeper.report import console as report_console_mod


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


def detect_scanner_status(scanners_config: ScannersConfig) -> list[ScannerStatus]:
    """Inspect all configured static scanners and report availability honestly."""
    statuses: list[ScannerStatus] = []

    # Semgrep
    semgrep_installed = shutil.which("semgrep") is not None
    if not scanners_config.semgrep.enabled:
        statuses.append(
            ScannerStatus(
                name="semgrep",
                enabled=False,
                available=semgrep_installed,
                ran=False,
                status="disabled",
            )
        )
    elif semgrep_installed:
        statuses.append(
            ScannerStatus(
                name="semgrep",
                enabled=True,
                available=True,
                ran=True,
                status="available (ran)",
            )
        )
    else:
        statuses.append(
            ScannerStatus(
                name="semgrep",
                enabled=True,
                available=False,
                ran=False,
                status="not available",
            )
        )

    # Bandit
    bandit_installed = shutil.which("bandit") is not None
    bandit_enabled = scanners_config.bandit.enabled
    if bandit_enabled is False:
        statuses.append(
            ScannerStatus(
                name="bandit",
                enabled=False,
                available=bandit_installed,
                ran=False,
                status="disabled",
            )
        )
    elif bandit_installed:
        statuses.append(
            ScannerStatus(
                name="bandit",
                enabled=bandit_enabled,
                available=True,
                ran=True,
                status="available (ran)",
            )
        )
    else:
        statuses.append(
            ScannerStatus(
                name="bandit",
                enabled=bandit_enabled,
                available=False,
                ran=False,
                status="not available",
            )
        )

    # Gitleaks (binary vs built-in regex fallback)
    gitleaks_installed = shutil.which("gitleaks") is not None
    if not scanners_config.gitleaks.enabled:
        statuses.append(
            ScannerStatus(
                name="gitleaks",
                enabled=False,
                available=gitleaks_installed,
                ran=False,
                status="disabled",
            )
        )
    elif gitleaks_installed:
        statuses.append(
            ScannerStatus(
                name="gitleaks",
                enabled=True,
                available=True,
                ran=True,
                status="available (cli ran)",
            )
        )
    else:
        statuses.append(
            ScannerStatus(
                name="gitleaks",
                enabled=True,
                available=False,
                ran=True,
                status="not available (built-in regex fallback ran)",
            )
        )

    # SonarQube
    sonar_cfg = scanners_config.sonarqube
    sonar_configured = bool(
        os.environ.get(sonar_cfg.url_env)
        and os.environ.get(sonar_cfg.token_env)
        and sonar_cfg.project_key
    )
    if not sonar_cfg.enabled:
        statuses.append(
            ScannerStatus(
                name="sonarqube",
                enabled=False,
                available=sonar_configured,
                ran=False,
                status="disabled",
            )
        )
    elif sonar_configured:
        statuses.append(
            ScannerStatus(
                name="sonarqube",
                enabled=True,
                available=True,
                ran=True,
                status="available (ran)",
            )
        )
    else:
        statuses.append(
            ScannerStatus(
                name="sonarqube",
                enabled=True,
                available=False,
                ran=False,
                status="not available",
            )
        )

    return statuses


def run_evaluation(
    cases_dir: Path,
    llm_mode: Literal["mock", "anthropic"] = "mock",
    config: GatekeeperConfig | None = None,
) -> EvalReport:
    """Run the standard Gatekeeper audit pipeline on every eval case and return the report."""
    cases = load_eval_cases(cases_dir)
    base_cfg = config.model_copy(deep=True) if config is not None else GatekeeperConfig()
    scanner_statuses = detect_scanner_status(base_cfg.scanners)

    is_mock = llm_mode == "mock"
    scores: list[CaseScore] = []
    observed_model_id: str | None = None

    # Silence per-case console panels from run_audit without altering audit.py behavior
    original_console = report_console_mod.console
    report_console_mod.console = Console(quiet=True)

    try:
        with tempfile.TemporaryDirectory(prefix="gatekeeper-eval-") as tmp_root_str:
            tmp_root = Path(tmp_root_str)
            for case in cases:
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

                if observed_model_id is None and result.metadata.model:
                    observed_model_id = result.metadata.model

                scores.append(score_case(case.spec, result, case_cfg.gate))
    finally:
        report_console_mod.console = original_console

    summary = aggregate_scores(scores)
    model_id = "mock" if is_mock else (observed_model_id or base_cfg.model.name)
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    return EvalReport(
        mock_run=is_mock,
        banner=MOCK_RUN_BANNER if is_mock else None,
        llm_mode=llm_mode,
        model_id=model_id,
        cases_dir=str(cases_dir),
        timestamp=timestamp,
        scanners=scanner_statuses,
        summary=summary,
        cases=scores,
    )

"""Evaluation harness for measuring Gatekeeper AI detection and gate accuracy."""

from gatekeeper.eval.report import (
    MOCK_RUN_BANNER,
    print_eval_table,
    write_eval_reports,
)
from gatekeeper.eval.runner import (
    EvalFatalAPIError,
    EvalPlatform,
    load_eval_cases,
    materialize_patch_files,
    run_evaluation,
)
from gatekeeper.eval.schema import (
    CaseGroup,
    EvalCase,
    EvalCaseSpec,
    ExpectedFindingSpec,
    load_case_spec,
)
from gatekeeper.eval.scoring import (
    CaseScore,
    EvalReport,
    EvalSummaryMetrics,
    ScannerStatus,
    aggregate_scores,
    build_scanner_statuses,
    format_incomplete_banner,
    matches_expected_finding,
    normalize_cwe,
    score_case,
)

__all__ = [
    "MOCK_RUN_BANNER",
    "CaseGroup",
    "CaseScore",
    "EvalCase",
    "EvalCaseSpec",
    "EvalFatalAPIError",
    "EvalPlatform",
    "EvalReport",
    "EvalSummaryMetrics",
    "ExpectedFindingSpec",
    "ScannerStatus",
    "aggregate_scores",
    "build_scanner_statuses",
    "format_incomplete_banner",
    "load_case_spec",
    "load_eval_cases",
    "matches_expected_finding",
    "materialize_patch_files",
    "normalize_cwe",
    "print_eval_table",
    "run_evaluation",
    "score_case",
    "write_eval_reports",
]

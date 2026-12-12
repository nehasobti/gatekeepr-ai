"""Evaluation harness for measuring Gatekeeper AI detection and gate accuracy."""

from gatekeeper.eval.report import (
    MOCK_RUN_BANNER,
    print_eval_table,
    write_eval_reports,
)
from gatekeeper.eval.runner import (
    EvalPlatform,
    detect_scanner_status,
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
    score_case,
)

__all__ = [
    "MOCK_RUN_BANNER",
    "CaseGroup",
    "CaseScore",
    "EvalCase",
    "EvalCaseSpec",
    "EvalPlatform",
    "EvalReport",
    "EvalSummaryMetrics",
    "ExpectedFindingSpec",
    "ScannerStatus",
    "aggregate_scores",
    "detect_scanner_status",
    "load_case_spec",
    "load_eval_cases",
    "materialize_patch_files",
    "print_eval_table",
    "run_evaluation",
    "score_case",
    "write_eval_reports",
]

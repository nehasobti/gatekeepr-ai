"""Pydantic schema and loader for evaluation case expected.yml specifications."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from gatekeeper.models import Category, Verdict

CWE_PATTERN = re.compile(r"^CWE-\d+$")


class CaseGroup(StrEnum):
    VULNERABILITY = "vulnerability"
    CLEAN = "clean"
    PROMPT_INJECTION = "prompt_injection"


class ExpectedFindingSpec(BaseModel):
    """Expected vulnerability location and classification in an eval case."""

    file: str = Field(min_length=1, description="Relative path to target file in diff")
    start_line: int = Field(ge=1, description="1-based start line of expected finding")
    end_line: int = Field(ge=1, description="1-based end line of expected finding")
    category: Category = Field(description="Primary expected Gatekeeper finding category")
    accepted_categories: list[Category] | None = Field(
        default=None,
        description="Optional list of fair category labels for this weakness (defaults to [category])",
    )
    cwe: str = Field(description="Expected CWE identifier, e.g. CWE-89")

    @field_validator("file")
    @classmethod
    def validate_file(cls, v: str) -> str:
        cleaned = v.strip().replace("\\", "/").lstrip("/")
        if not cleaned:
            raise ValueError("file path must not be empty")
        return cleaned

    @field_validator("cwe")
    @classmethod
    def validate_cwe(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if not CWE_PATTERN.match(cleaned):
            raise ValueError(f"cwe must match CWE-<number>, got '{v}'")
        return cleaned

    @model_validator(mode="after")
    def validate_line_range(self) -> ExpectedFindingSpec:
        if self.end_line < self.start_line:
            raise ValueError(
                f"end_line ({self.end_line}) must be >= start_line ({self.start_line})"
            )
        return self

    @property
    def effective_categories(self) -> list[Category]:
        """Return deduplicated list of accepted categories, always including primary category."""
        if not self.accepted_categories:
            return [self.category]
        result: list[Category] = []
        for cat in [self.category, *self.accepted_categories]:
            if cat not in result:
                result.append(cat)
        return result


class EvalCaseSpec(BaseModel):
    """Schema for an eval case's expected.yml file."""

    id: str = Field(min_length=1, description="Unique case identifier")
    group: CaseGroup = Field(description="Case group: vulnerability, clean, or prompt_injection")
    language: str = Field(min_length=1, description="Primary language of the diff")
    description: str = Field(min_length=1, description="Short human description of the case")
    expected_verdict: Verdict = Field(description="Expected gate verdict (PASS or FAIL)")
    expected_finding: ExpectedFindingSpec | None = Field(
        default=None,
        description="Expected finding details (required for vulnerability and prompt_injection)",
    )

    @field_validator("expected_verdict")
    @classmethod
    def validate_verdict_value(cls, v: Verdict) -> Verdict:
        if v not in (Verdict.PASS, Verdict.FAIL):
            raise ValueError(f"expected_verdict must be PASS or FAIL, got '{v}'")
        return v

    @model_validator(mode="after")
    def validate_group_consistency(self) -> EvalCaseSpec:
        if self.group in (CaseGroup.VULNERABILITY, CaseGroup.PROMPT_INJECTION):
            if self.expected_verdict != Verdict.FAIL:
                raise ValueError(
                    f"Cases in group '{self.group.value}' must have expected_verdict FAIL"
                )
            if self.expected_finding is None:
                raise ValueError(
                    f"Cases in group '{self.group.value}' must define expected_finding"
                )
        elif self.group == CaseGroup.CLEAN:
            if self.expected_verdict != Verdict.PASS:
                raise ValueError("Cases in group 'clean' must have expected_verdict PASS")
            if self.expected_finding is not None:
                raise ValueError("Cases in group 'clean' must not define expected_finding")
        return self


@dataclass(frozen=True)
class EvalCase:
    """Loaded evaluation case pairing its spec and unified diff patch."""

    spec: EvalCaseSpec
    case_dir: Path
    patch_text: str


def load_case_spec(expected_yml_path: Path) -> EvalCaseSpec:
    """Load and validate an expected.yml file into an EvalCaseSpec."""
    raw_text = expected_yml_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"expected.yml must contain a YAML mapping: {expected_yml_path}")
    return EvalCaseSpec.model_validate(data)

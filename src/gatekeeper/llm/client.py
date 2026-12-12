"""Anthropic Claude LLM client with prompt caching, forced tool schemas, and retries."""

from __future__ import annotations

import inspect
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anthropic
import httpx2
import jinja2
from anthropic.resources.messages import Messages
from anthropic.types import Message
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from gatekeeper.config import GatekeeperConfig, ModelPricingConfig
from gatekeeper.models import (
    Category,
    Confidence,
    Finding,
    Severity,
    generate_finding_id,
)

logger = logging.getLogger("gatekeeper.llm.client")

PROMPT_VERSION = "1.0.0"

NON_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({400, 401, 403, 404})
_CREATE_SUPPORTS_TEMPERATURE: bool = "temperature" in inspect.signature(Messages.create).parameters


class NonRetryableAPIError(RuntimeError):
    """Raised on non-retryable Anthropic API errors (400, 401, 403, 404)."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.api_message = message


FINDINGS_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "file": {
                        "type": "string",
                        "description": "Path relative to repo root",
                    },
                    "start_line": {
                        "type": "integer",
                        "description": "Start line number in new file",
                    },
                    "end_line": {
                        "type": "integer",
                        "description": "End line number in new file",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["high", "medium", "low"],
                    },
                    "category": {
                        "type": "string",
                        "enum": [
                            "injection",
                            "auth",
                            "secrets",
                            "crypto",
                            "xss",
                            "ssrf",
                            "deserialization",
                            "access_control",
                            "error_handling",
                            "performance",
                            "maintainability",
                            "bug",
                            "other",
                        ],
                    },
                    "owasp": {
                        "type": ["string", "null"],
                        "description": "OWASP category e.g. A03:2021 Injection",
                    },
                    "cwe": {
                        "type": ["string", "null"],
                        "description": "CWE id e.g. CWE-89",
                    },
                    "title": {
                        "type": "string",
                        "description": "Short issue title under 100 characters",
                    },
                    "explanation": {
                        "type": "string",
                        "description": "Clear explanation of why this is an issue",
                    },
                    "suggested_fix": {
                        "type": "string",
                        "description": "Actionable suggested fix",
                    },
                },
                "required": [
                    "file",
                    "start_line",
                    "end_line",
                    "severity",
                    "confidence",
                    "category",
                    "owasp",
                    "cwe",
                    "title",
                    "explanation",
                    "suggested_fix",
                ],
                "additionalProperties": False,
            },
        }
    },
    "required": ["findings"],
    "additionalProperties": False,
}

TRIAGE_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "is_valid": {"type": "boolean"},
                    "reason": {"type": "string"},
                },
                "required": ["finding_id", "is_valid", "reason"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["verdicts"],
    "additionalProperties": False,
}

SUBMIT_FINDINGS_TOOL: dict[str, Any] = {
    "name": "submit_findings",
    "description": "Submit code review findings discovered in the diff.",
    "input_schema": FINDINGS_OUTPUT_SCHEMA,
}

SUBMIT_TRIAGE_TOOL: dict[str, Any] = {
    "name": "submit_triage",
    "description": "Submit triage verdicts indicating whether scanner findings are true positives or false positives.",
    "input_schema": TRIAGE_OUTPUT_SCHEMA,
}


@dataclass
class TokenUsageTracker:
    input_tokens: int = 0
    output_tokens: int = 0
    cached_read_tokens: int = 0
    cached_creation_tokens: int = 0

    def add(
        self,
        input_tokens: int,
        output_tokens: int,
        cached_read: int = 0,
        cached_creation: int = 0,
    ) -> None:
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        self.cached_read_tokens += cached_read
        self.cached_creation_tokens += cached_creation

    @property
    def total_cached(self) -> int:
        return self.cached_read_tokens + self.cached_creation_tokens

    def calculate_cost_usd(self, pricing: ModelPricingConfig | None = None) -> float | None:
        """Compute estimated USD cost using configured per-million-token rates.

        Anthropic's usage.input_tokens reports only non-cached input tokens (it
        already excludes cache_read_input_tokens and cache_creation_input_tokens),
        so each token bucket is billed directly at its configured rate.
        """
        if pricing is None:
            return None

        cost = (
            (self.input_tokens * (pricing.input_per_mtok / 1_000_000))
            + (self.cached_read_tokens * (pricing.cache_read_per_mtok / 1_000_000))
            + (self.cached_creation_tokens * (pricing.cache_write_per_mtok / 1_000_000))
            + (self.output_tokens * (pricing.output_per_mtok / 1_000_000))
        )
        return round(cost, 4)


class LLMClient:
    """Claude LLM client handling prompt rendering, tool calls, and caching."""

    def __init__(
        self,
        config: GatekeeperConfig,
        api_key: str | None = None,
        http_client: httpx2.Client | None = None,
    ) -> None:
        self.config = config
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ValueError("ANTHROPIC_API_KEY environment variable is not set")

        if http_client is not None:
            self.client = anthropic.Anthropic(api_key=self.api_key, http_client=http_client)
        else:
            self.client = anthropic.Anthropic(api_key=self.api_key)
        self.tracker = TokenUsageTracker()
        self.actual_model_id: str | None = None
        self.last_triage_reasons: dict[str, str] = {}
        self.prompts_dir = Path(__file__).parent / "prompts"
        self.jinja_env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(self.prompts_dir)),
            autoescape=False,
        )

    def render_system_prompt(self, pass_name: str) -> str:
        template_file = f"{pass_name}.md"
        template = self.jinja_env.get_template(template_file)
        return str(
            template.render(
                prompt_version=PROMPT_VERSION,
                custom_rules=self.config.review.custom_rules,
            )
        )

    def _build_create_kwargs(
        self,
        system_blocks: list[Any],
        messages_payload: list[Any],
        output_schema: dict[str, Any],
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.config.model.name,
            "max_tokens": self.config.model.max_output_tokens,
            "system": system_blocks,
            "messages": messages_payload,
            "output_config": {
                "format": {
                    "type": "json_schema",
                    "schema": output_schema,
                }
            },
        }
        if self.config.model.temperature is not None:
            if _CREATE_SUPPORTS_TEMPERATURE:
                kwargs["temperature"] = self.config.model.temperature
            else:
                kwargs["extra_body"] = {"temperature": self.config.model.temperature}
        return kwargs

    @retry(
        reraise=True,
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        retry=retry_if_exception_type(
            (
                anthropic.RateLimitError,
                anthropic.InternalServerError,
                anthropic.APIConnectionError,
            )
        ),
    )
    def _call_claude_structured(
        self,
        system_prompt: str,
        user_message: str,
        output_schema: dict[str, Any],
    ) -> Message:
        system_blocks: list[Any] = [
            {
                "type": "text",
                "text": system_prompt,
                "cache_control": {"type": "ephemeral"},
            }
        ]
        messages_payload: list[Any] = [{"role": "user", "content": user_message}]

        create_kwargs = self._build_create_kwargs(
            system_blocks=system_blocks,
            messages_payload=messages_payload,
            output_schema=output_schema,
        )
        try:
            response = self.client.messages.create(**create_kwargs)
        except anthropic.NotFoundError as exc:
            raise NonRetryableAPIError(
                404,
                f"Anthropic model '{self.config.model.name}' was not found (API 404). "
                "Update model.name in gatekeeper.yml or check your Anthropic account access.",
            ) from exc
        except anthropic.APIStatusError as exc:
            if exc.status_code in NON_RETRYABLE_STATUS_CODES:
                raise NonRetryableAPIError(exc.status_code, str(exc)) from exc
            raise

        if isinstance(response, Message):
            if response.model:
                self.actual_model_id = response.model
            self._raise_on_unusable_stop_reason(response)
            return response
        raise RuntimeError(f"Unexpected response type from Claude: {type(response)}")

    def _raise_on_unusable_stop_reason(self, response: Message) -> None:
        """Fail loudly when Claude stopped without a complete answer.

        A refusal or a truncated response carries no usable findings. Treating either
        as "no findings" would let risky code pass, so both fail the pass instead.
        """
        if response.stop_reason == "refusal":
            self._record_usage(response)
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) or "unspecified"
            raise RuntimeError(
                f"Claude declined to review this content (refusal, category: {category}). "
                "No findings were produced for it."
            )
        if response.stop_reason == "max_tokens":
            self._record_usage(response)
            raise RuntimeError(
                "Claude's response was cut off at model.max_output_tokens "
                f"({self.config.model.max_output_tokens}). Raise it in gatekeeper.yml."
            )

    def _call_claude_with_tool(
        self,
        system_prompt: str,
        user_message: str,
    ) -> Message:
        return self._call_claude_structured(
            system_prompt=system_prompt,
            user_message=user_message,
            output_schema=FINDINGS_OUTPUT_SCHEMA,
        )

    @staticmethod
    def _extract_structured_list(
        response: Message,
        expected_key: str,
        legacy_tool_name: str,
    ) -> list[Any] | None:
        """Extract a structured list from a JSON text block or legacy tool_use block."""
        for block in response.content:
            if (
                block.type == "tool_use"
                and block.name == legacy_tool_name
                and isinstance(block.input, dict)
            ):
                items = block.input.get(expected_key)
                if isinstance(items, list):
                    return items

        for block in response.content:
            if block.type == "text":
                raw = block.text.strip()
                if not raw:
                    continue
                if raw.startswith("```"):
                    lines = raw.splitlines()
                    if len(lines) >= 2 and lines[-1].strip() == "```":
                        raw = "\n".join(lines[1:-1]).strip()
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    items = parsed.get(expected_key)
                    if isinstance(items, list):
                        return items

        return None

    def _record_usage(self, response: Message) -> None:
        cache_read = getattr(response.usage, "cache_read_input_tokens", 0) or 0
        cache_write = getattr(response.usage, "cache_creation_input_tokens", 0) or 0
        self.tracker.add(
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            cached_read=cache_read,
            cached_creation=cache_write,
        )

    def review_chunk(
        self,
        chunk_content: str,
        pass_name: str,
        valid_lines: dict[str, set[int]],
    ) -> list[Finding]:
        """Run a review pass over a diff chunk and extract findings."""
        if self.tracker.input_tokens >= self.config.budget.max_input_tokens_per_run:
            if self.config.budget.on_budget_exceeded == "fail":
                raise RuntimeError("Token budget exceeded limit")
            elif self.config.budget.on_budget_exceeded == "skip_remaining":
                return []

        system_prompt = self.render_system_prompt(pass_name)
        user_message = f"Please review the following git diff for {pass_name}:\n\n```diff\n{chunk_content}\n```"

        findings_data: list[Any] | None = None
        for attempt in range(2):
            response = self._call_claude_with_tool(system_prompt, user_message)
            self._record_usage(response)
            findings_data = self._extract_structured_list(
                response=response,
                expected_key="findings",
                legacy_tool_name="submit_findings",
            )
            if findings_data is not None:
                break
            if attempt == 0:
                logger.warning(
                    "Claude response for %s pass contained no usable structured result; retrying once.",
                    pass_name,
                )

        if findings_data is None:
            raise RuntimeError(
                f"Claude response for '{pass_name}' pass contained no usable structured result after retry."
            )

        findings: list[Finding] = []
        for item in findings_data:
            if isinstance(item, dict):
                parsed = self._parse_finding_item(item, valid_lines)
                if parsed is not None:
                    findings.append(parsed)

        return findings

    def triage_findings(
        self,
        findings: list[Finding],
        snippets: dict[str, str],
    ) -> list[Finding]:
        """Triage static analysis findings with Claude to filter out false positives."""
        if not findings:
            return []

        if self.tracker.input_tokens >= self.config.budget.max_input_tokens_per_run:
            if self.config.budget.on_budget_exceeded == "fail":
                raise RuntimeError("Token budget exceeded limit")
            elif self.config.budget.on_budget_exceeded == "skip_remaining":
                return findings

        system_prompt = self.render_system_prompt("triage")
        items_payload = [
            {
                "finding_id": f.id,
                "file": f.file,
                "line": f.start_line,
                "title": f.title,
                "explanation": f.explanation,
                "code_context": snippets.get(f.id, ""),
            }
            for f in findings
        ]

        user_message = "Please triage the following static scanner findings:\n\n" + json.dumps(
            items_payload, indent=2
        )

        try:
            verdicts: list[Any] | None = None
            for attempt in range(2):
                response = self._call_claude_structured(
                    system_prompt=system_prompt,
                    user_message=user_message,
                    output_schema=TRIAGE_OUTPUT_SCHEMA,
                )
                self._record_usage(response)
                verdicts = self._extract_structured_list(
                    response=response,
                    expected_key="verdicts",
                    legacy_tool_name="submit_triage",
                )
                if verdicts is not None:
                    break
                if attempt == 0:
                    logger.warning(
                        "Claude triage response contained no usable structured result; retrying once."
                    )

            if verdicts is None:
                raise RuntimeError(
                    "Claude triage response contained no usable structured result after retry."
                )

            valid_ids: set[str] = set()
            reasons: dict[str, str] = {}
            for v in verdicts:
                if isinstance(v, dict):
                    fid = str(v.get("finding_id", ""))
                    if fid:
                        reasons[fid] = str(v.get("reason", ""))
                    if v.get("is_valid") is True:
                        valid_ids.add(fid)
            self.last_triage_reasons = reasons

            return [f for f in findings if f.id in valid_ids]
        except NonRetryableAPIError:
            raise
        except Exception as e:
            logger.warning(f"LLM triage failed: {e}. Retaining original findings.")
            return findings

    def _parse_finding_item(
        self,
        item: dict[str, Any],
        valid_lines: dict[str, set[int]],
    ) -> Finding | None:
        try:
            file_path = str(item.get("file", ""))
            start_line = int(item.get("start_line", 0))
            end_line = int(item.get("end_line", start_line))

            file_valid = valid_lines.get(file_path)
            if file_valid is not None:
                lines_in_range = set(range(start_line, end_line + 1))
                if not (lines_in_range & file_valid):
                    return None

            sev = Severity(str(item.get("severity", "medium")).lower())
            conf = Confidence(str(item.get("confidence", "medium")).lower())
            cat_str = str(item.get("category", "other")).lower()
            try:
                cat = Category(cat_str)
            except ValueError:
                cat = Category.OTHER

            title = str(item.get("title", ""))[:100]
            expl = str(item.get("explanation", ""))
            fix = str(item.get("suggested_fix", ""))
            owasp = item.get("owasp")
            cwe = item.get("cwe")

            f_id = generate_finding_id(file_path, cat, title)

            return Finding(
                id=f_id,
                file=file_path,
                start_line=start_line,
                end_line=end_line,
                severity=sev,
                confidence=conf,
                category=cat,
                owasp=str(owasp) if owasp else None,
                cwe=str(cwe) if cwe else None,
                title=title,
                explanation=expl,
                suggested_fix=fix,
                source=["claude"],
            )
        except Exception:
            return None

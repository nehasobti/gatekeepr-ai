"""Unit tests for Claude LLMClient with mocked Message objects."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import anthropic
import httpx2
import pytest
from anthropic.types import Message, ToolUseBlock, Usage

from gatekeeper.config import GatekeeperConfig, ModelPricingConfig
from gatekeeper.engine.audit import run_audit
from gatekeeper.eval.runner import EvalPlatform
from gatekeeper.llm.client import (
    PROMPT_VERSION,
    LLMClient,
    NonRetryableAPIError,
    TokenUsageTracker,
)
from gatekeeper.models import (
    COST_ESTIMATED_LABEL,
    COST_NOT_CONFIGURED_LABEL,
    Category,
    Severity,
)


def test_token_usage_tracker_and_cost() -> None:
    tracker = TokenUsageTracker()
    tracker.add(input_tokens=10000, output_tokens=2000, cached_read=4000, cached_creation=1000)

    assert tracker.input_tokens == 10000
    assert tracker.output_tokens == 2000
    assert tracker.cached_read_tokens == 4000
    assert tracker.cached_creation_tokens == 1000
    assert tracker.total_cached == 5000

    # Without configured pricing, cost is not guessed
    assert tracker.calculate_cost_usd() is None

    # With configured pricing, input_tokens is billed directly (excludes cached buckets)
    pricing = ModelPricingConfig(
        input_per_mtok=4.0,
        output_per_mtok=20.0,
        cache_read_per_mtok=0.5,
        cache_write_per_mtok=5.0,
    )
    # 10k*4/1M (0.04) + 4k*0.5/1M (0.002) + 1k*5/1M (0.005) + 2k*20/1M (0.04) = 0.0870
    assert tracker.calculate_cost_usd(pricing) == 0.087


def test_render_system_prompt() -> None:
    cfg = GatekeeperConfig()
    cfg.review.custom_rules = ["Custom rule A", "Custom rule B"]
    client = LLMClient(config=cfg, api_key="sk-ant-test-key")

    prompt = client.render_system_prompt("security")
    assert PROMPT_VERSION in prompt
    assert "Custom rule A" in prompt
    assert "OWASP Top 10" in prompt


def test_review_chunk_success() -> None:
    cfg = GatekeeperConfig()
    client = LLMClient(config=cfg, api_key="sk-ant-test-key")

    mock_msg = Message(
        id="msg_123",
        type="message",
        role="assistant",
        model="claude-sonnet-latest",
        content=[
            ToolUseBlock(
                id="toolu_123",
                type="tool_use",
                name="submit_findings",
                input={
                    "findings": [
                        {
                            "file": "src/app.py",
                            "start_line": 5,
                            "end_line": 5,
                            "severity": "critical",
                            "confidence": "high",
                            "category": "injection",
                            "owasp": "A03:2021 Injection",
                            "cwe": "CWE-89",
                            "title": "SQL Injection",
                            "explanation": "Untrusted input",
                            "suggested_fix": "Use parameterized queries",
                        }
                    ]
                },
            )
        ],
        usage=Usage(
            input_tokens=120,
            output_tokens=60,
            cache_read_input_tokens=40,
            cache_creation_input_tokens=0,
        ),
    )

    client._call_claude_with_tool = MagicMock(return_value=mock_msg)  # type: ignore[method-assign]

    findings = client.review_chunk(
        chunk_content="### File: src/app.py\n    5 + query = 'SELECT'",
        pass_name="security",
        valid_lines={"src/app.py": {5}},
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.file == "src/app.py"
    assert f.start_line == 5
    assert f.severity == Severity.CRITICAL
    assert f.category == Category.INJECTION
    assert client.tracker.input_tokens == 120
    assert client.tracker.cached_read_tokens == 40


def test_review_chunk_drops_findings_outside_diff() -> None:
    cfg = GatekeeperConfig()
    client = LLMClient(config=cfg, api_key="sk-ant-test-key")

    mock_msg = Message(
        id="msg_123",
        type="message",
        role="assistant",
        model="claude-sonnet-latest",
        content=[
            ToolUseBlock(
                id="toolu_123",
                type="tool_use",
                name="submit_findings",
                input={
                    "findings": [
                        {
                            "file": "src/app.py",
                            "start_line": 99,
                            "end_line": 99,
                            "severity": "high",
                            "confidence": "high",
                            "category": "injection",
                            "title": "Outside diff",
                            "explanation": "Not in diff",
                            "suggested_fix": "Fix",
                        }
                    ]
                },
            )
        ],
        usage=Usage(input_tokens=100, output_tokens=50),
    )

    client._call_claude_with_tool = MagicMock(return_value=mock_msg)  # type: ignore[method-assign]

    # Line 99 is not in valid_lines
    findings = client.review_chunk(
        chunk_content="diff",
        pass_name="security",
        valid_lines={"src/app.py": {5, 6}},
    )
    assert len(findings) == 0


def test_budget_exceeded_handling() -> None:
    cfg = GatekeeperConfig()
    cfg.budget.max_input_tokens_per_run = 100
    cfg.budget.on_budget_exceeded = "fail"
    client = LLMClient(config=cfg, api_key="sk-ant-test-key")
    client.tracker.input_tokens = 200

    with pytest.raises(RuntimeError, match="Token budget exceeded"):
        client.review_chunk("diff", "security", {})

    cfg.budget.on_budget_exceeded = "skip_remaining"
    assert client.review_chunk("diff", "security", {}) == []


def _mock_anthropic_message_json(
    response_model: str = "claude-sonnet-5-5-20260101",
    text: str | None = None,
) -> dict[str, object]:
    payload_text = text if text is not None else json.dumps({"findings": []})
    return {
        "id": "msg_http_01",
        "type": "message",
        "role": "assistant",
        "model": response_model,
        "content": [
            {
                "type": "text",
                "text": payload_text,
            }
        ],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 500,
            "output_tokens": 100,
            "cache_read_input_tokens": 200,
            "cache_creation_input_tokens": 0,
        },
    }


def test_http_model_not_found_names_configured_model() -> None:
    def handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            404,
            json={
                "type": "error",
                "error": {"type": "not_found_error", "message": "model: claude-nonexistent-99"},
            },
        )

    cfg = GatekeeperConfig()
    cfg.model.name = "claude-nonexistent-99"
    mock_http = httpx2.Client(transport=httpx2.MockTransport(handler))
    client = LLMClient(config=cfg, api_key="sk-ant-test-key", http_client=mock_http)

    with pytest.raises(RuntimeError, match="claude-nonexistent-99"):
        client.review_chunk("diff", "security", {"src/app.py": {1}})


def test_http_temperature_sent_only_when_set_and_response_model_recorded() -> None:
    captured_bodies: list[dict[str, object]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured_bodies.append(json.loads(request.content.decode("utf-8")))
        return httpx2.Response(200, json=_mock_anthropic_message_json("claude-sonnet-5-5-20260101"))

    mock_http = httpx2.Client(transport=httpx2.MockTransport(handler))

    # 1. Default config: temperature unset -> omitted from HTTP request body
    cfg_unset = GatekeeperConfig()
    assert cfg_unset.model.temperature is None
    client_unset = LLMClient(config=cfg_unset, api_key="sk-ant-test-key", http_client=mock_http)
    client_unset.review_chunk("diff", "security", {"src/app.py": {1}})

    body_unset = captured_bodies[-1]
    assert "temperature" not in body_unset
    assert "tool_choice" not in body_unset
    assert "tools" not in body_unset
    assert isinstance(body_unset.get("output_config"), dict)
    assert body_unset["model"] == "claude-sonnet-5-5"
    assert client_unset.actual_model_id == "claude-sonnet-5-5-20260101"

    # 2. Temperature explicitly set -> included in HTTP request body
    cfg_set = GatekeeperConfig()
    cfg_set.model.temperature = 0.2
    client_set = LLMClient(config=cfg_set, api_key="sk-ant-test-key", http_client=mock_http)
    client_set.review_chunk("diff", "security", {"src/app.py": {1}})

    body_set = captured_bodies[-1]
    assert body_set["temperature"] == 0.2


def test_audit_records_response_model_and_cost_labels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")

    def handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json=_mock_anthropic_message_json("claude-sonnet-5-5-20260101"))

    real_anthropic_cls = anthropic.Anthropic

    def fake_anthropic(*args: object, **kwargs: object) -> anthropic.Anthropic:
        kwargs["http_client"] = httpx2.Client(transport=httpx2.MockTransport(handler))
        return real_anthropic_cls(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("gatekeeper.llm.client.anthropic.Anthropic", fake_anthropic)

    patch_text = (
        "diff --git a/src/a.py b/src/a.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/src/a.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+x = 1\n"
    )
    platform = EvalPlatform(case_id="http-test", patch_text=patch_text)

    # Without pricing configured
    cfg_unpriced = GatekeeperConfig()
    cfg_unpriced.review.passes = ["security"]
    cfg_unpriced.outputs.output_dir = str(tmp_path / "out1")
    cfg_unpriced.outputs.formats = ["json", "markdown", "html"]
    res1 = run_audit(
        platform=platform,
        config=cfg_unpriced,
        mock=False,
        repo_root=tmp_path,
        enable_cache=False,
    )
    assert res1.metadata.model == "claude-sonnet-5-5-20260101"
    assert res1.metadata.estimated_cost_usd is None
    assert res1.metadata.cost_label == COST_NOT_CONFIGURED_LABEL
    assert COST_NOT_CONFIGURED_LABEL in (tmp_path / "out1" / "report.md").read_text(
        encoding="utf-8"
    )
    assert COST_NOT_CONFIGURED_LABEL in (tmp_path / "out1" / "report.html").read_text(
        encoding="utf-8"
    )
    json1 = json.loads((tmp_path / "out1" / "report.json").read_text(encoding="utf-8"))
    assert json1["metadata"]["estimated_cost_usd"] is None
    assert json1["metadata"]["cost_label"] == COST_NOT_CONFIGURED_LABEL

    # With pricing configured
    cfg_priced = GatekeeperConfig()
    cfg_priced.review.passes = ["security"]
    cfg_priced.model.pricing = ModelPricingConfig(
        input_per_mtok=10.0,
        output_per_mtok=20.0,
        cache_read_per_mtok=1.0,
        cache_write_per_mtok=12.5,
    )
    cfg_priced.outputs.output_dir = str(tmp_path / "out2")
    cfg_priced.outputs.formats = ["json", "markdown", "html"]
    res2 = run_audit(
        platform=platform,
        config=cfg_priced,
        mock=False,
        repo_root=tmp_path,
        enable_cache=False,
    )
    assert res2.metadata.model == "claude-sonnet-5-5-20260101"
    # 500*10/1M (0.005) + 200*1/1M (0.0002) + 100*20/1M (0.002) = 0.0072
    assert res2.metadata.estimated_cost_usd == 0.0072
    assert res2.metadata.cost_label == COST_ESTIMATED_LABEL
    assert COST_ESTIMATED_LABEL in (tmp_path / "out2" / "report.md").read_text(encoding="utf-8")
    assert COST_ESTIMATED_LABEL in (tmp_path / "out2" / "report.html").read_text(encoding="utf-8")


def test_http_text_only_response_retries_once_then_fails() -> None:
    call_count = 0

    def handler(_request: httpx2.Request) -> httpx2.Response:
        nonlocal call_count
        call_count += 1
        return httpx2.Response(
            200,
            json=_mock_anthropic_message_json(text="Everything looks good to me, no issues found!"),
        )

    cfg = GatekeeperConfig()
    mock_http = httpx2.Client(transport=httpx2.MockTransport(handler))
    client = LLMClient(config=cfg, api_key="sk-ant-test-key", http_client=mock_http)

    with pytest.raises(RuntimeError, match="no usable structured result"):
        client.review_chunk("diff", "security", {"src/app.py": {1}})

    # Retried exactly once => 2 total HTTP calls
    assert call_count == 2


def test_http_400_is_not_retried() -> None:
    call_count = 0

    def handler(_request: httpx2.Request) -> httpx2.Response:
        nonlocal call_count
        call_count += 1
        return httpx2.Response(
            400,
            json={
                "type": "error",
                "error": {"type": "invalid_request_error", "message": "bad request param"},
            },
        )

    cfg = GatekeeperConfig()
    mock_http = httpx2.Client(transport=httpx2.MockTransport(handler))
    client = LLMClient(config=cfg, api_key="sk-ant-test-key", http_client=mock_http)

    with pytest.raises(NonRetryableAPIError) as exc_info:
        client.review_chunk("diff", "security", {"src/app.py": {1}})

    assert exc_info.value.status_code == 400
    assert call_count == 1


def _stopped_message_json(stop_reason: str) -> dict[str, object]:
    body = _mock_anthropic_message_json("claude-sonnet-5-5")
    body["stop_reason"] = stop_reason
    body["content"] = []
    if stop_reason == "refusal":
        body["stop_details"] = {"type": "refusal", "category": "cyber", "explanation": None}
    return body


@pytest.mark.parametrize(
    ("stop_reason", "expected"),
    [("refusal", "declined to review"), ("max_tokens", "cut off at model.max_output_tokens")],
)
def test_refusal_and_truncation_fail_the_pass_without_retry(
    stop_reason: str, expected: str
) -> None:
    calls: list[int] = []

    def handler(_request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(200, json=_stopped_message_json(stop_reason))

    mock_http = httpx2.Client(transport=httpx2.MockTransport(handler))
    client = LLMClient(config=GatekeeperConfig(), api_key="sk-ant-test-key", http_client=mock_http)

    with pytest.raises(RuntimeError, match=expected):
        client.review_chunk("diff", "security", {"src/app.py": {1}})

    assert len(calls) == 1
    assert client.tracker.output_tokens > 0


def test_default_max_output_tokens_leaves_room_for_thinking() -> None:
    assert GatekeeperConfig().model.max_output_tokens == 16000

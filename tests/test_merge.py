"""Unit tests for finding deduplication and merging."""

from gatekeeper.engine.merge import merge_and_dedupe_findings
from gatekeeper.models import Category, Confidence, Finding, Severity


def test_merge_same_location_and_category() -> None:
    f1 = Finding.create(
        file="src/app.py",
        start_line=15,
        end_line=15,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=Category.INJECTION,
        title="SQL injection",
        explanation="Untrusted input",
        suggested_fix="Bind parameters",
        source=["semgrep"],
    )
    f2 = Finding.create(
        file="src/app.py",
        start_line=15,
        end_line=15,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        title="SQL injection detected",
        explanation="Dangerous string concatenation",
        suggested_fix="Use parameterized queries",
        source=["claude"],
    )

    merged = merge_and_dedupe_findings([[f1], [f2]])
    assert len(merged) == 1
    result = merged[0]
    # Retains highest severity and confidence
    assert result.severity == Severity.CRITICAL
    assert result.confidence == Confidence.HIGH
    # Merges sources
    assert set(result.source) == {"semgrep", "claude"}


def test_dedupe_different_categories() -> None:
    f1 = Finding.create(
        file="src/app.py",
        start_line=15,
        end_line=15,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        title="SQL injection",
        explanation="Untrusted input",
        suggested_fix="Bind parameters",
    )
    f2 = Finding.create(
        file="src/app.py",
        start_line=15,
        end_line=15,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SECRES,
        title="Secret leak",
        explanation="API key",
        suggested_fix="Env var",
    )

    merged = merge_and_dedupe_findings([[f1], [f2]])
    assert len(merged) == 2


def test_merge_three_sources_adjacent_lines_prefers_claude() -> None:
    semgrep_f = Finding.create(
        file="app/orders.py",
        start_line=31,
        end_line=31,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        title="Subprocess Shell True",
        explanation="Semgrep detected shell=True.",
        suggested_fix="",
        source=["semgrep"],
    )
    bandit_f = Finding.create(
        file="app/orders.py",
        start_line=31,
        end_line=31,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-78",
        title="B602: Subprocess Popen With Shell Equals True",
        explanation="subprocess call with shell=True identified, security issue.",
        suggested_fix="",
        source=["bandit"],
    )
    claude_f = Finding.create(
        file="app/orders.py",
        start_line=30,
        end_line=31,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-78",
        title="OS Command Injection via shell=True",
        explanation="User-controlled batch_name is interpolated into a shell command.",
        suggested_fix='subprocess.run(["tar", "-czf", output_path, src_dir], shell=False, check=True)',
        source=["claude"],
    )

    merged = merge_and_dedupe_findings([[semgrep_f, bandit_f], [claude_f]])
    assert len(merged) == 1
    m = merged[0]
    assert m.source == ["bandit", "claude", "semgrep"]
    assert m.severity == Severity.CRITICAL
    assert m.start_line == 30
    assert m.end_line == 31
    assert m.title == "OS Command Injection via shell=True"
    assert m.explanation == claude_f.explanation
    assert m.suggested_fix == claude_f.suggested_fix


def test_merge_same_cwe_different_category_within_two_lines() -> None:
    f1 = Finding.create(
        file="src/files.py",
        start_line=10,
        end_line=10,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.ACCESS_CONTROL,
        cwe="CWE-22",
        title="Path Traversal",
        explanation="Unvalidated path join",
        suggested_fix="Validate resolved path against base dir",
        source=["claude"],
    )
    f2 = Finding.create(
        file="src/files.py",
        start_line=12,
        end_line=12,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-22",
        title="Path Injection",
        explanation="Scanner path traversal alert",
        suggested_fix="",
        source=["semgrep"],
    )

    merged = merge_and_dedupe_findings([[f1], [f2]])
    assert len(merged) == 1
    assert merged[0].source == ["claude", "semgrep"]
    assert merged[0].title == "Path Traversal"


def test_does_not_merge_findings_more_than_two_lines_apart() -> None:
    f1 = Finding.create(
        file="src/db.py",
        start_line=10,
        end_line=10,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-89",
        title="SQLi 1",
        explanation="First query",
        suggested_fix="Param 1",
        source=["claude"],
    )
    f2 = Finding.create(
        file="src/db.py",
        start_line=14,
        end_line=14,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe="CWE-89",
        title="SQLi 2",
        explanation="Second query",
        suggested_fix="Param 2",
        source=["semgrep"],
    )

    merged = merge_and_dedupe_findings([[f1], [f2]])
    assert len(merged) == 2

"""Finding merging and deduplication logic."""

from __future__ import annotations

import re

from gatekeeper.models import Finding

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _normalize_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _extract_cwe_ids(cwe: str | None) -> set[str]:
    if not cwe:
        return set()
    return {f"CWE-{int(m)}" for m in _CWE_RE.findall(cwe)}


def _lines_close(a: Finding, b: Finding, tolerance: int = 2) -> bool:
    return a.start_line <= b.end_line + tolerance and b.start_line <= a.end_line + tolerance


def _same_weakness(a: Finding, b: Finding) -> bool:
    """Return True if two findings describe the same weakness on overlapping or adjacent lines."""
    if _normalize_path(a.file) != _normalize_path(b.file):
        return False
    if not _lines_close(a, b, tolerance=2):
        return False

    cwe_a = _extract_cwe_ids(a.cwe)
    cwe_b = _extract_cwe_ids(b.cwe)
    if cwe_a and cwe_b and (cwe_a & cwe_b):
        return True
    return a.category == b.category


def _merge_cluster(cluster: list[Finding]) -> Finding:
    """Merge a cluster of findings describing the same weakness into one finding."""
    if len(cluster) == 1:
        return cluster[0]

    # Prefer Claude's finding for title, explanation, fix, and category when present
    claude_findings = [f for f in cluster if "claude" in f.source]
    if claude_findings:
        primary = max(claude_findings, key=lambda f: (f.severity.rank, f.confidence.rank))
    else:
        primary = max(cluster, key=lambda f: (f.severity.rank, f.confidence.rank))

    best_sev = max(cluster, key=lambda f: f.severity.rank).severity
    best_conf = max(cluster, key=lambda f: f.confidence.rank).confidence
    merged_sources = sorted({src for f in cluster for src in f.source})

    start_line = min(f.start_line for f in cluster)
    end_line = max(f.end_line for f in cluster)

    # Prefer Claude's non-empty fix, else the first non-empty fix from any source
    best_fix = primary.suggested_fix.strip()
    if not best_fix:
        for f in cluster:
            if f.suggested_fix.strip():
                best_fix = f.suggested_fix.strip()
                break

    best_cwe = primary.cwe
    if not best_cwe:
        for f in cluster:
            if f.cwe:
                best_cwe = f.cwe
                break

    best_owasp = primary.owasp
    if not best_owasp:
        for f in cluster:
            if f.owasp:
                best_owasp = f.owasp
                break

    return Finding(
        id=primary.id,
        file=primary.file,
        start_line=start_line,
        end_line=end_line,
        severity=best_sev,
        confidence=best_conf,
        category=primary.category,
        owasp=best_owasp,
        cwe=best_cwe,
        title=primary.title,
        explanation=primary.explanation,
        suggested_fix=best_fix,
        source=merged_sources,
    )


def merge_and_dedupe_findings(findings_lists: list[list[Finding]]) -> list[Finding]:
    """Combine multiple findings lists, merging same-weakness findings across sources."""
    all_findings: list[Finding] = [f for flist in findings_lists for f in flist]
    clusters: list[list[Finding]] = []

    for f in all_findings:
        matched_indices = [
            idx
            for idx, cluster in enumerate(clusters)
            if any(_same_weakness(existing, f) for existing in cluster)
        ]
        if not matched_indices:
            clusters.append([f])
        else:
            first_idx = matched_indices[0]
            clusters[first_idx].append(f)
            # If f bridges multiple clusters, merge them into first_idx
            for extra_idx in reversed(matched_indices[1:]):
                clusters[first_idx].extend(clusters.pop(extra_idx))

    merged = [_merge_cluster(cluster) for cluster in clusters]

    # Secondary deduplication by fingerprint ID if any remain
    by_id: dict[str, Finding] = {}
    for f in merged:
        if f.id not in by_id:
            by_id[f.id] = f
        else:
            cur = by_id[f.id]
            if f.severity > cur.severity:
                by_id[f.id] = f

    return list(by_id.values())

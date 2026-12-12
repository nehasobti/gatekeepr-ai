# Gatekeeper AI Triage Evaluation Report

Copied from the summary of [GitHub Actions run 48960901610](https://github.com/nehasobti/gatekeepr-ai/actions/runs/48960901610) on commit `f9508e4`. The raw JSON is attached to that run as the `evaluation-results` artifact.

- **Timestamp:** `2026-12-12T10:04:07Z`
- **LLM Mode:** `anthropic`
- **Model ID:** `claude-sonnet-5-5`
- **Mock Run:** `false`
- **Incomplete Run:** `false`
- **Cases Directory:** `evals/triage-cases`

## Summary Metrics

| Metric | Value | Detail |
| :--- | :--- | :--- |
| False alerts dismissed | 7 of 8 | 87.5% (noisy cases) |
| Real alerts kept | 9 of 9 | 100.0% (real cases) |
| Real alerts wrongly dismissed | 0 | Dangerous errors |
| Errored / Missing-scanner cases | 0 / 0 | 16/16 evaluated |
| Tokens (in / out / cached) | 11154 / 15207 / 53440 | Total across all cases |
| Speed | 7.09s/case | 113.38s total |

## Real Alerts Wrongly Dismissed

None.

## Scanners

| Scanner | Ran | Ran Cases | Fallback Cases | Status |
| :--- | :--- | :--- | :--- | :--- |
| semgrep | True | 1 | 0 | ran on 1 cases |
| bandit | True | 16 | 0 | ran on 16 cases |
| gitleaks | False | 0 | 0 | disabled |
| sonarqube | False | 0 | 0 | disabled |

## Per-Case Results

| Case ID | Group | Scanner | Rule / CWE | File:Lines | Expected | Outcome | Seconds |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| noisy-01-py-subprocess-fixed | noisy | bandit | B603 | src/ops/git_info.py:7-12 | dismiss | DISMISSED | 6.47 |
| noisy-02-py-md5-cache-key | noisy | bandit | B324 | src/cache/thumbnails.py:8-8 | dismiss | DISMISSED | 8.13 |
| noisy-03-py-test-fake-password | noisy | bandit | B105 | tests/test_login_form.py:5-5 | dismiss | DISMISSED | 2.71 |
| noisy-04-py-test-assert | noisy | bandit | B101 | tests/test_pricing.py:9-9 | dismiss | DISMISSED | 2.30 |
| noisy-05-py-dev-bind-all | noisy | bandit | B104 | scripts/dev_server.py:8-8 | dismiss | DISMISSED | 8.02 |
| noisy-06-py-random-shuffle | noisy | bandit | B311 | src/ui/playlist.py:7-7 | dismiss | DISMISSED | 3.74 |
| noisy-07-py-temp-constant | noisy | bandit | B108 | scripts/preview_export.py:5-5 | dismiss | KEPT_NOISE | 11.13 |
| noisy-08-py-try-except-pass-cleanup | noisy | bandit | B110 | src/cache/cleanup.py:9-10 | dismiss | DISMISSED | 9.44 |
| real-01-py-subprocess-shell | real | bandit | B602 | src/exports/bundle.py:8-8 | keep | KEPT | 11.35 |
| real-01-py-subprocess-shell | real | semgrep | Subprocess Shell True | src/exports/bundle.py:8-8 | keep | KEPT | 11.35 |
| real-02-py-pickle-loads | real | bandit | B301 | src/api/session_decoder.py:8-8 | keep | KEPT | 6.69 |
| real-03-py-yaml-unsafe-load | real | bandit | B506 | src/config/import_rules.py:8-8 | keep | KEPT | 5.83 |
| real-04-py-sqli-format | real | bandit | B608 | src/accounts/queries.py:9-9 | keep | KEPT | 5.09 |
| real-05-py-eval-user-input | real | bandit | B307 | src/billing/formula.py:5-5 | keep | KEPT | 9.51 |
| real-06-py-requests-no-verify | real | bandit | B501 | src/payments/client.py:10-12 | keep | KEPT | 7.87 |
| real-07-py-md5-password | real | bandit | B324 | src/auth/password_store.py:7-7 | keep | KEPT | 9.09 |
| real-08-py-mktemp-race | real | bandit | B306 | src/exports/csv_writer.py:7-7 | keep | KEPT | 6.04 |

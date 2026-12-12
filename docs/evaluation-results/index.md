# Evaluation Results

This section publishes unedited evaluation outputs produced by `gatekeeper eval`.

## Recorded Runs

- **2026-12-12, review suite (`claude-sonnet-5-5`)**: Claude's own review of 24 diffs.
  - [Markdown report](2026-12-12/results.md)
  - [Raw JSON report](2026-12-12/results.json)
- **2026-12-12, triage suite (`claude-sonnet-5-5`)**: scanner alerts dismissed or kept across 16 diffs.
  - [Markdown report](2026-12-12/triage-results.md) (copied from the GitHub Actions run summary; the raw JSON is an artifact of that run)

## Limits to Keep in Mind

- The review set consists of 24 small, synthetic, single-file diffs rather than production pull requests.
- The published artifact is a single run, not an average across repeated trials.
- During the review run, Semgrep and Bandit were not installed in the environment, so only the built-in secret check ran beside Claude (SonarQube was disabled).
- The triage set is 16 small, synthetic, single-file Python diffs. Bandit raised the alert in all 16 and Semgrep in only one, so it measures triage of Bandit alerts far more than Semgrep alerts. The built-in secret check was disabled for this suite.
- In the triage run one harmless alert (a fixed temp path in a preview script) was kept as a finding instead of dismissed.
- Cost was not configured during the run (`model.pricing` unset), so token counts and timing are recorded without a USD cost estimate.
- See [Evaluation Suite](../evaluation.md) for the scoring rules and full methodology.

# Evaluation Results

This section publishes unedited evaluation outputs produced by `gatekeeper eval`.

## Recorded Runs

- **2026-12-12 (`claude-sonnet-5-5`)**:
  - [Markdown report](2026-12-12/results.md)
  - [Raw JSON report](2026-12-12/results.json)

## Limits to Keep in Mind

- The evaluation set consists of 24 small, synthetic, single-file diffs rather than production pull requests.
- The published artifact is a single run, not an average across repeated trials.
- During this run, Semgrep and Bandit were not installed in the environment, so only the built-in secret check ran beside Claude (SonarQube was disabled).
- Cost was not configured during the run (`model.pricing` unset), so token counts and timing are recorded without a USD cost estimate.
- See [Evaluation Suite](../evaluation.md) for the scoring rules and full methodology.

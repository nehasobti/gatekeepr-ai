# Cost Guide & Token Optimization

Gatekeeper AI incorporates multiple layers of caching and budgeting to keep token consumption predictable.

---

## 1. Token Budgeting

In `gatekeeper.yml`:

```yaml
budget:
  max_input_tokens_per_run: 200000
  on_budget_exceeded: warn   # warn | fail | skip_remaining
```

- `warn`: Logs a warning when the budget ceiling is exceeded, continuing review.
- `fail`: Halts execution and fails the audit immediately.
- `skip_remaining`: Ceases LLM evaluation of remaining chunks.

---

## 2. Prompt Caching

Gatekeeper AI marks its system instructions, OWASP rulesets, and custom guidelines with Anthropic's **ephemeral prompt caching** (`cache_control: { type: "ephemeral" }`).

- When analyzing multiple chunks or review passes, the system prompt is written to cache once and read from cache on subsequent requests.
- Anthropic's `usage.input_tokens` reports only non-cached input tokens (it excludes `cache_read_input_tokens` and `cache_creation_input_tokens`). Gatekeeper bills each bucket separately at its configured rate.

---

## 3. Result Caching

Review findings for each chunk are cached locally in `.gatekeeper/cache` using SHA-256 hashes computed from:
- Exact chunk diff content
- Pass name (`security` vs `quality`)
- Prompt version
- Model name
- Sorted list of custom rules

When a developer pushes a minor commit or re-runs a workflow on an existing PR, unmodified chunks are fetched from cache with zero API calls.

---

## 4. Configuring Cost Estimation (`model.pricing`)

Gatekeeper AI does not hard-code or guess model prices. By default `model.pricing` is unset and every report shows `not configured` (`null` in JSON).

To enable cost estimates, copy the current USD per 1M token rates for your chosen model from Anthropic's pricing page into `gatekeeper.yml`:

```yaml
model:
  name: claude-sonnet-5-5
  pricing:
    input_per_mtok: <input_rate>
    output_per_mtok: <output_rate>
    cache_read_per_mtok: <cache_read_rate>
    cache_write_per_mtok: <cache_write_rate>
```

When `model.pricing` is configured, all reports (console, Markdown, HTML, JSON, evaluation output, and dashboard payloads) label the figure as **`estimated at configured rates`**.

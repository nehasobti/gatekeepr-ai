# Demo Pull Request Kit

This kit lets a repository owner demonstrate Gatekeeper AI end to end on a real GitHub pull request with Claude (`claude-sonnet-5-5` by default, configurable in `gatekeeper.yml`) alongside **Semgrep**, **Bandit**, and **Gitleaks**.

## What Is Included

- `app/orders.py`: A minimal, clean Python module on `main`.
- `demo-pr.patch`: A branch-ready patch against `app/orders.py` that introduces:
  1. A **SQL injection** (`CWE-89`) in `find_orders_by_customer_email`.
  2. A **command injection** (`CWE-78`) in `export_receipt_bundle` via `subprocess.run(..., shell=True)`.
  3. A **clean helper** (`format_order_total`) that should not trigger a blocking finding.
- `gatekeeper.yml`: Starter configuration with Semgrep, Bandit, Gitleaks, LLM triage, inline PR comments, and SARIF output enabled.
- `.github/workflows/gatekeeper.yml`: GitHub Actions workflow that installs Semgrep, Bandit, and Gitleaks, runs `gatekeeper audit`, posts summary and inline comments, and uploads `gatekeeper-report/` (including `report.sarif`) as a workflow artifact. SARIF is uploaded only as an artifact rather than to GitHub Code Scanning on pull requests because Code Scanning posts its own inline PR annotations that duplicate Gatekeeper's inline review comments.

## Steps to Open the Demo Pull Request

### 1. Create a Public Demo Repository

Create a new empty public repository on GitHub (for example, `your-org/gatekeeper-demo`). Do **not** initialize it with a README.

### 2. Push the Base Files to `main`

From a fresh local directory:

```bash
mkdir gatekeeper-demo && cd gatekeeper-demo
git init -b main

# Copy the base kit files into the new repo
cp -r /path/to/gatekeeper-ai/examples/demo-pr/app ./app
cp /path/to/gatekeeper-ai/examples/demo-pr/gatekeeper.yml ./gatekeeper.yml
mkdir -p .github/workflows
cp /path/to/gatekeeper-ai/examples/demo-pr/.github/workflows/gatekeeper.yml .github/workflows/gatekeeper.yml

git add app gatekeeper.yml .github/workflows/gatekeeper.yml
git commit -m "chore: add sample orders app and Gatekeeper workflow"
git remote add origin https://github.com/<your-user>/gatekeeper-demo.git
git push -u origin main
```

### 3. Add the `ANTHROPIC_API_KEY` Secret

1. Open your demo repository on GitHub and go to **Settings → Secrets and variables → Actions**.
2. Click **New repository secret**.
3. Set **Name** to `ANTHROPIC_API_KEY` and paste your Anthropic API key as the **Secret**.
4. Click **Add secret**.

> `GITHUB_TOKEN` is provided automatically by GitHub Actions. Make sure **Settings → Actions → General → Workflow permissions** allows reading/writing pull requests and checks (the workflow declares explicit `permissions` as well).

### 4. Apply the Demo Patch on a New Branch

```bash
git checkout -b demo/order-export
git apply /path/to/gatekeeper-ai/examples/demo-pr/demo-pr.patch
git add app/orders.py
git commit -m "feat: add customer email lookup, receipt export, and total formatter"
git push -u origin demo/order-export
```

### 5. Open the Pull Request and Inspect Results

1. Open a pull request on GitHub from `demo/order-export` into `main`.
2. Wait for the **Gatekeeper AI Demo Audit** workflow job to finish.
3. Inspect:
   - The **PR summary comment** with severity counts and run metadata.
   - The **inline review comments** on the SQL injection and command injection lines (with `format_order_total` left clean).
   - The **failed check run** blocking the merge (`FAIL`).
   - The uploaded `gatekeeper-report` workflow artifact (including `report.sarif`, `report.html`, `report.md`, and `report.json`). SARIF is uploaded as an artifact rather than to Code Scanning to avoid duplicate inline comments on the pull request.

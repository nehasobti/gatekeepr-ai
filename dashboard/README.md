# Gatekeeper AI Web Dashboard

Web dashboard for **Gatekeeper AI** pull request audits, security gates, and LLM triage.

Built with **Nuxt / Vue 3**, **Tailwind CSS**, **Drizzle ORM**, **Neon PostgreSQL**, and **Better Auth**.

---

## Key Features

- **Quality Metrics**: Gate pass rate percentage, total audits, count of issues blocked, token usage, and configured cost totals (showing `not configured` whenever pricing is unset).
- **Multi-Repository Aggregation**: Pass rate and audit totals across connected repositories.
- **Security & Quality Categories**: Breakdown of detected vulnerability classes (Secrets, Auth, Crypto, Injection, Code Smells).
- **Interactive PR Audit History**: Filter runs by repository or verdict (`PASS`, `FAIL`), view execution time, and click **Inspect** to open the detail drawer.
- **Finding Inspection Drawer**: Displays file coordinates, CWE tags, scanner source (Claude, Semgrep, Gitleaks, Bandit), explanations, and suggested remediations.
- **Demo Data & Read-Only Modes**: Displays a **Demo data** badge whenever running without `DATABASE_URL`. Setting `GK_DASHBOARD_READ_ONLY=true` disables `POST /api/reports` and hides sign-in for public read-only deployments.
- **Direct CLI Ingestion**: `gatekeeper audit --publish-url https://dashboard-domain/api/reports --publish-token <token>` sends `Authorization: Bearer <token>`, which `POST /api/reports` verifies against `GK_PUBLISH_TOKEN` using a constant-time comparison (disabled with `403` when `GK_PUBLISH_TOKEN` is unset or when `GK_DASHBOARD_READ_ONLY=true`).

---

## Setup & Local Development

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env`:
```env
# Neon PostgreSQL connection string (or any Postgres instance)
DATABASE_URL=postgresql://user:password@ep-sample-pooler.region.neon.tech/neondb?sslmode=require

# Better Auth Secret key
BETTER_AUTH_SECRET=gatekeeper-super-secret-key-32chars-min

# Required to enable POST /api/reports ingestion
GK_PUBLISH_TOKEN=replace-with-a-long-random-secret

# Optional: set to true for a public read-only demo deployment
GK_DASHBOARD_READ_ONLY=false
```
*(If `DATABASE_URL` is omitted, the dashboard runs on built-in sample data and displays a **Demo data** badge.)*

### 3. Run Development Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) to view the dashboard.

### 4. Build for Production / Vercel
```bash
npm run build
```

---

## API Endpoints

- `GET /api/reports`: Lists audit runs with repository and findings details.
- `POST /api/reports`: Ingests `report.json` output from the Gatekeeper AI CLI engine. Requires `Authorization: Bearer <token>` matching `GK_PUBLISH_TOKEN` (returns `401` on missing/wrong token, `403` when `GK_PUBLISH_TOKEN` is unset or `GK_DASHBOARD_READ_ONLY=true`).
- `GET /api/metrics`: Aggregates pass rates, top categories, and configured cost per repository.

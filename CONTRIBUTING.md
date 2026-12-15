# Contributing to SENG 491 Team 02 — Backend

This guide defines how the team collaborates on `mertbrl/seng_491_team02_backend` while keeping `main` clean, stable, and traceable.

---

## Golden Rules

1. **Preserve existing work:** Do not delete, rename, or break existing backend modules, APIs, or configurations without coordination.
2. **Do not push unfinished changes directly to `main`:** Always work on a dedicated branch for new features, fixes, or documentation updates.
3. **Use Pull Requests (PRs):** Open a PR into `main` when your changes are ready, review the diff, and merge cleanly.

---

## Branch Naming Convention

Use clear, lowercase branch names with hyphens (`-`):

- `feature/<name>-<topic>` — new features or backend capabilities
  - Examples: `feature/zeynep-alert-triage-endpoint`, `feature/mert-anomaly-pipeline`, `feature/yusuf-auth-service`, `feature/utku-log-ingestion`
- `fix/<name>-<issue>` — targeted bug fixes
  - Example: `fix/zeynep-schema-validation`
- `docs/<topic>` — `README.md`, `CONTRIBUTING.md`, API specs, or technical notes
  - Example: `docs/add-contributing-guide`
- `chore/<task>` — configuration, dependencies, or repository housekeeping

---

## Team Members

- **Mert** (`mertbrl`)
- **Zeynep** (`ZNurK`)
- **Yusuf** (`yusuf06p`)
- **Utku** (`sutkucanverdi`)

---

## Basic Git Workflow

```bash
git checkout main
git pull origin main
git checkout -b feature/<name>-<topic>

# make your changes
git add .
git commit -m "feat(<scope>): concise summary of change"
git push -u origin feature/<name>-<topic>

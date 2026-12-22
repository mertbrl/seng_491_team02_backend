# GitHub Copilot Instructions — SENG 491 Team 02 Backend

Follow these mandatory repository rules (see `AGENTS.md` for full details):

1. **No direct push to `main`:** Always create a branch from `main` and open a Pull Request (PR). Never suggest or run `git push origin main`.
2. **Sole merge authority:** Only **Mert (`mertbrl`)** merges PRs into `main`.
3. **Mandatory branch naming:** `<type>/<name>-<topic>` (lowercase, hyphen-separated, ASCII only).
   - Allowed `<type>`: `feature`, `fix`, `refactor`, `docs`, `test`, `chore`
   - Team `<name>`: `mert`, `zeynep`, `yusuf`, `utku`
   - Examples: `feature/zeynep-alert-filter`, `fix/yusuf-score-bug`, `chore/mert-ci-setup`
4. **Commit messages & PR title:** Use Conventional Commits (e.g. `feat(agent): add retry guard`, `fix(api): handle missing field`). Keep PR titles clear and descriptive.
5. **Pre-PR check:** Run `pytest soc-ai-backend/tests` before opening a PR and summarize changes in the PR description.
6. **No secrets:** Never commit or push `.env`, `.env.*`, API keys, passwords, or credentials.

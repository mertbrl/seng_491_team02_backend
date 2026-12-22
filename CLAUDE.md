# CLAUDE.md — SENG 491 Team 02 Backend

Detaylı kurallar için bkz. [AGENTS.md](./AGENTS.md). Özetle şu kurallar **kesinlikle zorunludur**:

1. **`main`'e direkt push yok:** Her zaman `main`'den yeni branch aç ve iş bitince **PR** aç. Asla `git push origin main` çalıştırma.
2. **Merge yetkisi:** Yalnızca **Mert (`mertbrl`)** merge eder. Hiçbir AI asistan veya başka ekip üyesi PR merge edemez.
3. **Branch adı:** `<tür>/<isim>-<konu>` (küçük harf, ASCII, `-` ile ayrılmış). Tür: `feature`, `fix`, `refactor`, `docs`, `test`, `chore`. İsim: `mert`, `zeynep`, `yusuf`, `utku`. Örn: `fix/yusuf-score-bug`.
4. **Commit mesajı:** Conventional Commits (`feat(agent): ...`, `fix(api): ...`). PR başlığı mutlaka düzgün olsun.
5. **PR öncesi kontrol:** `pytest soc-ai-backend/tests` çalıştırıp geçtiğini doğrula ve PR açıklamasında yaptığını kısaca yaz.
6. **Secret yasağı:** `.env`, `.env.*`, API anahtarı veya şifreleri asla commit/push etme.

# SENG 491 Team 02 — Backend AI & Git Kuralları

Bu kurallar `mertbrl/seng_491_team02_backend` deposunda çalışan tüm geliştiriciler ve AI asistanlar (Antigravity, Cursor, Claude Code, GitHub Copilot, Codex) için **zorunludur**.

## Zorunlu Kurallar

1. **`main`'e direkt push yok:** `main` branch'ine doğrudan commit atma ve `git push origin main` çalıştırma. Her iş kendi branch'inde yapılır ve bitince **PR** açılır.
2. **Merge yetkisi:** PR'ları **yalnızca Mert (`mertbrl`)** merge eder. Diğer ekip üyeleri (`Zeynep / ZNurK`, `Yusuf / yusuf06p`, `Utku / sutkucanverdi`) ve AI asistanlar merge yapamaz.
3. **Zorunlu branch adı formatı:** `<tür>/<isim>-<konu>`
   - Tamamı küçük harf, `-` ile ayrılmış, yalnızca ASCII karakter (Türkçe harf yok).
   - İzin verilen `<tür>`: `feature`, `fix`, `refactor`, `docs`, `test`, `chore`
   - Ekip `<isim>`: `mert`, `zeynep`, `yusuf`, `utku`
   - Örnekler: `feature/zeynep-alert-filter`, `fix/yusuf-score-bug`, `refactor/utku-adapter`, `docs/mert-api-guide`, `test/zeynep-grouping`, `chore/mert-ci-setup`
4. **Commit mesajı ve PR başlığı:** [Conventional Commits](https://www.conventionalcommits.org/) kullan (`feat(agent): ...`, `fix(adapter): ...`, `chore(rules): ...`). Commit mesajı çok katı değil ama **PR başlığı düzgün ve açıklayıcı olmalıdır.**
5. **PR öncesi test ve açıklama:**
   - PR açmadan önce `soc-ai-backend/` testlerini çalıştır ve geçtiğini doğrula:
     ```bash
     pytest soc-ai-backend/tests
     ```
   - PR açıklamasında ne yaptığını kısaca yaz.
6. **Secret güvenliği:** `.env`, `.env.*`, API anahtarı, şifre veya credential **asla** commit/push edilmez. Mevcut çalışan modülleri koordinasyonsuz silme veya bozma.

## AI Asistan Akışı

```bash
git checkout main
git pull origin main
git checkout -b <tur>/<isim>-<konu>
# değişiklikleri yap
pytest soc-ai-backend/tests
git add <ilgili-dosyalar>
git commit -m "<type>(<scope>): <kisa ozet>"
git push -u origin <tur>/<isim>-<konu>
```

Push sonrası kullanıcıya PR başlığı ve kısa özet ver; merge işlemini **Mert (`mertbrl`)** yapar.

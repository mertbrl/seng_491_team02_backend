# Group 02 Backend

## Hızlı Kurulum: Wazuh 5.0 + SOC-AI Backend + Dashboard Eklentisi (SRS 2.0)

Ekip arkadaşlarının tek komutla kendi bilgisayarında **Wazuh 5.0.0**, canlı **FastAPI (`soc-ai-backend`)** ve **`socInvestigations`** Dashboard eklentisini çalıştırması için:

**Gereksinim:** Docker Desktop (çalışır durumda, ≥ 8 GB RAM ayrılmış) ve Git.

1. İki repoyu aynı klasöre **yan yana** klonlayın:
   ```powershell
   git clone https://github.com/mertbrl/seng_491_team02_backend.git
   git clone https://github.com/mertbrl/seng_491_team02_frontend.git
   ```
2. Tek komutla kurulumu başlatın:
   - **Windows (PowerShell):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File seng_491_team02_backend\deploy\wazuh-5.0\setup-wazuh-local.ps1
     ```
   - **macOS / Linux:**
     ```bash
     bash seng_491_team02_backend/deploy/wazuh-5.0/setup-wazuh-local.sh
     ```
   *(Sertifikalar ve şifreler git repolarının dışındaki `../wazuh-docker` klasöründe üretilir — repolara asla gizli bilgi eklenmez. Kurulum bitince ekrana `https://localhost`, `admin` ve yerel şifre yazdırılır.)*
3. Tarayıcıda **`https://localhost`** adresini açın (self-signed uyarısını kabul edin):
   - **SOC Investigations** (sağ üst ikon & sol menü *Security operations*): `Canlı FastAPI Backend`, 3 incident (`76 → 3`), 3-agent izlemesi ve `13/13` doğrulanmış kanıt.
   - **Threat intelligence → Threat Hunting:** 76 canlı WCS finding (`nginx`, `sshd`, `suricata`).
   - **Security operations → Case Management:** Otomatik açılmış 3 gerçek Wazuh Case.
   - **Swagger UI:** `http://localhost:8000/docs`

**LLM incelemesini açmak (isteğe bağlı):** `soc-ai-backend/.env.example` dosyasını `soc-ai-backend/.env` olarak kopyalayıp `LLM_*` değerlerini doldurun ve kurulum betiğini yeniden çalıştırın (Docker Compose 2.24+). `.env` yoksa sistem kural tabanlı yedek modda çalışır. 16 GB RAM'li bilgisayarlarda önce `INDEXER_HEAP_SIZE=2g` ortam değişkenini ayarlayın.

### Mimari Doküman ve Yeni Modüller
- [ARCHITECTURE_DECISIONS_v2.md](ARCHITECTURE_DECISIONS_v2.md) — Kanıta dayalı Wazuh 5.0, Case Management, AI Assistant farkı, AlertBERT ve Agentic Investigation kararları.
- [`soc-ai-backend/`](soc-ai-backend/) — Wazuh 5.0 Indexer istemcisi, WCS normalizer, gruplama katmanı (AlertBERT uyarlama noktası), 3-agent inceleme hattı, demo seeder ve FastAPI.

---

## Legacy Skeleton (SRS v1.2)

FastAPI service for the Group 02 explainable alert-triage system. It provides authenticated alert, incident, explanation, analyst-feedback, report, user-management, configuration and background-job APIs. Target PostgreSQL 15+ schema, roles, and Docker Compose orchestration live under `db/init/` and `docker-compose.legacy-v1.yml`, while the running API skeleton currently stores state in SQLite (`backend/skeleton.db`). Scoring, training, evaluation and LLM explanation are documented stubs.

## Run with Docker Compose (Legacy v1: PostgreSQL 15+ + Backend)

> **Not:** Aktif geliştirme ve demo ortamı için yukarıdaki **Wazuh 5.0 + SOC-AI Backend** kurulum betiklerini (`deploy/wazuh-5.0/setup-wazuh-local.*`) kullanın.

```powershell
docker compose -f docker-compose.legacy-v1.yml up -d --build
```

This starts PostgreSQL 15 (`soc_triage_postgres`) initialized with `db/init/01_schema.sql` (15 tables + `v_latest_feedback` view) and `db/init/02_roles.sql` (4 least-privilege roles), plus the FastAPI backend on `http://localhost:8000`.

## Run locally

Requirements: Python 3.11+.

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

On macOS/Linux, create and activate the environment with `python3 -m venv .venv` and `source .venv/bin/activate`.

The API runs at `http://localhost:8000`; interactive docs are at `http://localhost:8000/docs`. First startup seeds local demo accounts: `analyst / analyst123` and `admin / admin123`. Override these passwords and `JWT_SECRET` before using shared data.

## API overview

- `POST /auth/login` and `POST /auth/logout`
- `GET/POST /alerts`, `GET /alerts/{event_id}`
- `GET /incidents`, `GET /incidents/{incident_id}`, `GET /explanations/{event_id}`
- `POST /feedback`, `PUT /feedback/{feedback_id}`, `POST/GET /reports`
- Administrator user/configuration endpoints, including `GET /admin/jobs` and `GET /admin/jobs/{job_id}`

See [API_ALIGNMENT.md](API_ALIGNMENT.md) for request behavior, role requirements, and the SRS/SDD route mapping. `PUT /admin/config` is the only threshold/configuration mutation route.

## Project Links & Demo

- **Frontend Repository:** https://github.com/mertbrl/seng_491_team02_frontend
- **Interactive UI Prototype (Figma):** https://www.figma.com/make/dDHQtbVhxulbQG1WyqME6u/SOC-Triage-Platform?t=k7cxeK53A33KXWSz-20&fullscreen=1
- **Demo Video (Google Drive):** https://drive.google.com/file/d/1GYSi0QWhhhisfX8Oacy4YYIKE8rinF-o/view?usp=sharing

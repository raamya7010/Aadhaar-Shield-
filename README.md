# AadhaarShield — AI-Based Fraud Management System for UID Aadhaar

AadhaarShield is a full-stack identity verification, anomaly detection, and fraud monitoring web application built with **Flask**, **PostgreSQL / SQLite**, and **Chart.js**. It detects suspicious Aadhaar verification attempts using official **UIDAI Verhoeff checksum mathematics**, duplicate & identity-mismatch graphing, multi-Aadhaar mobile reuse checks, IP burst velocity, and Haversine geospatial impossible-travel analysis.

---

## Key Features

- **Real Authentication & Account Lifecycle**: Password-hashed (`Werkzeug`) login, analyst registration (`/register`), account recovery (`/forgot-password`), session-guarded routes, and security audit logging.
- **AI & Algorithmic Fraud Detection Engine (`Backend/fraud_engine.py`)**:
  - **UIDAI Verhoeff Checksum Validation**: Official dihedral D5 check digit verification.
  - **Duplicate & Identity Mismatch Detection**: Flags reused Aadhaar IDs and detects name/mobile mismatches across submissions.
  - **Multi-Aadhaar Mobile Reuse & IP Velocity**: Flags mobile numbers bound to multiple Aadhaar IDs and high-frequency IP bursts.
  - **Geospatial & Impossible Travel**: Reverse-geocodes GPS coordinates via Nominatim and flags physically impossible city-to-city travel speeds using Haversine distance.
  - **Explainable Risk Scoring (0–100%)**: Categorizes every scan into `Low` (`Safe`), `Medium` (`Suspicious`), `High` (`Fraud`), or `Critical` (`Fraud`) with itemized rule explanations and confidence scores.
- **Verification Studio & Batch CSV Scanner**:
  - Live Verhoeff validation feedback as you type, sample valid Aadhaar generator, quick test presets, and non-blocking geolocation.
  - Bulk CSV upload (`/batch-verify`) for scanning up to 100 records in one pass, plus a downloadable CSV template.
- **Admin Monitoring Dashboard (`/dashboard`)**:
  - Live KPI cards, multi-field search/filtering, UIDAI-compliant Aadhaar masking toggle (`XXXX-XXXX-1234`), pagination, record review workflow, and formula-safe CSV export (`/export`).
- **SOC Alert Center (`/alerts`)**:
  - Automatically creates alerts for Medium/High/Critical risk anomalies and supports `Open` → `Investigating` → `Resolved` / `Dismissed` triage with analyst notes.
- **Analytics & Compliance Reporting (`/analytics`, `/reports`)**:
  - Interactive Chart.js visualizations (verification trends, risk severity doughnut, top fraud triggers, regional risk hotspots), printable compliance reports, and full security audit trail.
- **Dual Database Support**:
  - Automatically connects to **PostgreSQL** (via `DATABASE_URL` or `DB_HOST`/`DB_USER`/`DB_PASSWORD`) and seamlessly falls back to **SQLite** (`aadhaar_shield.db`) for zero-config local runs and tests.

---

## Default Demo Credentials

On first startup, AadhaarShield initializes the relational schema, creates default accounts, and seeds sample verification records:

| Role | Username | Password |
| :--- | :--- | :--- |
| Administrator | `admin` | `Admin@123` |
| Senior Analyst | `analyst` | `Analyst@123` |

---

## Project Structure

```text
AadhaarShield/
├── Backend/
│   ├── __init__.py
│   ├── app.py               # Flask app factory, web routes, and REST APIs
│   ├── config.py            # Environment configuration
│   ├── db.py                # Unified PostgreSQL + SQLite schema & queries
│   ├── fraud_engine.py      # Verhoeff checksum + multi-signal AI risk engine
│   ├── validators.py        # Input validation, Aadhaar masking, CSV safety
│   └── requirements.txt     # Python dependencies
├── Frontend/
│   ├── static/
│   │   ├── css/style.css    # Responsive UI design system
│   │   └── js/main.js       # Sidebar drawer & UI helpers
│   ├── landing.html         # Public landing page
│   ├── login.html           # Sign-in page with quick-fill demo button
│   ├── register.html        # Analyst registration
│   ├── forgot_password.html # Account password recovery
│   ├── base.html            # Authenticated console shell
│   ├── index.html           # Single Aadhaar Verification Studio
│   ├── batch_verify.html    # Bulk CSV scanner
│   ├── result.html          # Explainable fraud analysis receipt
│   ├── dashboard.html       # Admin monitoring dashboard
│   ├── alerts.html          # Alert triage & resolution queue
│   ├── analytics.html       # Chart.js fraud analytics
│   ├── reports.html         # Compliance report generator & audit trail
│   └── report_view.html     # Printable compliance report view
├── tests/
│   └── test_app.py          # Pytest unit & integration suite
├── Procfile                 # Gunicorn production entrypoint
├── render.yaml              # Render deployment blueprint
├── .env.example             # Sample environment variables
├── Project Details.md       # Original project specification
├── ER Diagram.png           # Entity-Relationship diagram
└── User Case.png            # Use Case diagram
```

---

## Local Setup & Execution

### 1. Create a virtual environment & install dependencies

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r Backend/requirements.txt
```

### 2. Run the application

No external database setup is required for local development — SQLite initializes automatically on first launch:

```bash
python Backend/app.py
```

Open **http://127.0.0.1:5000** in your browser.

*(Optional)* To connect to PostgreSQL (e.g., Supabase, Neon, or Render PostgreSQL), copy `.env.example` to `.env` and export `DATABASE_URL` (or `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`).

### 3. Run automated tests

```bash
pytest -v tests/test_app.py
```

---

## REST API Endpoints

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Health check & active database backend |
| `GET` | `/api/verhoeff-check?aadhaar=...` | Session | Live Verhoeff checksum & format validation |
| `GET` | `/api/generate-sample-aadhaar` | Session | Generate a valid 12-digit test Aadhaar |
| `POST` | `/api/verify` | Session | Programmatic Aadhaar fraud evaluation |
| `GET` | `/api/records/<id>` | Session | Full record + explainable risk reasons |
| `GET` | `/api/analytics` | Session | Aggregated dashboard & chart analytics |

---

## Deployment (Render / Railway / Gunicorn)

1. Push the repository to GitHub.
2. On **Render**, click **New → Blueprint** (uses `render.yaml` automatically) or create a **Web Service**:
   - **Build Command**: `pip install -r Backend/requirements.txt`
   - **Start Command**: `gunicorn --chdir Backend app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4`
   - **Health Check Path**: `/api/health`
3. Set `SECRET_KEY` (and optionally `DATABASE_URL` for managed PostgreSQL) in your platform's Environment Variables.

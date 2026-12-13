<p align="center">
  <img src="./frontend/public/logo.svg" alt="PatchPilot Frosted Prism Logo" width="76" height="76" />
</p>

<h1 align="center">PatchPilot.</h1>

<p align="center">
  Automated Vulnerability Intelligence &amp; Cryptographically Verified Remediation Platform
</p>

---

## Overview

**PatchPilot** separates threat ingestion, deterministic remediation synthesis, isolated verification, and cryptographic delivery across a segmented zero-trust pipeline:

- **Live Threat Intelligence & Prioritization**: Syncs and queries CISA KEV, NVD JSON 2.0, FIRST EPSS, and OSV.dev alongside a worldwide security advisory aggregator (RSS + HTML extraction across major security feeds) with real-time Server-Sent Events (SSE).
- **Package-First & Multi-OS Normalization**: Tracks current and legacy enterprise platforms (`Ubuntu:24.04` / `22.04` / `20.04`, `Debian:12` / `11`, `RedHat:9` / `8`, `Alpine:3.20` / `3.19`, `Windows:11` / `10`, `WindowsServer:2022` / `2019` / `2016`, `macOS:15` / `14` / `13`, `Homebrew`, `PyPI`, `npm`, `Go`) and routes non-OS appliances/apps to `Network:Appliance` and `Vendor:Application` without fabricated OS versions.
- **Zero-Trust Remediation Pipeline**:
  1. **Constrained Intent Extraction**: Pydantic-validated `RemediationIntent` (blocks arbitrary shell commands, metacharacters, and path traversal).
  2. **Stage 3 Vendor Cross-Check Gate**: Verifies package names, minimum fixed versions, and `sysctl` allowlists against ground-truth advisory records.
  3. **Deterministic Jinja2 Rendering**: Renders hardened Bash (`set -euo pipefail`) and PowerShell (`detect`, `fix`, `verify`, `rollback`) scripts.
  4. **4-Stage Verification & Ed25519 Signing**: Simulates Pre-Check, Apply Fix, Post-Check, and Idempotency checks before 4-pane human review and SHA-256 + Ed25519 signing.

## Repository Structure

```text
PatchPilot/
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI API, SSE stream, paginated CVE query & review endpoints
│   │   ├── schemas.py               # Strict Pydantic schemas & SSRF URL guards
│   │   ├── models.py                # SQLAlchemy models (CVEs, ThreatSignals, AffectedPackages, Revisions, AuditLogs)
│   │   ├── services/                # Feed sync, live NVD/OSV query, advisory scraper, cross-check, renderer, sandbox, signer
│   │   └── templates/               # Deterministic Jinja2 Bash & PowerShell remediation templates
│   ├── db/schema.sql                # PostgreSQL 16+ reference schema
│   ├── tests/                       # Functional API & OWASP Top 10 SAST/DAST security test suites
│   └── requirements.txt
└── frontend/
    ├── public/logo.svg              # Official Frosted Prism SVG mark
    └── src/
        ├── app/                     # Next.js 15 App Router pages (/, /advisories, /review, /architecture, /audit)
        └── components/              # Navbar, BauhausHero, ReviewConsole, PatchPilotLogo, StatusBadges
```

## Quick Start

### 1. Backend (FastAPI)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 2. Frontend (Next.js 15)

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`.

## Running Tests & Type Checks

```powershell
# Backend functional + OWASP Top 10 SAST/DAST tests
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend TypeScript check
cd frontend
npx tsc --noEmit
```

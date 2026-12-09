<div align="center">

![DockGuard Banner](docs/assets/dockguard_banner.svg)

<p>
  <img src="https://img.shields.io/badge/Hardware-Arduino%20Uno%20%2B%20SG90%20Servo-0ea5e9?style=for-the-badge&logo=arduino&logoColor=white" alt="Arduino Uno"/>
  <img src="https://img.shields.io/badge/RFID-Dual%20MFRC522%20SPI%20(IN%2FOUT)-28b7d7?style=for-the-badge" alt="Dual MFRC522"/>
  <img src="https://img.shields.io/badge/Backend-Flask%203.1%20%2B%20Waitress-10b981?style=for-the-badge&logo=flask&logoColor=white" alt="Flask + Waitress"/>
  <img src="https://img.shields.io/badge/Crypto-Fernet%20AES%20%2B%20Ed25519%20Audit-9b7de3?style=for-the-badge" alt="Fernet + Ed25519"/>
  <a href="https://github.com/SeifAlmaaytah/DockGuard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/SeifAlmaaytah/DockGuard/ci.yml?style=for-the-badge&label=CI%20Build%20%26%20Tests" alt="CI Status"/></a>
  <img src="https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge" alt="MIT License"/>
</p>

<p>
  <a href="#-overview--capabilities">Overview</a> •
  <a href="#-live-operations-dashboard">Dashboard</a> •
  <a href="#-hardware-testbed--wiring">Hardware &amp; Wiring</a> •
  <a href="#-system-architecture--serial-protocol">Architecture &amp; Protocol</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-repository-structure">Structure</a>
</p>

</div>

---

## 🎯 Overview & Capabilities

**DockGuard** is a full-stack warehouse RFID gate control and inventory tracking suite that bridges an **Arduino Uno** physical gate controller with a locally hosted, security-hardened **Flask + Waitress** web console.

Two **MFRC522** RFID readers handle **IN** (receiving) and **OUT** (dispatch) scans over USB serial (`9600` baud). The server validates each card against encrypted SQLite records, smoothly actuates an **SG90 micro-servo** barrier (`0° ↔ 70°` cosine-eased), drives **Green/Red LEDs and piezo buzzer** feedback, updates warehouse inventory &amp; shipment state, exports **ReportLab PDF** shipment manifests, and maintains a tamper-evident **SHA-256 hash-chained** audit log with **Ed25519** signed exports.

| Capability | Implementation | Engineering Purpose |
| :--- | :--- | :--- |
| **Dual-Reader Gate Control** | `MFRC522` IN (`D10`) + OUT (`D2`) on shared SPI | Manual CS deselection prevents bus collisions; `3000 ms` fail-safe `DENY` on timeout |
| **Smooth Gate &amp; Feedback** | `SG90` Servo (`D3`), Green/Red LEDs (`D5`/`D6`), Buzzer (`D7`) | Cosine-eased `0.5°` servo steps with distinct audio/visual patterns per state |
| **Field-Level Encryption** | `PrivacyKernel` (`enc:v1:` Fernet + HMAC-SHA256 blind index) | Sensitive UIDs, names, settings, and logs stay encrypted at rest yet queryable |
| **Tamper-Evident Audit** | Hash-chained `AuditLog` + `audit-proof.log` + `Ed25519` | Detects log tampering and exports cryptographically signed audit packages |
| **Adaptive Risk Engine** | Weighted anomaly, burst velocity, UID clustering &amp; heatmap | Triggers `ALERT:<sec>` buzzer sirens and SMTP/webhook alerts on repeated denials |
| **Warehouse &amp; PDF Suite** | Inventory timelines, Shipments, Daily Report, Encrypted Backups | End-to-end `IN_WAREHOUSE ↔ IN_TRANSIT` lifecycle with ReportLab PDF manifests |

---

## 🖥️ Live Operations Dashboard

Launchable in one command (`python run.py --demo`), the operations console includes a **hardware-free Presentation Mode** so you can explore the full UI, live KPIs, inventory tracking, security risk scoring, and audit tools without connecting an Arduino.

<div align="center">
  <img src="docs/assets/dashboard_preview.png" alt="DockGuard Operations Dashboard Preview" width="100%"/>
</div>

- **Operations (`/`):** Live gate status, today's received/sent/in-transit counters, warehouse flow, card enrollment, inventory registration &amp; card linking, shipments with PDF export, daily warehouse reports, security risk heatmap, audit replay, and encrypted backup/restore.
- **Connection &amp; Diagnostics (`/connection`):** Active COM port auto-discovery, `PING`/`PONG` connection test, firmware version verification (`1.0.2`), per-reader (`IN`/`OUT`) diagnostics, and **Maintenance Mode** (`MAINTENANCE_ON` / `MAINTENANCE_OFF`) with CSV proof reports.
- **Alert Settings (`/alerts`):** Configurable repeated-denial threshold, sliding time window, cooldown, siren duration (`1–60s`), and one-click buzzer test (`ALERT:<sec>`).
- **First-Time Setup (`/setup`) &amp; RBAC (`/settings`):** No hardcoded default passwords—first boot walks you through creating the initial `ADMIN` account, COM/baud config, and encrypted SMTP/webhook notifications.

---

## 🔧 Hardware Testbed & Wiring

<div align="center">
  <img src="docs/assets/fig1_hardware_wiring_dark.svg" alt="DockGuard Arduino Uno Hardware Wiring Schematic" width="100%"/>
</div>

### Arduino Uno Pin Map (`rfid_gate.ino` v`1.0.2`)

| Component | Arduino Uno Pin | Notes |
| :--- | :--- | :--- |
| **IN RFID Reader (`SDA / SS`)** | `D10` | `3.3V` power; shares `D11` (MOSI), `D12` (MISO), `D13` (SCK) |
| **OUT RFID Reader (`SDA / SS`)** | `D2` | `3.3V` power; manually deselected (`HIGH`) when IN reader polls |
| **RFID Shared Reset (`RST`)** | `D9` | Shared across both `MFRC522` modules |
| **SG90 Micro Servo Signal** | `D3` (PWM) | `0°` closed, `70°` open (cosine-eased sweep, 5s open hold) |
| **Green Status LED** | `D5` | Through `220 Ω` resistor to `GND` |
| **Red Status LED** | `D6` | Through `220 Ω` resistor to `GND` |
| **Piezo Buzzer** | `D7` | Driven via Arduino `tone()` / `noTone()` |

### Physical Feedback Matrix

| Event | Servo Gate | Green LED (`D5`) | Red LED (`D6`) | Piezo Buzzer (`D7`) |
| :--- | :--- | :--- | :--- | :--- |
| **Access Granted (`OPEN`)** | Smooth `0° → 70° → 0°` (5s hold) | Solid ON while open | OFF | `1000 Hz` (`150 ms`) |
| **Access Denied (`DENY`)** | Remains closed (`0°`) | OFF | Solid ON | Double `500 Hz` (`180 ms × 2`) |
| **Repeated Wrong Scans (`ALERT:<sec>`)** | Remains closed (`0°`) | OFF | Flashing | Alternating `950 Hz / 350 Hz` siren |
| **Card Enrollment (`ENROLL`)** | Remains closed (`0°`) | Solid ON | OFF | Ascending `1200 Hz → 1400 Hz` |
| **Connection Test (`PING → PONG`)** | Remains closed (`0°`) | Solid ON | OFF | Quick `1500 Hz → 1800 Hz` chirp |
| **Maintenance Mode (`MAINTENANCE_ON`)** | Disabled | Alternating 2s blink | Alternating 2s blink | Silent |

---

## 🏗️ System Architecture & Serial Protocol

<div align="center">
  <img src="docs/assets/fig2_system_architecture_dark.svg" alt="DockGuard System Architecture and Serial Protocol" width="100%"/>
</div>

### USB Serial Protocol (`9600` baud)

- **Arduino → Server:**
  - `System Ready`, `RFID_GATE_FW:1.0.2`, `RFID_IN_VERSION:0x..`, `RFID_OUT_VERSION:0x..`
  - `[IN] Card UID: XX:XX:XX:XX` / `[OUT] Card UID: XX:XX:XX:XX` (waits up to `3000 ms` for server decision)
  - `[IN] DIAGNOSTIC CARD UID: XX:XX:XX:XX` / `PONG`
- **Server → Arduino:**
  - Scan decisions: `OPEN`, `ENROLL`, `DENY`, `ALERT:<seconds>`, `MAINTENANCE`
  - Diagnostics &amp; control: `PING`, `VERSION`, `DIAG_IN`, `DIAG_OUT`, `MAINTENANCE_ON`, `MAINTENANCE_OFF`, `ALERT:<seconds>`

---

## 🚀 Quick Start

### 1. Hardware-Free Interactive Demo (Recommended Preview)

```bash
git clone https://github.com/SeifAlmaaytah/DockGuard.git
cd DockGuard
python -m pip install -r requirements.txt
python run.py --demo
```

This boots an isolated temporary database, prints a one-time demo admin password in the terminal, enables **Presentation Mode**, and opens `http://127.0.0.1:5000/` in your browser.

### 2. Local Production Run (with Arduino Hardware)

1. Flash [`firmware/rfid_gate/rfid_gate.ino`](firmware/rfid_gate/rfid_gate.ino) to your **Arduino Uno** using Arduino IDE (install `MFRC522` + `Servo` libraries) or `arduino-cli`:
   ```bash
   arduino-cli compile --fqbn arduino:avr:uno firmware/rfid_gate/rfid_gate.ino
   arduino-cli upload -p COM3 --fqbn arduino:avr:uno firmware/rfid_gate/rfid_gate.ino
   ```
2. Copy `.env.example` to `.env`, set a strong `SECRET_KEY` and `ARDUINO_PORT`, then start the server:
   ```bash
   python run.py
   ```
   Or serve directly via Waitress WSGI:
   ```bash
   waitress-serve --host=127.0.0.1 --port=5000 wsgi:app
   ```

### 3. Run Automated Smoke Tests

```bash
python run.py test
```

---

## 📁 Repository Structure

```text
DockGuard/
├── app.py                      # Flask web server, RBAC, serial worker, risk engine, PDF & audit APIs
├── models.py                   # SQLAlchemy models (RFIDTag, AccessLog, Inventory*, Shipment, AuditLog, etc.)
├── privacy.py                  # PrivacyKernel (Fernet enc:v1: encryption + HMAC-SHA256 blind indexing)
├── rfid_gate_launcher.py       # Desktop launcher (%LOCALAPPDATA%\DockGuard, Waitress, browser launch)
├── wsgi.py                     # Production WSGI entrypoint (waitress-serve wsgi:app)
├── run.py                      # Unified CLI: `python run.py [--demo | test]`
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
├── VERSION                     # Application version (2.6.0)
├── templates/                  # Jinja2 HTML templates (Operations, Connection, Alerts, Setup, Login, Settings)
├── static/                     # Dark/light CSS, theme & firmware-warning JS, SVG/PNG/ICO brand assets
├── firmware/
│   ├── rfid_gate/              # Production Arduino Uno sketch (rfid_gate.ino, FW 1.0.2)
│   └── rfid_gate_test/         # Hardware & firmware-mismatch test sketch + README
├── installer/
│   ├── DockGuard.iss           # Inno Setup 6.7+ Windows installer script
│   └── Stop DockGuard Server.cmd
├── tests/
│   └── smoke_test.py           # End-to-end smoke tests (crypto, auth, demo, cards, PDFs, Ed25519 audit)
├── docs/
│   ├── PRODUCTION.md           # Production deployment & security checklist
│   └── assets/                 # Hero banner, vector schematics, and live dashboard screenshot
└── .github/workflows/ci.yml    # GitHub Actions CI (Python smoke tests + arduino-cli Uno build)
```

---

## 📚 Documentation Hub

- [`docs/PRODUCTION.md`](docs/PRODUCTION.md) — Production WSGI setup, environment variables, SMTP setup, and security checklist.
- [`firmware/rfid_gate_test/README.md`](firmware/rfid_gate_test/README.md) — Hardware test sketch guide for verifying buzzer, LEDs, servo, and firmware warning popups.

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.

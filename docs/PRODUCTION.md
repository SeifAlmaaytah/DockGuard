# DockGuard Production Notes

This app controls and monitors a physical gate, so production setup should be treated like an operational security system, not just a website.

## Required Environment

Set these before starting the app:

```powershell
$env:APP_ENV = "production"
$env:SECRET_KEY = "a-long-random-secret"
$env:TRUSTED_HOSTS = "localhost,127.0.0.1"
$env:ARDUINO_PORT = "COM3"
```

Generate a secret key with:

```powershell
C:\Path\To\Python\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Run With A WSGI Server

Do not use Flask's development server for production. Use Waitress on Windows:

```powershell
waitress-serve --host=127.0.0.1 --port=5000 wsgi:app
```

For LAN access, set `TRUSTED_HOSTS` to the hostname or IP address users will open in the browser. Put HTTPS in front of the app before enabling `ENABLE_HSTS=1`.

## Installer Wizard

On a new database, the app opens the first-time installer before the dashboard. Use it to set the company name, admin account, Arduino COM/baud settings, alert defaults, SMTP mail service, and notification rules. SMTP values saved from the installer are stored through the encrypted app settings layer. Environment variables and `.env` values remain supported as fallback defaults.

The installer does not ship a default admin account. The first administrator is created in the setup wizard. Sessions expire after inactivity and are checked against the encrypted user table on each request, so disabled or deleted users lose access without waiting for the browser cookie to expire.

## Mail Notifications

The Notifications panel can send webhook alerts and SMTP email alerts. SMTP credentials can be configured from the installer/admin flow and are encrypted in the database. Environment variables or `.env` can still be used as fallback settings:

```powershell
$env:SMTP_HOST = "smtp.gmail.com"
$env:SMTP_PORT = "587"
$env:SMTP_USE_TLS = "1"
$env:SMTP_USE_SSL = "0"
$env:SMTP_USERNAME = "your-email@gmail.com"
$env:SMTP_PASSWORD = "your-provider-app-password"
$env:SMTP_FROM = "your-email@gmail.com"
```

For Gmail, Outlook, and many hosted mail providers, use an app password or SMTP token, not the normal account password. After setting these values, restart the app and use Admin > Notifications > Test.

## Warehouse Reports And Documents

- The Inventory tab includes a Daily Warehouse Report for received items, sent items, newly registered inventory, shipment updates, overdue in-transit items, and current inventory state.
- Shipment rows include a PDF document export. Install dependencies with `pip install -r requirements.txt`; PDF export requires `reportlab`.

## Security Checklist

- Use a strong admin password and keep it out of source code.
- Leave the installer clean-data option checked for new company installations so old encrypted data cannot be opened with a new key.
- Use HTTPS if the dashboard is reachable over a network.
- Keep the dashboard on a trusted network or VPN.
- Firewall the host so only required clients can reach the web port.
- Restrict physical access to the Arduino, RFID reader wiring, and USB serial cable.
- Keep Python packages updated and run vulnerability checks during maintenance.
- Back up `instance/gate_system.db` before updates.
- Review `logs/gate-system.log` for failed login attempts and serial errors.
- Use a UPS or safe shutdown process if gate state matters during power loss.

## Operational Notes

- The dashboard requires login.
- POST actions use CSRF protection.
- Session cookies are `HttpOnly` and `SameSite=Lax`; in production they are marked `Secure`.
- The default upload limit is 25 MB so encrypted backup restore works for real inventory data. Tune `MAX_CONTENT_LENGTH_BYTES` for larger deployments.
- Audit integrity checks verify both the database hash chain and the separate `audit-proof.log` file.
- The serial listener starts once from `wsgi.py`.
- No RFID cards are shipped as defaults. During installation, the administrator must scan and assign each company's IN and OUT cards from the Admin panel.
- Card changes are stored encrypted in the server database and do not require Arduino flashing.
- Repeated incorrect-card buzzer alerts can be tuned from the Admin tab. `.env` values such as `DENIED_ALERT_THRESHOLD`, `DENIED_ALERT_WINDOW_SECONDS`, `DENIED_ALERT_COOLDOWN_SECONDS`, and `DENIED_ALERT_DURATION_SECONDS` are startup defaults. When an alert triggers, the Arduino repeats the buzzer pattern for the configured duration and the Analytics tab records the tracker, card UID, wrong-scan count, time window, and alert lasting time.
- Arduino connection COM/baud settings can be changed from the dedicated Connection Settings page. The COM menu is built from active PC serial ports, stays disabled when no COM device is detected, and the baud menu uses standard rates with `9600` as the safe fallback. The page keeps refreshing COM ports while disconnected, records encrypted tamper-evident audit history, and the Disconnect button changes to Connect so the listener can be started again from the page. Live diagnostics checks whether the configured COM port is still present while connected. The Test button sends `PING`; updated firmware replies `PONG` and plays a short green LED/buzzer confirmation.
- Admins can stop the local web server from Admin > System Operations > Local Server. The shutdown endpoint is localhost-only, CSRF-protected, and audited before the process exits.
- Firmware changes should be uploaded with the Arduino IDE or `arduino-cli` outside the website. The website intentionally has no browser-triggered firmware upload control.
- SQLite is acceptable for a small local installation. Use a managed database if multiple machines or heavy concurrent use are expected.

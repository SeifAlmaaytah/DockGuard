"""End-to-end smoke tests for DockGuard (PrivacyKernel, DB, auth, demo, cards, inventory, PDF, audit)."""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

# Configure isolated temporary data directory before importing app
_TMP_DIR = tempfile.TemporaryDirectory(prefix="dockguard-test-")
os.environ["APP_ENV"] = "development"
os.environ["APP_DATA_DIR"] = _TMP_DIR.name
os.environ["LOG_DIR"] = os.path.join(_TMP_DIR.name, "logs")
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_TMP_DIR.name, "smoke.db").replace("\\", "/")
os.environ["SECRET_KEY"] = "smoke-test-secret-key-0123456789abcdef0123456789abcdef"
os.environ["PRIVACY_KERNEL_ENABLED"] = "1"
os.environ["TRUSTED_HOSTS"] = "localhost,127.0.0.1"

import app as dg_app  # noqa: E402
from privacy import PrivacyKernel, TOKEN_PREFIX  # noqa: E402


def tearDownModule():
    try:
        with dg_app.app.app_context():
            dg_app.db.session.remove()
            dg_app.db.engine.dispose()
    except Exception:
        pass
    for handler in list(dg_app.app.logger.handlers):
        try:
            handler.close()
        except Exception:
            pass
        dg_app.app.logger.removeHandler(handler)
    _TMP_DIR.cleanup()


class DockGuardSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dg_app.initialize_system()
        cls.client = dg_app.app.test_client()
        cls.admin_user = "testadmin"
        cls.admin_pass = "DockGuard!Test2026"

    def _extract_csrf(self, html_text: str) -> str:
        match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html_text)
        if not match:
            match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
        self.assertIsNotNone(match, "CSRF token not found in HTML response")
        return match.group(1)

    def _csrf_headers(self) -> dict:
        with self.client.session_transaction() as sess:
            token = sess.get("csrf_token")
        if not token:
            res = self.client.get("/")
            token = self._extract_csrf(res.get_data(as_text=True))
        return {"X-CSRF-Token": token}

    def test_01_privacy_kernel_roundtrip_and_fail_closed(self):
        kernel = PrivacyKernel("unit-test-secret", enabled=True)
        cipher = kernel.encrypt("AA:BB:CC:DD")
        self.assertTrue(cipher.startswith(TOKEN_PREFIX))
        self.assertEqual(kernel.decrypt(cipher), "AA:BB:CC:DD")
        self.assertEqual(kernel.blind_index("AA:BB:CC:DD", "uid"), kernel.blind_index("AA:BB:CC:DD", "uid"))
        with self.assertRaises(RuntimeError):
            PrivacyKernel("", enabled=True)

    def test_02_health_and_setup_wizard(self):
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "ok")

        setup_page = self.client.get("/setup")
        self.assertEqual(setup_page.status_code, 200)
        csrf = self._extract_csrf(setup_page.get_data(as_text=True))

        res = self.client.post(
            "/setup",
            data={
                "csrf_token": csrf,
                "company_name": "DockGuard Test Facility",
                "username": self.admin_user,
                "password": self.admin_pass,
                "password_confirm": self.admin_pass,
                "port": "COM3",
                "baud_rate": "9600",
                "threshold": "3",
                "window_seconds": "60",
                "cooldown_seconds": "20",
                "duration_seconds": "5",
            },
            follow_redirects=False,
        )
        self.assertIn(res.status_code, (302, 200))
        with dg_app.app.app_context():
            self.assertTrue(dg_app.is_setup_complete())

    def test_03_login_and_dashboard_routes(self):
        # Logout first, then verify login flow
        self.client.get("/logout")
        login_page = self.client.get("/login")
        self.assertEqual(login_page.status_code, 200)
        csrf = self._extract_csrf(login_page.get_data(as_text=True))

        res = self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "username": self.admin_user,
                "password": self.admin_pass,
            },
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)

        for route in ("/", "/connection", "/settings", "/settings/general", "/alerts"):
            page = self.client.get(route)
            self.assertEqual(page.status_code, 200, f"Route {route} failed")

        status = self.client.get("/api/status")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.get_json()["firmware_expected"], "1.0.2")

    def test_04_demo_mode_lifecycle(self):
        headers = self._csrf_headers()
        start = self.client.post("/api/demo/start", headers=headers, json={})
        self.assertEqual(start.status_code, 200)
        self.assertTrue(start.get_json()["enabled"])

        for ep in ("/api/logs", "/api/stats", "/api/inventory", "/api/security"):
            r = self.client.get(ep)
            self.assertEqual(r.status_code, 200, f"Demo endpoint {ep} failed")

        stop = self.client.post("/api/demo/stop", headers=headers, json={})
        self.assertEqual(stop.status_code, 200)
        self.assertFalse(stop.get_json()["enabled"])

    def test_05_cards_inventory_shipments_pdf_and_audit(self):
        headers = self._csrf_headers()

        # Add IN and OUT authorized cards
        in_card = self.client.post(
            "/api/cards/add",
            headers=headers,
            json={"uid": "11:22:33:44", "direction": "IN", "owner_name": "Dock Gate IN"},
        )
        self.assertEqual(in_card.status_code, 200)
        out_card = self.client.post(
            "/api/cards/add",
            headers=headers,
            json={"uid": "AA:BB:CC:DD", "direction": "OUT", "owner_name": "Dock Gate OUT"},
        )
        self.assertEqual(out_card.status_code, 200)

        cards_res = self.client.get("/api/cards")
        self.assertEqual(cards_res.status_code, 200)
        self.assertGreaterEqual(len(cards_res.get_json()["cards"]), 2)

        # Register inventory item linked to cards
        inv_res = self.client.post(
            "/api/inventory/register",
            headers=headers,
            json={
                "name": "Servo Motor Crate",
                "sku": "SKU-SG90-01",
                "quantity": "25",
                "unit": "pcs",
                "location": "Bay A1",
                "destination": "Hub North",
                "in_rfid_uid": "11:22:33:44",
                "out_rfid_uid": "AA:BB:CC:DD",
            },
        )
        self.assertEqual(inv_res.status_code, 200)
        item_id = inv_res.get_json()["id"]

        # Create shipment and export PDF
        ship_res = self.client.post(
            "/api/shipments",
            headers=headers,
            json={
                "reference": "SHP-2026-001",
                "destination": "Hub North",
                "carrier": "Express Freight",
                "status": "PLANNED",
                "item_ids": [item_id],
            },
        )
        self.assertEqual(ship_res.status_code, 200)
        ship_id = ship_res.get_json()["id"]

        pdf_res = self.client.get(f"/api/shipments/{ship_id}/document")
        self.assertEqual(pdf_res.status_code, 200)
        self.assertEqual(pdf_res.mimetype, "application/pdf")
        self.assertTrue(pdf_res.data.startswith(b"%PDF"))

        # Daily warehouse report
        daily_res = self.client.get("/api/reports/daily")
        self.assertEqual(daily_res.status_code, 200)

        # Audit chain verification & Ed25519 signed package (AUDITOR role)
        with dg_app.app.app_context():
            integrity = dg_app.verify_audit_chain()
            self.assertTrue(integrity["valid"], f"Audit chain invalid: {integrity}")
            dg_app.save_user_account("auditor1", "Auditor!Test2026", role="AUDITOR", is_active=True)

        # Admin is blocked from AUDITOR-only endpoint; AUDITOR succeeds
        self.assertEqual(self.client.get("/api/audit/package").status_code, 403)
        self.client.get("/logout")
        login_page = self.client.get("/login")
        csrf = self._extract_csrf(login_page.get_data(as_text=True))
        self.client.post(
            "/login",
            data={"csrf_token": csrf, "username": "auditor1", "password": "Auditor!Test2026"},
            follow_redirects=False,
        )
        pkg_res = self.client.get("/api/audit/package")
        self.assertEqual(pkg_res.status_code, 200)
        pkg = pkg_res.get_json()
        self.assertEqual(pkg["package"]["format"], "dockguard-signed-audit-package")
        self.assertIn("signature", pkg)


if __name__ == "__main__":
    unittest.main()

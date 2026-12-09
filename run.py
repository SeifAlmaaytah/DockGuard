"""Unified CLI entrypoint for DockGuard (server, hardware-free demo, and smoke tests)."""

import argparse
import os
import secrets
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path


def _configure_demo_env(data_dir: Path, port: int) -> None:
    os.environ["APP_ENV"] = "development"
    os.environ["APP_DATA_DIR"] = str(data_dir)
    os.environ["LOG_DIR"] = str(data_dir / "logs")
    os.environ["DATABASE_URL"] = "sqlite:///" + str(data_dir / "gate_system.db").replace("\\", "/")
    os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
    os.environ["PRIVACY_KERNEL_ENABLED"] = "1"
    os.environ["HOST"] = "127.0.0.1"
    os.environ["PORT"] = str(port)
    os.environ["TRUSTED_HOSTS"] = f"localhost,127.0.0.1"


def _seed_demo_instance(dg_app) -> tuple[str, str]:
    username = "admin"
    password = f"DockGuard!{secrets.token_hex(4)}"
    with dg_app.app.app_context():
        if not dg_app.is_setup_complete():
            dg_app.save_user_account(username, password, role="ADMIN", is_active=True)
            dg_app.set_system_setting("company_name", "DockGuard Demo Logistics")
            dg_app.set_system_setting("setup_completed", "1")
        dg_app.set_demo_mode(True, actor=username)
    return username, password


def _open_browser_later(url: str) -> None:
    def _worker() -> None:
        time.sleep(1.2)
        webbrowser.open(url)

    threading.Thread(target=_worker, daemon=True).start()


def run_tests() -> int:
    import unittest

    suite = unittest.defaultTestLoader.discover(
        start_dir=str(Path(__file__).resolve().parent / "tests"),
        pattern="*test*.py",
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="DockGuard RFID Gate Control & Warehouse Operations Suite",
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="serve",
        choices=["serve", "test"],
        help="Run the web server ('serve', default) or automated smoke tests ('test').",
    )
    parser.add_argument("--demo", action="store_true", help="Launch in hardware-free Demo Mode with an isolated temp database.")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"), help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5000")), help="Bind port (default: 5000)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser tab automatically.")
    parser.add_argument("--dev", action="store_true", help="Run Flask development server instead of Waitress.")
    args = parser.parse_args()

    if args.command == "test":
        return run_tests()

    temp_ctx = None
    try:
        if args.demo:
            temp_ctx = tempfile.TemporaryDirectory(prefix="dockguard-demo-")
            _configure_demo_env(Path(temp_ctx.name), args.port)

        import app as dg_app

        dg_app.initialize_system()
        if args.demo:
            demo_user, demo_pass = _seed_demo_instance(dg_app)
            print("=" * 64)
            print("  DockGuard Demo Mode (Hardware-Free Interactive Preview)")
            print(f"  URL:      http://{args.host}:{args.port}/")
            print(f"  Username: {demo_user}")
            print(f"  Password: {demo_pass}")
            print("=" * 64)
        else:
            dg_app.start_serial_listener()

        url = f"http://{args.host}:{args.port}/"
        if not args.no_browser:
            _open_browser_later(url)

        if args.dev:
            dg_app.app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
        else:
            from waitress import serve

            print(f"Serving DockGuard on {url} (Waitress WSGI)")
            serve(dg_app.app, host=args.host, port=args.port, threads=8)
        return 0
    finally:
        if temp_ctx is not None:
            try:
                import app as dg_app

                with dg_app.app.app_context():
                    dg_app.db.session.remove()
                    dg_app.db.engine.dispose()
                for h in list(dg_app.app.logger.handlers):
                    h.close()
                    dg_app.app.logger.removeHandler(h)
            except Exception:
                pass
            temp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())

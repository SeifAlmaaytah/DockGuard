"""Production WSGI entrypoint for DockGuard (e.g., waitress-serve --host=127.0.0.1 --port=5000 wsgi:app)."""

from app import app, initialize_system, start_serial_listener

initialize_system()
start_serial_listener()

__all__ = ["app"]

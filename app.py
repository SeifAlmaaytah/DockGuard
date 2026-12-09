# pycrefine: 7 places could not be reconstructed reliably; treat the source below as unverified there:
#   - stack_underflow: an operand is missing from the stack [in get_users_api at BUILD_MAP (offset 388); Python 3.14]
#   - stack_underflow: an operand is missing from the stack [in get_users_api at CALL (offset 390); Python 3.14]
#   - stack_underflow: an operand is missing from the stack [in get_security_dashboard at BUILD_MAP (offset 1696); Python 3.14]
#   - stack_underflow: an operand is missing from the stack [in get_security_dashboard at CALL_KW (offset 5074); Python 3.14]
#   - stack_underflow: an operand is missing from the stack [in save_update_source_api at BUILD_MAP (offset 346); Python 3.14]
#   - stack_underflow: an operand is missing from the stack [in save_update_source_api at CALL (offset 350); Python 3.14]
#   - stack_underflow: an operand is missing from the stack [in get_inventory at CALL (offset 384); Python 3.14]
from collections import Counter, deque
import base64
import csv
from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps
import hashlib
import hmac
import html
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import smtplib
import sys
import threading
import time
from urllib import request as url_request
from urllib.error import URLError
from urllib.parse import urlparse
import serial
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:
    from serial.tools import list_ports
except ImportError:
    list_ports = None
from flask import Flask, Response, g, has_request_context, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy import inspect, text
from werkzeug.security import check_password_hash, generate_password_hash
from models import AccessLog, AuditLog, InventoryEvent, InventoryItem, RFIDTag, SecurityAlert, Shipment, SystemSetting, UserAccount, db
from privacy import PrivacyKernel
BASE_DIR = Path(__file__).resolve().parent
RESOURCE_DIR = Path(getattr(sys, '_MEIPASS', BASE_DIR))
APP_STARTED_AT = datetime.now()
APP_RUNTIME_ID = secrets.token_urlsafe(16)

def read_app_version():
    for candidate in ((RESOURCE_DIR / 'VERSION'), (BASE_DIR / 'VERSION')):
        try:
            version = candidate.read_text(encoding='utf-8').strip()
        except OSError:
            continue
        if not version:
            continue
        return version
    return 'development'

APP_VERSION = read_app_version()

def load_local_env(env_path):
    if not env_path.exists():
        return None
    for raw_line in env_path.read_text(encoding='utf-8').splitlines():
        line = raw_line.strip()
        if (not line or line.startswith('#') or '=' not in line):
            continue
        key, value = line.split('=', 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)

load_local_env((BASE_DIR / '.env'))
APP_DATA_DIR = Path(os.environ.get('APP_DATA_DIR', BASE_DIR)).expanduser()
APP_DATA_DIR.mkdir(parents=True, exist_ok=True)

if APP_DATA_DIR.resolve() != BASE_DIR.resolve():
    load_local_env((APP_DATA_DIR / '.env'))
APP_ENV = os.environ.get('APP_ENV', 'development').strip().lower()
IS_PRODUCTION = APP_ENV == 'production'
PRIVACY_KERNEL_ENABLED = os.environ.get('PRIVACY_KERNEL_ENABLED', '1').strip().lower() in frozenset({'1', 'on', 'true', 'yes'})

def read_int_env(name, default, minimum=None, maximum=None):
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        value = int(default)
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value

app = Flask(__name__, template_folder=str((RESOURCE_DIR / 'templates')), static_folder=str((RESOURCE_DIR / 'static')))
app_secret_key = os.environ.get('SECRET_KEY')

if IS_PRODUCTION and not app_secret_key:
    raise RuntimeError('SECRET_KEY is required when APP_ENV=production.')
trusted_hosts = [host.strip() for host in os.environ.get('TRUSTED_HOSTS', '').split(',') if host.strip()]

if IS_PRODUCTION and not trusted_hosts:
    trusted_hosts = ['localhost', '127.0.0.1']
app.config.update(SECRET_KEY=(app_secret_key or 'dev-only-change-me-before-production'), SQLALCHEMY_DATABASE_URI=os.environ.get('DATABASE_URL', 'sqlite:///gate_system.db'), SQLALCHEMY_TRACK_MODIFICATIONS=False, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE', '1' if IS_PRODUCTION else '0').strip().lower() in frozenset({'1', 'on', 'true', 'yes'}), PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=read_int_env('MAX_CONTENT_LENGTH_BYTES', 26214400, 16384, 104857600))

if trusted_hosts:
    app.config['TRUSTED_HOSTS'] = trusted_hosts
db.init_app(app)
privacy = PrivacyKernel(app.config['SECRET_KEY'], enabled=PRIVACY_KERNEL_ENABLED)
log_dir = Path(os.environ.get('LOG_DIR', (APP_DATA_DIR / 'logs'))).expanduser()
log_dir.mkdir(parents=True, exist_ok=True)
AUDIT_PROOF_LOG_PATH = log_dir / 'audit-proof.log'
file_handler = RotatingFileHandler((log_dir / 'gate-system.log'), maxBytes=1000000, backupCount=5)
file_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s: %(message)s'))
file_handler.setLevel(logging.INFO)
app.logger.addHandler(file_handler)
app.logger.setLevel(logging.INFO)
SERIAL_PORT = os.environ.get('ARDUINO_PORT', 'COM3')
DEFAULT_BAUD_RATE = 9600

try:
    BAUD_RATE = int(os.environ.get('ARDUINO_BAUD', str(DEFAULT_BAUD_RATE)))
except ValueError:
    BAUD_RATE = DEFAULT_BAUD_RATE
STANDARD_BAUD_RATES = [300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 38400, 57600, 115200, 230400, 250000, 460800, 500000, 921600, 1000000]

if BAUD_RATE not in STANDARD_BAUD_RATES:
    BAUD_RATE = DEFAULT_BAUD_RATE
DEFAULT_SERIAL_CONFIG = {'port': SERIAL_PORT, 'baud_rate': BAUD_RATE}
APP_PORT = read_int_env('PORT', read_int_env('FLASK_RUN_PORT', 5000, 1, 65535), 1, 65535)
APP_HOST = os.environ.get('HOST', '127.0.0.1')
APP_DEBUG = ((not IS_PRODUCTION) and os.environ.get('APP_DEBUG', '0').strip().lower() in frozenset({'1', 'on', 'true', 'yes'}))
ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
admin_password_hash = os.environ.get('ADMIN_PASSWORD_HASH')
admin_password = os.environ.get('ADMIN_PASSWORD')

if admin_password_hash:
    ADMIN_PASSWORD_HASH = admin_password_hash
elif admin_password:
    ADMIN_PASSWORD_HASH = generate_password_hash(admin_password)
else:
    ADMIN_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32)) if IS_PRODUCTION else generate_password_hash('admin123')
LOGIN_MAX_ATTEMPTS = read_int_env('LOGIN_MAX_ATTEMPTS', 5, 2, 20)
LOGIN_WINDOW_SECONDS = read_int_env('LOGIN_WINDOW_SECONDS', 300, 30, 3600)
SESSION_IDLE_TIMEOUT_SECONDS = read_int_env('SESSION_IDLE_TIMEOUT_SECONDS', 3600, 300, 86400)
SESSION_ABSOLUTE_TIMEOUT_SECONDS = read_int_env('SESSION_ABSOLUTE_TIMEOUT_SECONDS', 43200, 1800, 604800)
DENIED_ALERT_THRESHOLD = read_int_env('DENIED_ALERT_THRESHOLD', 3, 2, 100)
DENIED_ALERT_WINDOW_SECONDS = read_int_env('DENIED_ALERT_WINDOW_SECONDS', 60, 5, 3600)
DENIED_ALERT_COOLDOWN_SECONDS = read_int_env('DENIED_ALERT_COOLDOWN_SECONDS', 20, 5, 3600)
DENIED_ALERT_DURATION_SECONDS = read_int_env('DENIED_ALERT_DURATION_SECONDS', 5, 1, 60)
DEFAULT_DENIED_ALERT_CONFIG = {'threshold': DENIED_ALERT_THRESHOLD, 'window_seconds': DENIED_ALERT_WINDOW_SECONDS, 'cooldown_seconds': DENIED_ALERT_COOLDOWN_SECONDS, 'duration_seconds': DENIED_ALERT_DURATION_SECONDS}
DEFAULT_NOTIFICATION_RULES = {'wrong_scans': True, 'connection_lost': True, 'temporary_card_expiry': True, 'temporary_card_expiry_hours': 24, 'in_transit_overdue': True, 'in_transit_overdue_hours': 24, 'cooldown_minutes': 30}
NOTIFICATION_EVENT_RULE_KEYS = ('wrong_scans', 'connection_lost', 'temporary_card_expiry', 'in_transit_overdue')
NOTIFICATION_FAILURE_RETRY_SECONDS = 60
SCAN_REQUEST_TTL_SECONDS = 45
INVENTORY_CARD_SCAN_TTL_SECONDS = 25
DEFAULT_DASHBOARD_REFRESH_SECONDS = 1
CONNECTION_HISTORY_LIMIT = 50
ALERT_SETTINGS_HISTORY_LIMIT = 50
DIAGNOSTIC_SCAN_TTL_SECONDS = 30
SERIAL_PORT_CHECK_INTERVAL_SECONDS = 1.5
CONNECTION_AUDIT_EVENTS = {'Connect requested', 'Connection lost', 'Connection settings saved', 'Connection successful', 'Disconnected by admin'}
ALERT_SETTINGS_AUDIT_EVENTS = {'Alert settings updated', 'Alert buzzer test requested'}
MUTATING_HTTP_METHODS = {'DELETE', 'PATCH', 'POST', 'PUT'}
AUDITED_DOWNLOAD_ENDPOINTS = {'export_audit_api', 'export_backup_api', 'export_maintenance_report_api', 'export_signed_audit_package_api'}
WEBSITE_ACTION_AUDIT_EXCLUDED_ENDPOINTS = {'health', 'login', 'setup', 'static'}
EXPLICIT_DOMAIN_AUDIT_ENDPOINTS = {'check_update_api', 'connect_connection', 'delete_inventory_item', 'delete_user_api', 'disconnect_connection', 'dismiss_commissioning_checklist_api', 'dismiss_security_alert_api', 'logout', 'restore_backup_api', 'run_connection_diagnostic', 'save_maintenance_api', 'save_notifications_api', 'save_shipment_api', 'save_update_source_api', 'save_user_api', 'shutdown_local_server_api', 'start_demo_mode_api', 'stop_demo_mode_api', 'test_alert_buzzer', 'test_notifications_api', 'toggle_user_api', 'update_alert_settings', 'update_connection_settings', 'update_general_settings'}
USER_ACTIVITY_AUDIT_EVENTS = {'Login failed', 'Login succeeded', 'Logout', 'User account created', 'User account deleted', 'User account disabled', 'User account enabled', 'User account reactivated', 'User account suspended', 'User account updated'}
USER_ACTIVITY_LIMIT = 80
ROLE_ORDER = {'OPERATOR': 10, 'AUDITOR': 20, 'ADMIN': 30}
SETUP_SETTING_KEY = 'setup_completed'
FIRMWARE_EXPECTED_VERSION = '1.0.2'
FIRMWARE_WARNING_SOUND_COOLDOWN_SECONDS = 300
UPDATE_CHECK_TIMEOUT_SECONDS = 5
UPDATE_MANIFEST_MAX_BYTES = 262144
LEGACY_SEED_CARD_UIDS = [('EC:10:86:04', 'IN'), ('09:76:98:04', 'OUT')]
LEGACY_SEED_INVENTORY_NAMES = {'Cold-chain box', 'Document Parcel', 'Electronics Box', 'Electronics crate', 'Food Crate', 'Food pallet', 'Medical supply carton', 'Medicine Carton', 'Office supplies tote', 'Spare Parts Box', 'Tool Kit'}
SCAN_LINE_RE = re.compile('\\[(IN|OUT)\\]\\s*Card UID:\\s*([0-9A-Fa-f:]+).*ACCESS\\s+(GRANTED|DENIED)', re.IGNORECASE)
SCAN_REQUEST_RE = re.compile('\\[(IN|OUT)\\]\\s*Card UID:\\s*([0-9A-Fa-f:]+)\\s*$', re.IGNORECASE)
DIAGNOSTIC_SCAN_RE = re.compile('\\[(IN|OUT)\\]\\s*DIAGNOSTIC CARD UID:\\s*([0-9A-Fa-f:]+)', re.IGNORECASE)
READER_VERSION_RE = re.compile('^RFID_(IN|OUT)_VERSION:0x([0-9A-Fa-f]{2})$', re.IGNORECASE)
UID_ONLY_RE = re.compile('^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){3,}$')
serial_lock = threading.RLock()
serial_thread_lock = threading.Lock()
serial_control_lock = threading.Lock()
serial_thread_started = False
serial_current = None
serial_enabled = True
serial_generation = 0
serial_config = dict(DEFAULT_SERIAL_CONFIG)
serial_test_event = threading.Event()
serial_test_lock = threading.Lock()
serial_test_result = None
serial_test_waiting = False
serial_lines = deque(maxlen=120)
serial_line_id = 0
login_attempts = {}
login_attempts_lock = threading.Lock()
denied_alert_attempts = deque(maxlen=200)
denied_alert_lock = threading.Lock()
alert_config_lock = threading.Lock()
denied_alert_config = dict(DEFAULT_DENIED_ALERT_CONFIG)
last_denied_alert_at = 0
last_card_scans = {'IN': None, 'OUT': None}
enrollment_requests = {'IN': None, 'OUT': None}
inventory_scan_requests = {'IN': None, 'OUT': None}
inventory_card_read_request = None
diagnostic_scan_requests = {'IN': None, 'OUT': None}
scan_feedback = {'cards': {'state': 'idle'}, 'inventory': {'state': 'idle'}}
demo_mode_lock = threading.Lock()
demo_mode_state = {'enabled': False, 'started_at': None, 'started_by': None}
firmware_warning_sound_state = {'key': '', 'last_at': 0.0}
dashboard_state = {'connection': 'starting', 'port': SERIAL_PORT, 'baud_rate': BAUD_RATE, 'serial_enabled': True, 'firmware_version': None, 'firmware_ok': False, 'firmware_checked_at': None, 'reader_versions': {'IN': None, 'OUT': None}, 'goods_status': 'WAITING', 'last_event': 'Waiting for RFID scans', 'last_uid': None, 'last_direction': None, 'last_correct_uid': None, 'last_incorrect_uid': None, 'last_scan_granted': None, 'security_alert_active': False, 'security_alert_count': 0, 'security_alert_window_seconds': DENIED_ALERT_WINDOW_SECONDS, 'security_alert_threshold': DENIED_ALERT_THRESHOLD, 'security_alert_duration_seconds': DENIED_ALERT_DURATION_SECONDS, 'last_security_alert': None, 'last_security_alert_uid': None, 'last_security_alert_direction': None, 'security_alert_card_count': 0, 'updated_at': None}

def get_client_key():
    return request.remote_addr or 'unknown'

def prune_login_attempts(attempts, now):
    return [attempt_time for attempt_time in attempts if (now - attempt_time) <= LOGIN_WINDOW_SECONDS]

def is_login_limited(client_key):
    now = time.time()
    with login_attempts_lock:
        attempts = prune_login_attempts(login_attempts.get(client_key, []), now)
        login_attempts[client_key] = attempts
        return len(attempts) >= LOGIN_MAX_ATTEMPTS

def record_failed_login(client_key):
    now = time.time()
    with login_attempts_lock:
        attempts = prune_login_attempts(login_attempts.get(client_key, []), now)
        attempts.append(now)
        login_attempts[client_key] = attempts

def clear_failed_logins(client_key):
    with login_attempts_lock:
        login_attempts.pop(client_key, None)

def normalize_username(username):
    return str((username or '')).strip()

def validate_password_strength(password, username=None):
    password = str((password or ''))
    if len(password) < 12:
        raise ValueError('Password must be at least 12 characters.')
    lowered = password.casefold()
    weak_passwords = {'administrator', 'adminpassword', 'changeme12345', 'password1234', 'rfidgoodsgate'}
    if lowered in weak_passwords:
        raise ValueError('Choose a less common password.')
    normalized_username = normalize_username(username).casefold()
    if normalized_username and len(normalized_username) >= 4 and normalized_username in lowered:
        raise ValueError('Password cannot contain the username.')
    categories = sum([any((char.islower() for char in password)), any((char.isupper() for char in password)), any((char.isdigit() for char in password)), any(((not char.isalnum()) for char in password))])
    if categories < 3:
        raise ValueError('Password must include at least three of: lowercase, uppercase, numbers, and symbols.')

def generate_strong_password(length=18):
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*_-'
    while True:
        password = ''.join((secrets.choice(alphabet) for _ in range(length)))
        try:
            validate_password_strength(password)
            return password
        except ValueError:
            continue

def username_hash(username):
    normalized = normalize_username(username)
    if normalized:
        return blind_text(normalized.casefold(), 'username')

def normalize_role(role):
    normalized = str((role or '')).strip().upper()
    if normalized in ROLE_ORDER:
        return normalized
    return 'OPERATOR'

def role_hash(role):
    return blind_text(normalize_role(role), 'user-role')

def user_to_dict(user):
    role = normalize_role(reveal_text(user.role))
    return {
        'id': user.id,
        'username': reveal_text(user.username),
        'role': role,
        'is_active': bool(user.is_active),
        'created_at': user.created_at.strftime('%Y-%m-%d %H:%M:%S') if user.created_at else None,
        'last_login_at': user.last_login_at.strftime('%Y-%m-%d %H:%M:%S') if user.last_login_at else None,
    }

def current_user_account():
    current_username = session.get('username')
    current_hash = username_hash(current_username)
    if not current_hash:
        return None
    return UserAccount.query.filter_by(username_hash=current_hash).first()

def user_is_admin(user):
    return (user is not None and normalize_role(reveal_text(user.role)) == 'ADMIN')

def active_admin_count(exclude_user_id=None):
    query = UserAccount.query.filter_by(is_active=True, role_hash=role_hash('ADMIN'))
    if exclude_user_id is not None:
        query = query.filter(UserAccount.id != exclude_user_id)
    return query.count()

def user_management_guard(user, requested_active=None, deleting=False):
    if not user:
        return 'User account not found.'
    current = current_user_account()
    if current and current.id == user.id and (deleting or requested_active is False):
        return 'You cannot suspend or remove your own signed-in account.'
    if user_is_admin(user) and user.is_active and (deleting or requested_active is False) and active_admin_count(exclude_user_id=user.id) < 1:
        return 'At least one active admin account must remain.'

def active_user_count():
    try:
        return UserAccount.query.filter_by(is_active=True).count()
    except Exception:
        return 0

def is_setup_complete():
    try:
        return (get_system_setting(SETUP_SETTING_KEY) == '1' and active_user_count() > 0)
    except Exception:
        return False

def current_user_role():
    return normalize_role((session.get('role') or 'OPERATOR'))

def has_role(required_role):
    current = current_user_role()
    required = normalize_role(required_role)
    if current == 'ADMIN':
        return True
    if required == 'ADMIN':
        return False
    if required == 'AUDITOR':
        return current == 'AUDITOR'
    if required == 'OPERATOR':
        return current == 'OPERATOR'
    return False

def is_authenticated():
    return bool(session.get('authenticated'))

def start_authenticated_session(username, role):
    now = time.time()
    session.clear()
    session['authenticated'] = True
    session['username'] = username
    session['role'] = normalize_role(role)
    session['created_at_epoch'] = now
    session['last_seen_epoch'] = now
    session.permanent = True
    get_csrf_token()

def parse_session_epoch(value, fallback=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return fallback

def end_authenticated_session(reason, status_code=401):
    actor = (session.get('username') or 'unknown')
    try:
        create_audit_log('Session ended', {'reason': reason}, actor=actor)
    except Exception as exc:
        db.session.rollback()
        app.logger.warning('Could not audit session end: %s', exc)
    session.clear()
    if request.path.startswith('/api/'):
        return (jsonify({'error': reason}), status_code)
    return redirect(url_for('login'))

def enforce_authenticated_session_state():
    now = time.time()
    created_at = parse_session_epoch(session.get('created_at_epoch'), now)
    last_seen = parse_session_epoch(session.get('last_seen_epoch'), now)
    if (now - created_at) > SESSION_ABSOLUTE_TIMEOUT_SECONDS:
        return end_authenticated_session('Session expired. Please sign in again.')
    if (now - last_seen) > SESSION_IDLE_TIMEOUT_SECONDS:
        return end_authenticated_session('Session timed out after inactivity. Please sign in again.')
    user = current_user_account()
    if not user or not user.is_active:
        return end_authenticated_session('Your account is no longer active. Please contact an administrator.')
    session['role'] = normalize_role(reveal_text(user.role))
    session['last_seen_epoch'] = now
    session.modified = True

def get_csrf_token():
    token = session.get('csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['csrf_token'] = token
    return token

def has_valid_csrf():
    expected_token = session.get('csrf_token')
    supplied_token = (request.headers.get('X-CSRF-Token') or request.form.get('csrf_token'))
    return (bool(expected_token) and bool(supplied_token) and secrets.compare_digest(expected_token, supplied_token))

def safe_next_url(next_url):
    if (not next_url or not next_url.startswith('/') or next_url.startswith('//') or '\\' in next_url or '\r' in next_url or """
""" in next_url):
        return url_for('dashboard')
    return next_url

def login_required(route_func):
    @wraps(route_func)
    def wrapped(*args, **kwargs):
        if is_authenticated():
            return route_func(*args, **kwargs)
        if request.path.startswith('/api/'):
            return (jsonify({'error': 'Authentication required.'}), 401)
        if request.query_string:
            return redirect(url_for('login', next=request.full_path))
        return redirect(url_for('login', next=request.path))

    return wrapped

def role_required(required_role):
    def decorator(route_func):
        @wraps(route_func)
        def wrapped(*args, **kwargs):
            if not has_role(required_role):
                if request.path.startswith('/api/'):
                    return (jsonify({'error': f"{normalize_role(required_role).title()} role required."}), 403)
                return redirect(url_for('dashboard'))
            return route_func(*args, **kwargs)

        return wrapped

    return decorator

def exact_role_required(required_role):
    def decorator(route_func):
        @wraps(route_func)
        def wrapped(*args, **kwargs):
            if current_user_role() != normalize_role(required_role):
                if request.path.startswith('/api/'):
                    return (jsonify({'error': f"{normalize_role(required_role).title()} role required."}), 403)
                return redirect(url_for('dashboard'))
            return route_func(*args, **kwargs)

        return wrapped

    return decorator

def is_local_request():
    return request.remote_addr in frozenset({'127.0.0.1', '::1', 'localhost'})

def stop_process_after_response(delay_seconds=0.4):
    def worker():
        time.sleep(delay_seconds)
        os._exit(0)

    threading.Thread(target=worker, daemon=True).start()

@app.before_request
def protect_request():
    g.audit_actor = session.get('username')
    g.audit_role = session.get('role')
    g.audit_authenticated = is_authenticated()
    if request.endpoint in frozenset({'health', 'login', 'setup', 'static'}):
        return None
    if not is_setup_complete():
        if request.path.startswith('/api/'):
            return (jsonify({'error': 'System setup is required before use.'}), 503)
        return redirect(url_for('setup'))
    if not is_authenticated():
        if request.path.startswith('/api/'):
            return (jsonify({'error': 'Authentication required.'}), 401)
        if request.query_string:
            return redirect(url_for('login', next=request.full_path))
        return redirect(url_for('login', next=request.path))
    session_error = enforce_authenticated_session_state()
    if session_error:
        return session_error
    if request.method in frozenset({'DELETE', 'PATCH', 'POST', 'PUT'}) and not has_valid_csrf():
        if request.path.startswith('/api/'):
            return (jsonify({'error': 'Invalid CSRF token.'}), 403)
        return redirect(url_for('dashboard'))

def record_website_action_audit(response):
    actor = getattr(g, 'audit_actor', None)
    if (not actor or not getattr(g, 'audit_authenticated', False)):
        return None
    endpoint = request.endpoint or ''
    if endpoint in WEBSITE_ACTION_AUDIT_EXCLUDED_ENDPOINTS:
        return None
    if endpoint in EXPLICIT_DOMAIN_AUDIT_ENDPOINTS:
        return None
    should_audit = request.method in MUTATING_HTTP_METHODS or endpoint in AUDITED_DOWNLOAD_ENDPOINTS
    if not should_audit:
        return None
    try:
        create_audit_log('Website action', {'endpoint': endpoint, 'method': request.method, 'path': request.path, 'status_code': response.status_code, 'success': 200 <= response.status_code < 400, 'role': getattr(g, 'audit_role', None)}, actor=actor)
    except Exception as exc:
        db.session.rollback()
        app.logger.warning('Could not record website action audit: %s', exc)
    return None

@app.after_request
def set_security_headers(response):
    record_website_action_audit(response)
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
    response.headers.setdefault('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
    if IS_PRODUCTION and os.environ.get('ENABLE_HSTS', '0') == '1':
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if request.endpoint != 'static':
        response.headers.setdefault('Cache-Control', 'no-store')
    return response

def timestamp_now():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def parse_local_datetime(value, label):
    value = str((value or '')).strip()
    if not value:
        raise ValueError(f"{label} date/time is required.")
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{label} date/time is invalid.") from exc

def parse_optional_local_datetime(value):
    value = str((value or '')).strip()
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None

def format_dt(value):
    if value:
        return value.strftime('%Y-%m-%d %H:%M:%S')

def add_serial_line(message, level='info'):
    """Store a serial console line for the live dashboard."""
    global serial_line_id
    with serial_lock:
        serial_line_id += 1
        serial_lines.append({'id': serial_line_id, 'timestamp': timestamp_now(), 'message': message, 'level': level})

def update_dashboard_state(**changes):
    with serial_lock:
        dashboard_state.update(changes)
        dashboard_state['updated_at'] = timestamp_now()

def clamp_int(value, minimum, maximum, fallback):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return fallback
    else:
        return max(minimum, min(maximum, number))

def normalize_serial_port(port, fallback=None):
    value = str((port or fallback or '')).strip()
    if (not value or len(value) > 64 or not re.match('^[A-Za-z0-9_.:/\\\\-]+$', value)):
        raise ValueError('Serial port must be a valid value like COM3.')
    return value

def normalize_baud_rate(baud_rate, fallback=None, require_standard=False):
    fallback_value = fallback or DEFAULT_BAUD_RATE
    if fallback_value not in STANDARD_BAUD_RATES:
        fallback_value = DEFAULT_BAUD_RATE
    if (baud_rate is None or str(baud_rate).strip() == ''):
        if require_standard:
            raise ValueError('Baud rate must be one of the standard options.')
        return fallback_value
    try:
        value = int(baud_rate)
    except (TypeError, ValueError):
        if require_standard:
            raise ValueError('Baud rate must be one of the standard options.')
        return DEFAULT_BAUD_RATE
    else:
        value = max(300, min(1000000, value))
        if value not in STANDARD_BAUD_RATES:
            if require_standard:
                raise ValueError('Baud rate must be one of the standard options.')
            return DEFAULT_BAUD_RATE
        return value

def list_available_serial_ports():
    """Return active serial ports detected on the host PC."""
    ports = []
    try:
        discovered_ports = list_ports.comports()
    except Exception as exc:
        app.logger.warning('Unable to list serial ports: %s', exc)
        return ports
    else:
        for port in discovered_ports:
            if not getattr(port, 'device', ''):
                getattr(port, 'device', '')
            device = str('').strip()
            if not device:
                continue
            if not getattr(port, 'description', ''):
                getattr(port, 'description', '')
            if not getattr(port, 'hwid', ''):
                getattr(port, 'hwid', '')
            ports.append({'device': device, 'description': str(device), 'hwid': str(''), 'active': True})
        return sorted(ports, key=(lambda item: item['device'].lower()))

def build_serial_port_options(selected_port):
    ports = list_available_serial_ports()
    devices = {port['device'].lower() for port in ports}
    selected = normalize_serial_port(selected_port, DEFAULT_SERIAL_CONFIG['port'])
    if selected.lower() not in devices:
        ports.insert(0, {'device': selected, 'description': 'Saved setting - not currently detected', 'hwid': '', 'active': False})
    return ports

def is_serial_port_active(port):
    if list_ports is None:
        return True
    normalized_port = normalize_serial_port(port, DEFAULT_SERIAL_CONFIG['port']).lower()
    return any((item['device'].lower() == normalized_port for item in list_available_serial_ports()))

def get_serial_config():
    with serial_control_lock:
        return dict(serial_config)

def normalize_serial_config(data, require_standard_baud=False):
    current = get_serial_config()
    return {'port': normalize_serial_port(data.get('port'), current['port']), 'baud_rate': normalize_baud_rate(data.get('baud_rate'), current['baud_rate'], require_standard=require_standard_baud)}

def set_runtime_serial_config(config, enabled=True):
    global serial_enabled, serial_generation
    normalized = {'port': normalize_serial_port(config.get('port'), DEFAULT_SERIAL_CONFIG['port']), 'baud_rate': normalize_baud_rate(config.get('baud_rate'), DEFAULT_SERIAL_CONFIG['baud_rate'])}
    with serial_control_lock:
        serial_config.update(normalized)
        serial_enabled = bool(enabled)
        serial_generation += 1
        current_serial = serial_current
    if current_serial:
        try:
            current_serial.close()
        except Exception:
            pass
    update_dashboard_state(
        connection='connecting' if enabled else 'disconnected',
        port=normalized['port'],
        baud_rate=normalized['baud_rate'],
        serial_enabled=bool(enabled),
        last_event=f"Reconnecting to Arduino on {normalized['port']}" if enabled else 'Arduino serial connection disconnected by admin',
    )
    return normalized

def disconnect_serial_connection():
    global serial_enabled, serial_generation
    with serial_control_lock:
        serial_enabled = False
        serial_generation += 1
        current_serial = serial_current
        config = dict(serial_config)
    if current_serial:
        try:
            current_serial.close()
        except Exception:
            pass
    update_dashboard_state(connection='disconnected', port=config['port'], baud_rate=config['baud_rate'], serial_enabled=False, last_event='Arduino serial connection disconnected by admin')
    add_serial_line('Serial connection disconnected by admin.', 'system')
    return config

def normalize_denied_alert_config(data):
    current = get_denied_alert_config()
    return {'threshold': clamp_int(data.get('threshold'), 2, 20, current['threshold']), 'window_seconds': clamp_int(data.get('window_seconds'), 5, 3600, current['window_seconds']), 'cooldown_seconds': clamp_int(data.get('cooldown_seconds'), 5, 3600, current['cooldown_seconds']), 'duration_seconds': clamp_int(data.get('duration_seconds'), 1, 60, current['duration_seconds'])}

def get_denied_alert_config():
    with alert_config_lock:
        return dict(denied_alert_config)

def update_denied_alert_config(config):
    normalized = {'threshold': clamp_int(config.get('threshold'), 2, 20, DEFAULT_DENIED_ALERT_CONFIG['threshold']), 'window_seconds': clamp_int(config.get('window_seconds'), 5, 3600, DEFAULT_DENIED_ALERT_CONFIG['window_seconds']), 'cooldown_seconds': clamp_int(config.get('cooldown_seconds'), 5, 3600, DEFAULT_DENIED_ALERT_CONFIG['cooldown_seconds']), 'duration_seconds': clamp_int(config.get('duration_seconds'), 1, 60, DEFAULT_DENIED_ALERT_CONFIG['duration_seconds'])}
    with alert_config_lock:
        denied_alert_config.update(normalized)
    update_dashboard_state(security_alert_window_seconds=normalized['window_seconds'], security_alert_threshold=normalized['threshold'], security_alert_duration_seconds=normalized['duration_seconds'])
    return dict(normalized)

def record_denied_alert_window(uid, direction, access_granted):
    """Track denied scans in a short time window and decide when to alarm."""
    global last_denied_alert_at
    config = get_denied_alert_config()
    maintenance = get_maintenance_config()
    if maintenance['enabled'] and maintenance['disable_alerts']:
        return {'triggered': False, 'count': 0, 'card_count': 0, 'threshold': config['threshold'], 'window_seconds': config['window_seconds'], 'cooldown_seconds': config['cooldown_seconds'], 'duration_seconds': config['duration_seconds'], 'reason': 'Maintenance mode suppresses alerts'}
    if access_granted:
        with denied_alert_lock:
            count = len(denied_alert_attempts)
        return {'triggered': False, 'count': count, 'card_count': 0, 'threshold': config['threshold'], 'window_seconds': config['window_seconds'], 'cooldown_seconds': config['cooldown_seconds'], 'duration_seconds': config['duration_seconds'], 'reason': ''}
    now = time.time()
    normalized_uid = normalize_uid(uid)
    normalized_direction = (normalize_direction(direction) or '--')
    with denied_alert_lock:
        denied_alert_attempts.append({'timestamp': now, 'uid': normalized_uid, 'direction': normalized_direction})
        cutoff = now - config['window_seconds']
        while denied_alert_attempts and denied_alert_attempts[0]['timestamp'] < cutoff:
            denied_alert_attempts.popleft()
        count = len(denied_alert_attempts)
        card_count = sum((1 for attempt in denied_alert_attempts if attempt['uid'] == normalized_uid))
        seconds_since_alert = now - last_denied_alert_at
        triggered = card_count >= config['threshold'] and seconds_since_alert >= config['cooldown_seconds']
        if triggered:
            last_denied_alert_at = now
            denied_alert_attempts.clear()
    reason = f"{card_count} incorrect scan(s) from card {normalized_uid} in {config['window_seconds']} seconds" if card_count >= config['threshold'] else ''
    return {'triggered': triggered, 'count': count, 'card_count': card_count, 'threshold': config['threshold'], 'window_seconds': config['window_seconds'], 'cooldown_seconds': config['cooldown_seconds'], 'duration_seconds': config['duration_seconds'], 'reason': reason, 'direction': normalized_direction, 'uid': normalized_uid}

def serial_decision_command(access_granted, alert_info=None):
    maintenance = get_maintenance_config()
    if maintenance['enabled']:
        return 'MAINTENANCE'
    if access_granted:
        return 'OPEN'
    if alert_info and alert_info.get('triggered'):
        duration = clamp_int(alert_info.get('duration_seconds'), 1, 60, DEFAULT_DENIED_ALERT_CONFIG['duration_seconds'])
        if duration == DEFAULT_DENIED_ALERT_CONFIG['duration_seconds']:
            return 'ALERT'
        return f"ALERT:{duration}"
    return 'DENY'

def send_serial_command(ser, command, detail=''):
    text_command = str((command or '')).strip().upper()
    if not ser or not text_command:
        return None
    ser.write(f"{text_command}\n".encode('ascii'))
    ser.flush()
    suffix = f" ({detail})" if detail else ''
    add_serial_line(f"TX -> Arduino: {text_command}{suffix}", 'system')

def notify_connection_success_on_device(ser):
    """Use the existing Arduino PING feedback as a short connected beep."""
    try:
        send_serial_command(ser, 'PING', 'connection success feedback')
        add_serial_line('Connection success feedback sent to Arduino.', 'system')
    except Exception as exc:
        add_serial_line(f"Could not send connection success feedback: {exc}", 'error')
    return None

def notify_firmware_warning_on_device(ser, detected_version):
    """Use the board buzzer when the connected Arduino is running old firmware."""
    key = f"{FIRMWARE_EXPECTED_VERSION}:{(detected_version or 'unknown')}"
    now = time.monotonic()
    last_key = (firmware_warning_sound_state.get('key') or '')
    last_at = float((firmware_warning_sound_state.get('last_at') or 0))
    if key == last_key and (now - last_at) < FIRMWARE_WARNING_SOUND_COOLDOWN_SECONDS:
        return None
    try:
        send_serial_command(ser, 'ALERT:2', 'firmware version warning')
        firmware_warning_sound_state['key'] = key
        firmware_warning_sound_state['last_at'] = now
        add_serial_line('Firmware warning sound sent to Arduino.', 'system')
    except Exception as exc:
        add_serial_line(f"Could not send firmware warning sound: {exc}", 'error')
    return None

def denied_dashboard_fields(direction, uid, alert_info=None):
    alert_info = alert_info or {}
    config = get_denied_alert_config()
    alert_triggered = bool(alert_info.get('triggered'))
    alert_count = int((alert_info.get('count') or 0))
    event = f"Incorrect {direction} scan with card {uid}"
    if alert_triggered:
        event = f"Security alert: {alert_info.get('reason')}. Last incorrect {direction} card {uid}"
    if alert_triggered:
        return {'connection': 'connected', 'goods_status': 'ALERT' if alert_triggered else 'DENIED', 'last_event': event, 'last_uid': uid, 'last_direction': direction, 'last_incorrect_uid': uid, 'last_scan_granted': False, 'security_alert_active': alert_triggered, 'security_alert_count': alert_count, 'security_alert_card_count': int((alert_info.get('card_count') or 0)), 'security_alert_window_seconds': config['window_seconds'], 'security_alert_threshold': config['threshold'], 'security_alert_duration_seconds': config['duration_seconds'], 'last_security_alert': timestamp_now() if alert_triggered else dashboard_state.get('last_security_alert'), 'last_security_alert_uid': uid if alert_triggered else dashboard_state.get('last_security_alert_uid'), 'last_security_alert_direction': direction}
    return {'connection': 'connected', 'goods_status': 'ALERT' if alert_triggered else 'DENIED', 'last_event': event, 'last_uid': uid, 'last_direction': direction, 'last_incorrect_uid': uid, 'last_scan_granted': False, 'security_alert_active': alert_triggered, 'security_alert_count': alert_count, 'security_alert_card_count': int((alert_info.get('card_count') or 0)), 'security_alert_window_seconds': config['window_seconds'], 'security_alert_threshold': config['threshold'], 'security_alert_duration_seconds': config['duration_seconds'], 'last_security_alert': timestamp_now() if alert_triggered else dashboard_state.get('last_security_alert'), 'last_security_alert_uid': uid if alert_triggered else dashboard_state.get('last_security_alert_uid'), 'last_security_alert_direction': dashboard_state.get('last_security_alert_direction')}

def maintenance_scan_ignored(flask_app, ser, direction, uid):
    with flask_app.app_context():
        maintenance = get_maintenance_config()
    if not maintenance['enabled']:
        return False
    if ser:
        send_serial_command(ser, 'MAINTENANCE', f"{direction} maintenance mode")
    update_dashboard_state(connection='connected', goods_status='MAINTENANCE', last_event=f"Maintenance mode active; {direction} scan ignored", last_uid=uid, last_direction=direction, last_scan_granted=None, security_alert_active=False)
    add_serial_line(f"Ignored {direction} card {uid} because maintenance mode is active.", 'system')
    return True

def log_denied_alert(flask_app, alert_info):
    if alert_info and alert_info.get('triggered'):
        alert = create_security_alert(flask_app, alert_info)
        add_serial_line(f"SECURITY ALERT: {alert_info['reason']}; buzzer alarm command sent.", 'error')
        with flask_app.app_context():
            send_rule_notification('wrong_scans', 'RFID security alert', (alert_info.get('reason') or 'Repeated incorrect RFID scans detected.'), severity='high', payload=(alert or alert_info))
        return None
    return None

def notify_connection_lost(flask_app, config, message):
    try:
        with flask_app.app_context():
            send_rule_notification('connection_lost', 'Arduino connection lost', message, severity='high', payload={'port': config.get('port'), 'baud_rate': config.get('baud_rate')})
    except Exception as exc:
        flask_app.logger.warning('Could not send connection-lost notification: %s', exc)
    return None

def mark_serial_test_response():
    global serial_test_result, serial_test_waiting
    with serial_test_lock:
        if not serial_test_waiting:
            return None
        serial_test_result = {'ok': True, 'timestamp': timestamp_now(), 'message': 'Arduino responded with PONG.'}
        serial_test_waiting = False
        serial_test_event.set()
    update_dashboard_state(connection='connected', last_event='Arduino connection test passed')

def remember_card_scan(uid, direction):
    normalized_direction = normalize_direction(direction)
    if not normalized_direction:
        return None
    with serial_lock:
        last_card_scans[normalized_direction] = {'uid': normalize_uid(uid), 'direction': normalized_direction, 'timestamp': timestamp_now(), 'seen_at_epoch': time.time()}

def set_scan_feedback(kind, state, message='', direction=None, uid=None, **extra):
    payload = {
        'state': state,
        'message': message,
        'direction': normalize_direction(direction) if direction else None,
        'uid': normalize_uid(uid) if uid else None,
        'updated_at': timestamp_now(),
    }
    payload.update(extra)
    with serial_lock:
        scan_feedback[kind] = payload

def get_scan_feedback(kind):
    with serial_lock:
        return dict((scan_feedback.get(kind) or {'state': 'idle'}))

def get_enrollment_request(direction):
    normalized_direction = normalize_direction(direction)
    if not normalized_direction:
        return None
    with serial_lock:
        request_data = enrollment_requests.get(normalized_direction)
        if not request_data:
            return None
        if time.time() > request_data['expires_at']:
            if request_data.get('auto_direction'):
                enrollment_requests['IN'] = None
                enrollment_requests['OUT'] = None
            else:
                enrollment_requests[normalized_direction] = None
            return None
        if request_data.get('auto_direction'):
            enrollment_requests['IN'] = None
            enrollment_requests['OUT'] = None
        else:
            enrollment_requests[normalized_direction] = None
        return dict(request_data)

def set_enrollment_request(direction, owner_name, is_temporary=False, valid_from=None, expires_at=None):
    global inventory_card_read_request
    normalized_direction = normalize_direction(direction)
    if not normalized_direction:
        return None
    request_data = {'direction': normalized_direction, 'owner_name': (owner_name or f"{normalized_direction} card"), 'is_temporary': bool(is_temporary), 'valid_from': valid_from, 'expires_at_datetime': expires_at, 'expires_at': (time.time() + SCAN_REQUEST_TTL_SECONDS), 'expires_at_text': timestamp_now()}
    with serial_lock:
        enrollment_requests[normalized_direction] = request_data
        inventory_scan_requests[normalized_direction] = None
        inventory_card_read_request = None
        diagnostic_scan_requests[normalized_direction] = None
    set_scan_feedback(
        'cards',
        'waiting',
        f"Scan the temporary {normalized_direction} card on Arduino now." if is_temporary else f"Scan the {normalized_direction} card on Arduino now.",
        direction=normalized_direction,
        owner_name=request_data['owner_name'],
        is_temporary=bool(is_temporary),
    )
    return request_data

def set_enrollment_request_any(owner_name, is_temporary=False, valid_from=None, expires_at=None):
    global inventory_card_read_request
    request_data = {'direction': 'AUTO', 'owner_name': (owner_name or 'Access card'), 'is_temporary': bool(is_temporary), 'valid_from': valid_from, 'expires_at_datetime': expires_at, 'expires_at': (time.time() + SCAN_REQUEST_TTL_SECONDS), 'expires_at_text': timestamp_now(), 'auto_direction': True}
    with serial_lock:
        enrollment_requests['IN'] = dict(request_data)
        enrollment_requests['OUT'] = dict(request_data)
        inventory_scan_requests['IN'] = None
        inventory_scan_requests['OUT'] = None
        diagnostic_scan_requests['IN'] = None
        diagnostic_scan_requests['OUT'] = None
        inventory_card_read_request = None
    set_scan_feedback(
        'cards',
        'waiting',
        'Scan the temporary card on the correct physical reader now.' if is_temporary else 'Scan the card on the correct physical reader now.',
        owner_name=request_data['owner_name'],
        is_temporary=bool(is_temporary),
        auto_direction=True,
    )
    return request_data

def set_inventory_card_read_request():
    global inventory_card_read_request
    now = time.time()
    request_data = {'direction': 'AUTO', 'started_at': now, 'expires_at': (now + INVENTORY_CARD_SCAN_TTL_SECONDS), 'expires_at_text': timestamp_now()}
    with serial_lock:
        inventory_card_read_request = request_data
        enrollment_requests['IN'] = None
        enrollment_requests['OUT'] = None
        inventory_scan_requests['IN'] = None
        inventory_scan_requests['OUT'] = None
        diagnostic_scan_requests['IN'] = None
        diagnostic_scan_requests['OUT'] = None
    return dict(request_data)

def get_inventory_card_read_request():
    global inventory_card_read_request
    with serial_lock:
        request_data = inventory_card_read_request
        if not request_data:
            return None
        inventory_card_read_request = None
        if time.time() > request_data['expires_at']:
            return None
        return dict(request_data)

def get_inventory_scan_request(direction):
    normalized_direction = normalize_direction(direction)
    if not normalized_direction:
        return None
    expired = False
    expired_label = normalized_direction
    with serial_lock:
        request_key = normalized_direction
        request_data = inventory_scan_requests.get(normalized_direction)
        if not request_data:
            return None
        if time.time() > request_data['expires_at']:
            inventory_scan_requests[request_key] = None
            expired = True
            expired_label = (request_data.get('direction') or normalized_direction)
        else:
            inventory_scan_requests[request_key] = None
            return dict(request_data)
    if expired:
        set_scan_feedback('inventory', 'error', f"{expired_label} inventory scan expired. Arm scan again.", direction=expired_label)

def set_inventory_scan_request(direction, item_id, item_name):
    global inventory_card_read_request
    requested_direction = str((direction or '')).strip().upper()
    normalized_direction = normalize_direction(requested_direction)
    if not normalized_direction:
        return None
    request_data = {'direction': normalized_direction, 'item_id': int(item_id), 'item_name': item_name, 'expires_at': (time.time() + SCAN_REQUEST_TTL_SECONDS), 'expires_at_text': timestamp_now()}
    with serial_lock:
        inventory_scan_requests[normalized_direction] = request_data
        if normalized_direction in enrollment_requests:
            enrollment_requests[normalized_direction] = None
        inventory_card_read_request = None
        diagnostic_scan_requests[normalized_direction] = None
    set_scan_feedback('inventory', 'waiting', f"Scan the Admin-authorized {normalized_direction} card for {item_name}.", direction=normalized_direction, item_id=int(item_id), item_name=item_name)
    return request_data

def normalize_uid(uid):
    return ':'.join((part.zfill(2).upper() for part in uid.split(':')))

def normalize_optional_uid(uid):
    uid = str((uid or '')).strip()
    if uid:
        return normalize_uid(uid)

def normalize_direction(direction):
    direction = str((direction or '')).strip().upper()
    if direction not in frozenset({'IN', 'OUT'}):
        return None
    return direction

def normalize_status(status):
    return str((status or '')).strip().upper()

def normalize_action(action):
    return str((action or '')).strip().upper()

def protect_text(value):
    return privacy.encrypt(value)

def reveal_text(value):
    return privacy.decrypt(value)

def blind_text(value, namespace):
    if value is None:
        return None
    return privacy.blind_index(str(value), namespace)

def uid_hash(uid):
    return blind_text(normalize_uid(uid), 'uid')

def action_hash(action):
    return blind_text(normalize_action(action), 'action')

def inventory_event_type_hash(event_type):
    return blind_text(str((event_type or '')).strip().casefold(), 'inventory-event-type')

def status_hash(status):
    return blind_text(normalize_status(status), 'status')

def direction_hash(direction):
    normalized = normalize_direction(direction)
    if normalized:
        return blind_text(normalized, 'direction')

def name_hash(name):
    return blind_text(str((name or '')).strip().casefold(), 'inventory-name')

def sku_hash(sku):
    sku = str((sku or '')).strip()
    if sku:
        return blind_text(sku.casefold(), 'inventory-sku')

def inventory_record_hash(name, sku, item_id):
    name_key = str((name or '')).strip().casefold()
    sku_key = str((sku or '')).strip().casefold()
    return blind_text(f"{item_id}:{name_key}:{sku_key}", 'inventory-record')

def owner_hash(owner_name):
    owner_name = str((owner_name or '')).strip()
    if owner_name:
        return blind_text(owner_name.casefold(), 'card-owner')

def normalize_setting_key(key):
    return str((key or '')).strip().casefold()

def setting_key_hash(key):
    return blind_text(normalize_setting_key(key), 'system-setting-key')

def setting_value_hash(key, value):
    return blind_text(f"{normalize_setting_key(key)}:{value}", 'system-setting-value')

def audit_hash(value, namespace):
    return blind_text(value, f"audit-{namespace}")

def audit_chain_hash(previous_hash, timestamp, event_type_hash, actor_hash, details_hash):
    payload = '|'.join([(previous_hash or ''), timestamp.isoformat(timespec='microseconds'), (event_type_hash or ''), (actor_hash or ''), (details_hash or '')])
    return hmac.new(app.config['SECRET_KEY'].encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()

def serialize_audit_details(details):
    return json.dumps((details or {}), sort_keys=True, separators=(',', ':'))

def append_audit_proof_log(entry):
    proof_record = entry.timestamp.isoformat(timespec='microseconds') if entry.timestamp else {}
    try:
        with AUDIT_PROOF_LOG_PATH.open('a', encoding='utf-8') as handle:
            handle.write((json.dumps(proof_record, sort_keys=True, separators=(',', ':')) + """
"""))
    except OSError as exc:
        app.logger.warning('Could not write audit proof log: %s', exc)
    return None

def create_audit_log(event_type, details=None, actor=None):
    normalized_event = str((event_type or 'Audit event')).strip()
    request_actor = session.get('username') if has_request_context() else None
    normalized_actor = str((actor or request_actor or 'system')).strip()
    details_json = serialize_audit_details(details)
    timestamp = datetime.now()
    previous = AuditLog.query.order_by(AuditLog.id.desc()).first()
    previous_hash = previous.chain_hash if previous else None
    event_type_hash = audit_hash(normalized_event, 'event-type')
    actor_hash = audit_hash(normalized_actor, 'actor')
    details_hash = audit_hash(details_json, 'details')
    chain_hash = audit_chain_hash(previous_hash, timestamp, event_type_hash, actor_hash, details_hash)
    entry = AuditLog(timestamp=timestamp, event_type=protect_text(normalized_event), event_type_hash=event_type_hash, actor=protect_text(normalized_actor), actor_hash=actor_hash, details=protect_text(details_json), details_hash=details_hash, previous_hash=previous_hash, chain_hash=chain_hash)
    db.session.add(entry)
    db.session.commit()
    append_audit_proof_log(entry)
    return entry

def audit_log_to_dict(entry, include_proof=False):
    details = {}
    try:
        event_type = reveal_text(entry.event_type)
        actor = reveal_text(entry.actor)
        raw_details = reveal_text(entry.details) if entry.details else '{}'
    except Exception:
        event_type = 'Unreadable audit event'
        actor = 'unknown'
        raw_details = '{}'
    try:
        details = json.loads(raw_details)
    except (TypeError, ValueError):
        details = {}
    payload = {
        'id': entry.id,
        'timestamp': entry.timestamp.strftime('%Y-%m-%d %H:%M:%S') if entry.timestamp else None,
        'event': event_type,
        'actor': actor,
        'port': details.get('port'),
        'baud_rate': details.get('baud_rate'),
        'details': details,
    }
    if include_proof:
        payload.update({
            'chain_hash': entry.chain_hash,
            'previous_hash': entry.previous_hash,
            'proof': entry.chain_hash[:12] if entry.chain_hash else '',
        })
    return payload

def verify_audit_chain():
    previous_hash = None
    checked = 0
    for entry in AuditLog.query.order_by(AuditLog.id.asc()).all():
        try:
            event_type = reveal_text(entry.event_type)
            actor = reveal_text(entry.actor)
            details_json = reveal_text(entry.details) if entry.details else serialize_audit_details({})
        except Exception:
            return {'valid': False, 'checked': checked, 'failed_at_id': entry.id, 'latest_hash': previous_hash}
        expected_event_hash = audit_hash(event_type, 'event-type')
        expected_actor_hash = audit_hash(actor, 'actor')
        expected_details_hash = audit_hash(details_json, 'details')
        expected_hash = audit_chain_hash(previous_hash, entry.timestamp, expected_event_hash, expected_actor_hash, expected_details_hash)
        if entry.event_type_hash != expected_event_hash or entry.actor_hash != expected_actor_hash or entry.details_hash != expected_details_hash or entry.previous_hash != previous_hash or entry.chain_hash != expected_hash:
            return {'valid': False, 'checked': checked, 'failed_at_id': entry.id, 'latest_hash': previous_hash}
        previous_hash = entry.chain_hash
        checked += 1
    return {'valid': True, 'checked': checked, 'failed_at_id': None, 'latest_hash': previous_hash}

def verify_audit_proof_log():
    entries = AuditLog.query.order_by(AuditLog.id.asc()).all()
    if not entries:
        return {'valid': True, 'checked': 0, 'proof_records': 0, 'missing_records': 0, 'failed_at_id': None}
    if not AUDIT_PROOF_LOG_PATH.exists():
        return {'valid': False, 'checked': 0, 'proof_records': 0, 'missing_records': len(entries), 'failed_at_id': entries[0].id}
    records = {}
    proof_records = 0
    malformed_records = 0
    try:
        with AUDIT_PROOF_LOG_PATH.open('r', encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    malformed_records += 1
                continue
                audit_id = record.get('audit_id')
                if not isinstance(audit_id, int):
                    continue
                records[audit_id] = record
                proof_records += 1
    except OSError:
        return {'valid': False, 'checked': 0, 'proof_records': proof_records, 'missing_records': len(entries), 'failed_at_id': entries[0].id}
    checked = 0
    for entry in entries:
        record = records.get(entry.id)
        if not record:
            return {'valid': False, 'checked': checked, 'proof_records': proof_records, 'missing_records': (len(entries) - checked), 'malformed_records': malformed_records, 'failed_at_id': entry.id}
        expected = entry.timestamp.isoformat(timespec='microseconds') if entry.timestamp else {}
        for key, expected_value in expected.items():
            actual_value = record.get(key)
            if not str((actual_value or '')) != str((expected_value or '')):
                continue
            return {'valid': False, 'checked': checked, 'proof_records': proof_records, 'missing_records': 0, 'malformed_records': malformed_records, 'failed_at_id': entry.id}
        checked += 1
    return {'valid': malformed_records == 0, 'checked': checked, 'proof_records': proof_records, 'missing_records': 0, 'malformed_records': malformed_records, 'failed_at_id': None}

def public_audit_integrity():
    integrity = dict(verify_audit_chain())
    integrity.pop('latest_hash', None)
    integrity['proof_log'] = verify_audit_proof_log()
    return integrity

def log_audit_integrity_status():
    try:
        if AuditLog.query.count() == 0:
            return None
        chain = verify_audit_chain()
        proof = verify_audit_proof_log()
        if not chain.get('valid') or not proof.get('valid'):
            app.logger.warning('Audit integrity warning: chain_valid=%s proof_log_valid=%s failed_chain_id=%s failed_proof_id=%s', chain.get('valid'), proof.get('valid'), chain.get('failed_at_id'), proof.get('failed_at_id'))
            return None
    except Exception as exc:
        app.logger.warning('Could not verify audit integrity on startup: %s', exc)
    else:
        return None
    return None

def get_system_setting(key):
    setting = SystemSetting.query.filter_by(setting_key_hash=setting_key_hash(key)).first()
    if not setting:
        return None
    return reveal_text(setting.setting_value)

def set_system_setting(key, value):
    normalized_key = normalize_setting_key(key)
    setting = SystemSetting.query.filter_by(setting_key_hash=setting_key_hash(normalized_key)).first()
    if not setting:
        setting = SystemSetting(setting_key=protect_text(normalized_key), setting_key_hash=setting_key_hash(normalized_key))
        db.session.add(setting)
    setting.setting_value = protect_text(value)
    setting.setting_value_hash = setting_value_hash(normalized_key, value)
    db.session.commit()
    return setting

def get_bool_setting(key, default=False):
    value = get_system_setting(key)
    if value is None:
        return default
    return str(value).strip().lower() in frozenset({'1', 'on', 'true', 'yes'})

def get_dashboard_refresh_seconds():
    return clamp_int(get_system_setting('dashboard_refresh_seconds'), 1, 10, DEFAULT_DASHBOARD_REFRESH_SECONDS)

def parse_version_parts(value):
    parts = []
    for token in re.findall('\\d+', str((value or ''))):
        try:
            parts.append(int(token))
        except ValueError:
            parts.append(0)
            continue
    return tuple((parts + [0, 0, 0])[:3])

def compare_versions(left, right):
    left_parts = parse_version_parts(left)
    right_parts = parse_version_parts(right)
    return left_parts > right_parts - left_parts < right_parts

def update_manifest_url():
    return str((get_system_setting('update_manifest_url') or '')).strip()

def clean_update_manifest_url(value):
    url = str((value or '')).strip()
    if not url:
        return ''
    parsed = urlparse(url)
    if (parsed.scheme not in frozenset({'http', 'https'}) or not parsed.netloc):
        raise ValueError('Update source must be a valid http or https manifest URL.')
    if parsed.scheme != 'https' and parsed.hostname not in frozenset({'127.0.0.1', 'localhost'}):
        raise ValueError('Use https for update sources outside localhost.')
    return url

def load_cached_update_check():
    raw = get_system_setting('last_update_check')
    if not raw:
        return {}
    try:
        cached = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {}
    else:
        if isinstance(cached, dict):
            return cached
        return {}

def save_cached_update_check(payload):
    set_system_setting('last_update_check', json.dumps(payload, sort_keys=True, separators=(',', ':')))

def fetch_update_manifest(url):
    request_obj = url_request.Request(url, headers={'Accept': 'application/json', 'User-Agent': f"DockGuard/{APP_VERSION}"})
    with url_request.urlopen(request_obj, timeout=UPDATE_CHECK_TIMEOUT_SECONDS) as response:
        raw = response.read((UPDATE_MANIFEST_MAX_BYTES + 1))
    if len(raw) > UPDATE_MANIFEST_MAX_BYTES:
        raise ValueError('Update manifest is too large.')
    manifest = json.loads(raw.decode('utf-8'))
    if not isinstance(manifest, dict):
        raise ValueError('Update manifest must be a JSON object.')
    latest_version = str((manifest.get('version') or '')).strip()
    if not latest_version:
        raise ValueError('Update manifest is missing a version.')
    return {'version': latest_version, 'release_name': str((manifest.get('release_name') or '')).strip(), 'published_at': str((manifest.get('published_at') or '')).strip(), 'notes': str((manifest.get('notes') or '')).strip()[:1200], 'download_url': str((manifest.get('download_url') or '')).strip(), 'minimum_firmware': str((manifest.get('minimum_firmware') or FIRMWARE_EXPECTED_VERSION)).strip()}

def build_update_status(include_private=False):
    source_url = update_manifest_url()
    cached = load_cached_update_check()
    manifest = cached.get('manifest') if isinstance(cached.get('manifest'), dict) else {}
    latest_version = (manifest.get('version') or APP_VERSION)
    update_available = compare_versions(latest_version, APP_VERSION) > 0
    with serial_lock:
        status = dict(dashboard_state)
    payload = {
        'release_channel': 'Local installer',
        'update_source_configured': bool(source_url),
        'latest_version': latest_version,
        'update_available': update_available,
        'checked_at': (cached.get('checked_at') or ''),
        'check_status': (cached.get('status') or 'not_checked') if source_url else 'not_configured',
        'message': (cached.get('message') or 'No update check has been run yet.') if source_url else 'No update source configured.',
        'release_name': (manifest.get('release_name') or ''),
        'published_at': (manifest.get('published_at') or ''),
        'notes': (manifest.get('notes') or ''),
        'minimum_firmware': (manifest.get('minimum_firmware') or FIRMWARE_EXPECTED_VERSION),
        'firmware_expected': FIRMWARE_EXPECTED_VERSION,
        'firmware_version': status.get('firmware_version'),
        'firmware_ok': bool(status.get('firmware_ok')),
    }
    if include_private:
        payload['update_manifest_url'] = source_url
        payload['download_url'] = (manifest.get('download_url') or '')
    return payload

def run_update_check():
    source_url = clean_update_manifest_url(update_manifest_url())
    if not source_url:
        raise ValueError('Add an update manifest URL before checking for updates.')
    manifest = fetch_update_manifest(source_url)
    update_available = compare_versions(manifest.get('version'), APP_VERSION) > 0
    checked_at = timestamp_now()
    payload = {
        'checked_at': checked_at,
        'status': 'update_available' if update_available else 'up_to_date',
        'message': f"DockGuard {manifest['version']} is available." if update_available else f"DockGuard {APP_VERSION} is up to date.",
        'manifest': manifest,
    }
    save_cached_update_check(payload)
    create_audit_log('Update check completed', {'checked_at': checked_at, 'current_version': APP_VERSION, 'latest_version': manifest.get('version'), 'update_available': update_available, 'minimum_firmware': manifest.get('minimum_firmware')})
    return build_update_status(include_private=True)

def get_general_settings_payload():
    language = (get_system_setting('ui_language') or 'en')
    if language != 'en':
        language = 'en'
    return {'company_name': (get_system_setting('company_name') or 'Main Warehouse'), 'ui_language': language, 'dashboard_refresh_seconds': get_dashboard_refresh_seconds(), 'app_version': APP_VERSION, 'release_channel': 'Local installer', 'runtime_scope': 'Local desktop app', 'storage_scope': 'Encrypted local storage', 'update_source_configured': bool(update_manifest_url())}

def save_user_account(username, password=None, role='OPERATOR', is_active=True):
    normalized_username = normalize_username(username)
    if not normalized_username:
        raise ValueError('Username is required.')
    if len(normalized_username) > 80:
        raise ValueError('Username is too long.')
    lookup_hash = username_hash(normalized_username)
    user = UserAccount.query.filter_by(username_hash=lookup_hash).first()
    created = user is None
    previous_role = normalize_role(reveal_text(user.role)) if user else None
    previous_active = bool(user.is_active) if user else None
    if not user:
        if not password:
            raise ValueError('Password is required for a new user.')
        user = UserAccount(username_hash=lookup_hash)
        db.session.add(user)
    if password:
        validate_password_strength(password, normalized_username)
        user.password_hash = generate_password_hash(password)
    user.username = protect_text(normalized_username)
    user.username_hash = lookup_hash
    user.role = protect_text(normalize_role(role))
    user.role_hash = role_hash(role)
    user.is_active = bool(is_active)
    db.session.commit()
    create_audit_log('User account created' if created else 'User account updated', {'target_user_id': user.id, 'target_username': normalized_username, 'target_username_hash': lookup_hash, 'previous_role': previous_role, 'role': normalize_role(role), 'previous_active': previous_active, 'is_active': bool(is_active), 'password_changed': bool(password)})
    return user

def find_user_by_username(username):
    lookup_hash = username_hash(username)
    if not lookup_hash:
        return None
    return UserAccount.query.filter_by(username_hash=lookup_hash, is_active=True).first()

def authenticate_user(username, password):
    user = find_user_by_username(username)
    if user and check_password_hash(user.password_hash, password):
        user.last_login_at = datetime.now()
        db.session.commit()
        return user
    if active_user_count() == 0 and username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
        return {'username': ADMIN_USERNAME, 'role': 'ADMIN', 'legacy': True}

def get_maintenance_config():
    enabled = get_bool_setting('maintenance_enabled', False)
    return {'enabled': enabled, 'disable_gate': enabled, 'disable_alerts': enabled, 'reason': (get_system_setting('maintenance_reason') or ''), 'started_at': (get_system_setting('maintenance_started_at') or '')}

def send_maintenance_state_to_arduino(enabled):
    with serial_control_lock:
        ser = serial_current
    if ser:
        send_serial_command(ser, 'MAINTENANCE_ON' if enabled else 'MAINTENANCE_OFF', 'maintenance mode')
        return None

def save_maintenance_config(data):
    previous = get_maintenance_config()
    enabled = bool(data.get('enabled'))
    requested_reason = str((data.get('reason') or '')).strip()[:200]
    reason = requested_reason if enabled else ''
    now_text = timestamp_now()
    config = previous.get('started_at') if enabled else {}
    event_name = 'Maintenance mode updated'
    audit_details = {'reason': reason, 'enabled': enabled, 'started_at': config['started_at'], 'ended_at': ''}
    should_audit = True
    if enabled and not previous['enabled']:
        config['started_at'] = now_text
        audit_details['started_at'] = now_text
        event_name = 'Maintenance mode started'
    elif not enabled and previous['enabled']:
        audit_details['reason'] = (previous.get('reason') or requested_reason)
        audit_details['started_at'] = (previous.get('started_at') or '')
        audit_details['ended_at'] = now_text
        event_name = 'Maintenance mode ended'
        config['started_at'] = ''
        config['reason'] = ''
    elif enabled and previous['enabled'] and reason != previous.get('reason', ''):
        event_name = 'Maintenance mode updated'
    else:
        should_audit = False
    set_system_setting('maintenance_enabled', '1' if config['enabled'] else '0')
    set_system_setting('maintenance_disable_gate', '1' if config['enabled'] else '0')
    set_system_setting('maintenance_disable_alerts', '1' if config['enabled'] else '0')
    set_system_setting('maintenance_reason', reason)
    set_system_setting('maintenance_started_at', config['started_at'])
    if should_audit:
        create_audit_log(event_name, audit_details)
    send_maintenance_state_to_arduino(enabled)
    return config

def get_maintenance_history(limit=25):
    event_hashes = [audit_hash(event_type, 'event-type') for event_type in ('Maintenance mode started', 'Maintenance mode ended', 'Maintenance mode updated')]
    entries = AuditLog.query.filter(AuditLog.event_type_hash.in_(event_hashes)).order_by(AuditLog.id.desc()).limit((limit * 3)).all()
    history = []
    completed_starts = set()
    for entry in entries:
        item = audit_log_to_dict(entry)
        details = (item.get('details') or {})
        event = item.get('event')
        started_at = (details.get('started_at') or item.get('timestamp') or '')
        if event == 'Maintenance mode ended':
            completed_starts.add(started_at)
            item['state'] = 'Ended'
        elif event == 'Maintenance mode started':
            if started_at in completed_starts:
                continue
            item['state'] = 'Running'
        elif event == 'Maintenance mode updated':
            item['state'] = 'Updated'
        history.append(item)
        if not len(history) >= limit:
            continue
        return history
    return history

def env_bool(name, default=False):
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    return raw_value.strip().lower() in frozenset({'1', 'on', 'true', 'yes'})

def parse_email_recipients(value):
    recipients = []
    for part in re.split('[;,]', str((value or ''))):
        candidate = part.strip()
        if (not candidate or """
""" in candidate or '\r' in candidate):
            continue
        if not '@' in candidate:
            continue
        if not '.' in candidate.rsplit('@', 1)[-1]:
            continue
        recipients.append(candidate)
    return recipients

def clean_email_header(value, fallback='DockGuard notification'):
    cleaned = re.sub('[\\r\\n]+', ' ', str((value or ''))).strip()
    return cleaned[:160] or fallback

def normalize_webhook_url(value):
    webhook_url = str((value or '')).strip()
    if not webhook_url:
        return ''
    if len(webhook_url) > 2048:
        raise ValueError('Webhook URL is too long.')
    parsed = urlparse(webhook_url)
    if (parsed.scheme not in frozenset({'http', 'https'}) or not parsed.netloc):
        raise ValueError('Webhook URL must start with http:// or https://.')
    if parsed.username or parsed.password:
        raise ValueError('Webhook URL cannot include embedded credentials.')
    return webhook_url

def notification_severity_profile(severity):
    normalized = str((severity or 'info')).strip().lower()
    if normalized in frozenset({'alert', 'critical', 'error', 'high', 'security'}):
        return {'label': 'High priority', 'color': '#dc2626', 'soft_color': '#fef2f2', 'border_color': '#fecaca', 'icon': '&#9888;'}
    if normalized in frozenset({'medium', 'warning'}):
        return {'label': 'Warning', 'color': '#d97706', 'soft_color': '#fffbeb', 'border_color': '#fde68a', 'icon': '&#9888;'}
    if normalized in frozenset({'test'}):
        return {'label': 'Test notification', 'color': '#2563eb', 'soft_color': '#eff6ff', 'border_color': '#bfdbfe', 'icon': '&#9432;'}
    return {'label': 'Information', 'color': '#0891b2', 'soft_color': '#ecfeff', 'border_color': '#a5f3fc', 'icon': '&#9432;'}

def email_detail_rows(payload):
    rows = []
    for key, value in (payload or {}).items():
        if value in (None, '', [], {}):
            continue
        label = str(key).replace('_', ' ').title()
        if isinstance(value, bool):
            display_value = 'Yes' if value else 'No'
        elif isinstance(value, (int, float)):
            display_value = str(value)
        elif isinstance(value, str):
            display_value = value
        elif isinstance(value, list):
            display_value = f"{len(value)} item(s)"
        elif isinstance(value, dict):
            compact_values = [f"{nested_key}: {nested_value}" for nested_key, nested_value in value.items() if isinstance(nested_value, (str, int, float, bool))]
            display_value = (', '.join(compact_values[:4]) or 'See system dashboard')
        else:
            display_value = str(value)
        rows.append((label, display_value))
        if not len(rows) >= 8:
            continue
        return rows
    return rows

def notification_plain_text(event):
    detail_lines = [f"- {label}: {value}" for label, value in email_detail_rows((event.get('payload') or {}))]
    return """
""".join([event['title'], '', event['message'], '', f"Severity: {event['severity']}", f"Time: {event['timestamp']}", '', 'Details:', *(detail_lines or ['- No additional details']), '', 'Open the DockGuard dashboard for the full audit trail and live status.'])

def notification_html(event):
    profile = notification_severity_profile(event.get('severity'))
    company_name = html.escape((get_system_setting('company_name') or 'Main Warehouse'))
    title = html.escape((event.get('title') or 'DockGuard notification'))
    message = html.escape((event.get('message') or 'A system notification was triggered.'))
    timestamp = html.escape((event.get('timestamp') or timestamp_now()))
    severity_label = html.escape(profile['label'])
    detail_rows = email_detail_rows((event.get('payload') or {}))
    details_html = (''.join((f"<tr><td style=\"padding:10px 12px;border-bottom:1px solid #e5e7eb;color:#64748b;font-size:12px;font-weight:700;text-transform:uppercase;\">{html.escape(label)}</td><td style=\"padding:10px 12px;border-bottom:1px solid #e5e7eb;color:#0f172a;font-size:14px;font-weight:700;\">{html.escape(str(value))}</td></tr>" for label, value in detail_rows)) or '<tr><td colspan="2" style="padding:14px 12px;color:#64748b;font-size:14px;">No additional details were attached to this notification.</td></tr>')
    return f"<!doctype html>\n<html>\n<body style=\"margin:0;padding:0;background:#f1f5f9;font-family:Arial,Helvetica,sans-serif;color:#0f172a;\">\n  <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"background:#f1f5f9;padding:22px 12px;\">\n    <tr>\n      <td align=\"center\">\n        <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"max-width:640px;background:#ffffff;border:1px solid #dbe3ef;border-radius:18px;overflow:hidden;box-shadow:0 18px 42px rgba(15,23,42,0.12);\">\n          <tr>\n            <td style=\"background:#0f172a;padding:22px 24px;color:#ffffff;\">\n              <div style=\"font-size:12px;letter-spacing:0.12em;text-transform:uppercase;color:#93c5fd;font-weight:800;\">{company_name}</div>\n              <div style=\"font-size:24px;line-height:1.25;font-weight:900;margin-top:6px;\">DockGuard Alert</div>\n            </td>\n          </tr>\n          <tr>\n            <td style=\"padding:24px;\">\n              <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border:1px solid {profile['border_color']};background:{profile['soft_color']};border-radius:14px;\">\n                <tr>\n                  <td style=\"padding:18px 18px 16px 18px;\">\n                    <div style=\"display:inline-block;background:{profile['color']};color:#ffffff;border-radius:999px;padding:6px 11px;font-size:12px;font-weight:900;text-transform:uppercase;letter-spacing:0.04em;\">{severity_label}</div>\n                    <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-top:16px;\">\n                      <tr>\n                        <td width=\"58\" valign=\"top\">\n                          <div style=\"width:46px;height:46px;border-radius:14px;background:#ffffff;border:1px solid {profile['border_color']};color:{profile['color']};font-size:28px;line-height:46px;text-align:center;font-weight:900;\">{profile['icon']}</div>\n                        </td>\n                        <td valign=\"top\">\n                          <div style=\"font-size:20px;line-height:1.25;font-weight:900;color:#0f172a;\">{title}</div>\n                          <div style=\"font-size:15px;line-height:1.6;color:#334155;margin-top:8px;\">{message}</div>\n                        </td>\n                      </tr>\n                    </table>\n                  </td>\n                </tr>\n              </table>\n              <div style=\"font-size:13px;line-height:1.5;color:#64748b;margin:18px 0 10px 0;\">Triggered at <strong style=\"color:#0f172a;\">{timestamp}</strong>. Open the dashboard for the full audit trail, card details, and live gate status.</div>\n              <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border:1px solid #e5e7eb;border-radius:12px;overflow:hidden;margin-top:12px;\">\n                <tr>\n                  <td colspan=\"2\" style=\"background:#f8fafc;padding:12px;color:#0f172a;font-size:14px;font-weight:900;\">Event details</td>\n                </tr>\n                {details_html}\n              </table>\n            </td>\n          </tr>\n          <tr>\n            <td style=\"background:#f8fafc;border-top:1px solid #e5e7eb;padding:16px 24px;color:#64748b;font-size:12px;line-height:1.5;\">\n              This message was generated automatically by DockGuard. Do not reply to this email.\n            </td>\n          </tr>\n        </table>\n      </td>\n    </tr>\n  </table>\n</body>\n</html>"

def get_smtp_config(public=False):
    use_ssl = get_bool_setting('smtp_use_ssl', env_bool('SMTP_USE_SSL', False))
    fallback_port = 465 if use_ssl else 587
    username = (get_system_setting('smtp_username') or os.environ.get('SMTP_USERNAME', '')).strip()
    password = get_system_setting('smtp_password')
    if password is None:
        password = os.environ.get('SMTP_PASSWORD', '')
    from_address = (get_system_setting('smtp_from') or os.environ.get('SMTP_FROM', username)).strip()
    config = {'host': (get_system_setting('smtp_host') or os.environ.get('SMTP_HOST', '')).strip(), 'port': clamp_int((get_system_setting('smtp_port') or os.environ.get('SMTP_PORT')), 1, 65535, fallback_port), 'username': username, 'password': password, 'from_address': from_address, 'use_tls': get_bool_setting('smtp_use_tls', env_bool('SMTP_USE_TLS', (not use_ssl))), 'use_ssl': use_ssl, 'timeout_seconds': clamp_int((get_system_setting('smtp_timeout_seconds') or os.environ.get('SMTP_TIMEOUT_SECONDS')), 2, 60, 10)}
    config['auth_configured'] = bool((username and password))
    config['configured'] = bool((config['host'] and config['port'] and from_address))
    if public:
        return {'configured': config['configured'], 'host': config['host'], 'port': config['port'], 'from_address': config['from_address'], 'use_tls': config['use_tls'], 'use_ssl': config['use_ssl'], 'auth_configured': config['auth_configured']}
    return config

def get_notification_config(public=False):
    enabled = get_bool_setting('notifications_enabled', False)
    webhook_url = (get_system_setting('notification_webhook_url') or '')
    email_to = (get_system_setting('notification_email_to') or '')
    smtp_config = get_smtp_config(public=True)
    config = {'enabled': enabled, 'webhook_enabled': bool(webhook_url), 'email_enabled': bool(email_to), 'smtp_configured': smtp_config['configured'], 'smtp': smtp_config, 'rules': get_notification_rules()}
    if not public:
        config['webhook_url'] = webhook_url
        config['email_to'] = email_to
    return config

def get_int_setting(key, default, minimum=None, maximum=None):
    value = get_system_setting(key)
    number = clamp_int(value, (minimum or -2147483648), (maximum or 2147483647), default)
    return number

def notification_rule_last_key(rule_key):
    safe_key = re.sub('[^a-z0-9_]+', '_', str((rule_key or '')).lower())
    return f"notification_rule_last_{safe_key}"

def notification_rule_retry_key(rule_key):
    safe_key = re.sub('[^a-z0-9_]+', '_', str((rule_key or '')).lower())
    return f"notification_rule_retry_after_{safe_key}"

def reset_notification_rule_timers():
    for rule_key in NOTIFICATION_EVENT_RULE_KEYS:
        set_system_setting(notification_rule_last_key(rule_key), '0')
        set_system_setting(notification_rule_retry_key(rule_key), '0')

def get_notification_rules():
    return {'wrong_scans': get_bool_setting('notification_rule_wrong_scans', DEFAULT_NOTIFICATION_RULES['wrong_scans']), 'connection_lost': get_bool_setting('notification_rule_connection_lost', DEFAULT_NOTIFICATION_RULES['connection_lost']), 'temporary_card_expiry': get_bool_setting('notification_rule_temporary_card_expiry', DEFAULT_NOTIFICATION_RULES['temporary_card_expiry']), 'temporary_card_expiry_hours': get_int_setting('notification_rule_temporary_card_expiry_hours', DEFAULT_NOTIFICATION_RULES['temporary_card_expiry_hours'], 1, 720), 'in_transit_overdue': get_bool_setting('notification_rule_in_transit_overdue', DEFAULT_NOTIFICATION_RULES['in_transit_overdue']), 'in_transit_overdue_hours': get_int_setting('notification_rule_in_transit_overdue_hours', DEFAULT_NOTIFICATION_RULES['in_transit_overdue_hours'], 1, 2160), 'cooldown_minutes': get_int_setting('notification_rule_cooldown_minutes', DEFAULT_NOTIFICATION_RULES['cooldown_minutes'], 1, 1440)}

def save_notification_rules(data):
    rules = data or {}
    current = get_notification_rules()
    normalized = {'wrong_scans': bool(rules.get('wrong_scans', current['wrong_scans'])), 'connection_lost': bool(rules.get('connection_lost', current['connection_lost'])), 'temporary_card_expiry': bool(rules.get('temporary_card_expiry', current['temporary_card_expiry'])), 'temporary_card_expiry_hours': clamp_int(rules.get('temporary_card_expiry_hours'), 1, 720, current['temporary_card_expiry_hours']), 'in_transit_overdue': bool(rules.get('in_transit_overdue', current['in_transit_overdue'])), 'in_transit_overdue_hours': clamp_int(rules.get('in_transit_overdue_hours'), 1, 2160, current['in_transit_overdue_hours']), 'cooldown_minutes': clamp_int(rules.get('cooldown_minutes'), 1, 1440, current['cooldown_minutes'])}
    set_system_setting('notification_rule_wrong_scans', '1' if normalized['wrong_scans'] else '0')
    set_system_setting('notification_rule_connection_lost', '1' if normalized['connection_lost'] else '0')
    set_system_setting('notification_rule_temporary_card_expiry', '1' if normalized['temporary_card_expiry'] else '0')
    set_system_setting('notification_rule_temporary_card_expiry_hours', str(normalized['temporary_card_expiry_hours']))
    set_system_setting('notification_rule_in_transit_overdue', '1' if normalized['in_transit_overdue'] else '0')
    set_system_setting('notification_rule_in_transit_overdue_hours', str(normalized['in_transit_overdue_hours']))
    set_system_setting('notification_rule_cooldown_minutes', str(normalized['cooldown_minutes']))
    return normalized

def save_notification_config(data):
    webhook_url = normalize_webhook_url(data.get('webhook_url'))
    email_to = str((data.get('email_to') or '')).strip()
    rules = save_notification_rules((data.get('rules') or {}))
    config = {'enabled': bool(data.get('enabled')), 'webhook_url': webhook_url, 'email_to': email_to, 'rules': rules}
    set_system_setting('notifications_enabled', '1' if config['enabled'] else '0')
    set_system_setting('notification_webhook_url', webhook_url)
    set_system_setting('notification_email_to', email_to)
    reset_notification_rule_timers()
    create_audit_log('Notification settings updated', {'enabled': config['enabled'], 'webhook_configured': bool(webhook_url), 'email_configured': bool(email_to), 'smtp_configured': get_smtp_config(public=True)['configured'], 'rules': rules, 'notification_timers_reset': True})
    return get_notification_config(public=False)

def truthy_form_value(value):
    return str((value or '')).strip().lower() in frozenset({'1', 'on', 'true', 'yes'})

def save_smtp_settings(data):
    host = str((data.get('smtp_host') or '')).strip()
    port = clamp_int(data.get('smtp_port'), 1, 65535, 587)
    username = str((data.get('smtp_username') or '')).strip()
    password = str((data.get('smtp_password') or ''))
    from_address = str((data.get('smtp_from') or username)).strip()
    use_ssl = truthy_form_value(data.get('smtp_use_ssl'))
    use_tls = truthy_form_value(data.get('smtp_use_tls')) if not use_ssl else False
    timeout_seconds = clamp_int(data.get('smtp_timeout_seconds'), 2, 60, 10)
    set_system_setting('smtp_host', host)
    set_system_setting('smtp_port', str(port))
    set_system_setting('smtp_username', username)
    if password:
        set_system_setting('smtp_password', password)
    set_system_setting('smtp_from', from_address)
    set_system_setting('smtp_use_tls', '1' if use_tls else '0')
    set_system_setting('smtp_use_ssl', '1' if use_ssl else '0')
    set_system_setting('smtp_timeout_seconds', str(timeout_seconds))
    return get_smtp_config(public=True)

def send_webhook_notification(event, webhook_url):
    if webhook_url:
        try:
            body = json.dumps(event).encode('utf-8')
            req = url_request.Request(webhook_url, data=body, headers={'Content-Type': 'application/json'}, method='POST')
            with url_request.urlopen(req, timeout=4) as response:
                return {'sent': True, 'channel': 'webhook', 'status': response.status}
                return {'sent': False, 'channel': 'webhook', 'reason': 'Webhook URL is not configured'}
        except (OSError, URLError, ValueError) as exc:
            app.logger.warning('Notification webhook failed: %s', exc)
            add_serial_line(f"Notification webhook failed: {exc}", 'error')
            return {'sent': False, 'channel': 'webhook', 'reason': str(exc)}

def send_email_notification(event, email_to):
    recipients = parse_email_recipients(email_to)
    if not recipients:
        return {'sent': False, 'channel': 'email', 'reason': 'Email target is not valid'}
    smtp_config = get_smtp_config(public=False)
    if not smtp_config['configured']:
        return {'sent': False, 'channel': 'email', 'reason': 'SMTP mail service is not configured in .env'}
    email = EmailMessage()
    email['Subject'] = clean_email_header(f"[DockGuard] {event['title']}")
    email['From'] = smtp_config['from_address']
    email['To'] = ', '.join(recipients)
    email.set_content(notification_plain_text(event))
    email.add_alternative(notification_html(event), subtype='html')
    try:
        smtp_client = smtplib.SMTP_SSL(smtp_config['host'], smtp_config['port'], timeout=smtp_config['timeout_seconds']) if smtp_config['use_ssl'] else smtplib.SMTP(smtp_config['host'], smtp_config['port'], timeout=smtp_config['timeout_seconds'])
        with smtp_client as server:
            if smtp_config['use_tls'] and not smtp_config['use_ssl']:
                server.starttls()
            if smtp_config['auth_configured']:
                server.login(smtp_config['username'], smtp_config['password'])
            server.send_message(email)
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        app.logger.warning('Notification email failed: %s', exc)
        add_serial_line(f"Notification email failed: {exc}", 'error')
        return {'sent': False, 'channel': 'email', 'reason': str(exc)}
    return {'sent': True, 'channel': 'email', 'recipients': len(recipients)}

def send_notification_event(title, message, severity='info', payload=None):
    config = get_notification_config(public=False)
    event = {'title': title, 'message': message, 'severity': severity, 'timestamp': timestamp_now(), 'payload': (payload or {})}
    create_audit_log('Notification event', {'title': title, 'severity': severity, 'enabled': config['enabled'], 'webhook_configured': bool(config.get('webhook_url')), 'email_configured': bool(config.get('email_to')), 'smtp_configured': get_smtp_config(public=True)['configured']})
    if not config['enabled']:
        return {'sent': False, 'reason': 'Notifications disabled'}
    results = []
    webhook_url = config.get('webhook_url')
    email_to = config.get('email_to')
    if webhook_url:
        results.append(send_webhook_notification(event, webhook_url))
    if email_to:
        results.append(send_email_notification(event, email_to))
    if not results:
        add_serial_line(f"Notification: {title} - {message}", 'system')
        return {'sent': True, 'channel': 'local', 'channels': ['local'], 'results': []}
    sent_results = [result for result in results if result.get('sent')]
    failed_results = [result for result in results if not (result.get('sent'))]
    if sent_results:
        channels = [result['channel'] for result in sent_results]
        if failed_results:
            failed_text = '; '.join((f"{result.get('channel', 'channel')}: {result.get('reason', 'failed')}" for result in failed_results))
            add_serial_line(f"Notification partially sent through {', '.join(channels)}. {failed_text}", 'system')
        else:
            add_serial_line(f"Notification sent through {', '.join(channels)}: {title}", 'system')
        return {'sent': True, 'channel': ', '.join(channels), 'channels': channels, 'results': results}
    reason = ('; '.join((f"{result.get('channel', 'channel')}: {result.get('reason', 'failed')}" for result in failed_results)) or 'No notification channel succeeded')
    return {'sent': False, 'reason': reason, 'results': results}

def send_rule_notification(rule_key, title, message, severity='info', payload=None):
    rules = get_notification_rules()
    if not rules.get(rule_key):
        return {'sent': False, 'reason': 'Notification rule disabled'}
    if not get_bool_setting('notifications_enabled', False):
        return {'sent': False, 'reason': 'Notifications disabled'}
    last_key = notification_rule_last_key(rule_key)
    retry_key = notification_rule_retry_key(rule_key)
    now = time.time()
    cooldown_seconds = max(60, (int((rules.get('cooldown_minutes') or 30)) * 60))
    last_sent = get_system_setting(last_key)
    try:
        last_sent_at = float((last_sent or 0))
    except (TypeError, ValueError):
        last_sent_at = 0
    if (now - last_sent_at) < cooldown_seconds:
        return {'sent': False, 'reason': 'Notification rule cooldown active', 'retry_after_seconds': int((cooldown_seconds - (now - last_sent_at)))}
    retry_after = get_system_setting(retry_key)
    try:
        retry_after_at = float((retry_after or 0))
    except (TypeError, ValueError):
        retry_after_at = 0
    if now < retry_after_at:
        return {'sent': False, 'reason': 'Notification delivery retry pause active', 'retry_after_seconds': int((retry_after_at - now))}
    result = send_notification_event(title, message, severity=severity, payload={'rule': rule_key, **(payload or {})})
    if result.get('sent'):
        set_system_setting(last_key, str(now))
        set_system_setting(retry_key, '0')
        return result
    set_system_setting(retry_key, str((now + NOTIFICATION_FAILURE_RETRY_SECONDS)))
    return result

def evaluate_scheduled_notification_rules():
    rules = get_notification_rules()
    now = datetime.now()
    results = []
    if rules.get('temporary_card_expiry'):
        expiry_window = (now + timedelta(hours=rules['temporary_card_expiry_hours']))
        expiring = []
        for card in RFIDTag.query.filter(RFIDTag.is_active.is_(True), RFIDTag.expires_at.isnot(None), RFIDTag.expires_at <= expiry_window, RFIDTag.expires_at >= now).all():
            card_data = card_to_dict(card)
            expiring.append(card_data)
            continue
        if expiring:
            names = ', '.join(((card.get('owner_name') or card.get('uid') or 'Temporary card') for card in expiring[:5]))
            results.append(send_rule_notification('temporary_card_expiry', 'Temporary RFID card expiring', f"{len(expiring)} temporary card(s) expire within {rules['temporary_card_expiry_hours']} hour(s): {names}.", severity='warning', payload={'count': len(expiring), 'cards': expiring[:10]}))
    if rules.get('in_transit_overdue'):
        cutoff = (now - timedelta(hours=rules['in_transit_overdue_hours']))
        overdue_items = []
        for item in InventoryItem.query.all():
            if reveal_status(item.status) != 'IN_TRANSIT':
                continue
            if not item.last_updated:
                continue
            if not item.last_updated <= cutoff:
                continue
            overdue_items.append(inventory_item_to_dict(item))
            continue
        if overdue_items:
            names = ', '.join(((item.get('name') or 'Inventory item') for item in overdue_items[:5]))
            results.append(send_rule_notification('in_transit_overdue', 'Inventory in transit too long', f"{len(overdue_items)} item(s) have been in transit longer than {rules['in_transit_overdue_hours']} hour(s): {names}.", severity='warning', payload={'count': len(overdue_items), 'items': overdue_items[:10]}))
    return {'rules': rules, 'checks': results}

def shipment_hash(reference):
    reference = str((reference or '')).strip()
    if reference:
        return blind_text(reference.casefold(), 'shipment-reference')

def shipment_to_dict(shipment):
    items = InventoryItem.query.filter_by(shipment_id=shipment.id).all()
    return {
        'id': shipment.id,
        'reference': reveal_text(shipment.reference),
        'destination': reveal_text(shipment.destination) if shipment.destination else '',
        'carrier': reveal_text(shipment.carrier) if shipment.carrier else '',
        'notes': reveal_text(shipment.notes) if shipment.notes else '',
        'status': (reveal_status(shipment.status) or 'PLANNED'),
        'item_ids': [item.id for item in items],
        'item_count': len(items),
        'created_by': reveal_text(shipment.created_by) if getattr(shipment, 'created_by', None) else '--',
        'updated_by': reveal_text(shipment.updated_by) if getattr(shipment, 'updated_by', None) else '--',
        'created_at': shipment.created_at.strftime('%Y-%m-%d %H:%M:%S') if shipment.created_at else None,
        'updated_at': shipment.updated_at.strftime('%Y-%m-%d %H:%M:%S') if shipment.updated_at else None,
    }

def save_shipment(data):
    shipment_id = (data.get('id') or data.get('shipment_id'))
    reference = str((data.get('reference') or '')).strip()
    destination = str((data.get('destination') or '')).strip()
    carrier = str((data.get('carrier') or '')).strip()
    notes = str((data.get('notes') or '')).strip()
    status = normalize_status((data.get('status') or 'PLANNED'))
    item_ids = [int(item_id) for item_id in (data.get('item_ids') or []) if str(item_id).isdigit()]
    if not reference:
        raise ValueError('Shipment reference is required.')
    lookup_hash = shipment_hash(reference)
    existing = Shipment.query.filter_by(reference_hash=lookup_hash).first()
    shipment = db.session.get(Shipment, shipment_id) if shipment_id else existing
    if existing and shipment and existing.id != shipment.id:
        raise ValueError('Another shipment already uses this reference.')
    created = False
    actor = current_actor_name()
    if not shipment:
        shipment = Shipment()
        db.session.add(shipment)
        shipment.created_by = protect_text(actor)
        shipment.created_by_hash = username_hash(actor)
        created = True
    elif not getattr(shipment, 'created_by', None):
        shipment.created_by = protect_text('Unknown')
        shipment.created_by_hash = username_hash('Unknown')
    shipment.reference = protect_text(reference)
    shipment.reference_hash = lookup_hash
    shipment.destination = protect_text(destination) if destination else None
    shipment.carrier = protect_text(carrier) if carrier else None
    shipment.notes = protect_text(notes) if notes else None
    shipment.status = protect_text(status)
    shipment.status_hash = status_hash(status)
    shipment.updated_by = protect_text(actor)
    shipment.updated_by_hash = username_hash(actor)
    shipment.updated_at = datetime.now()
    db.session.flush()
    previous_item_ids = {item.id for item in InventoryItem.query.filter_by(shipment_id=shipment.id).all()}
    for item in InventoryItem.query.filter_by(shipment_id=shipment.id).all():
        if not item.id not in item_ids:
            continue
        item.shipment_id = None
    assigned_item_ids = set()
    for item_id in item_ids:
        item = db.session.get(InventoryItem, item_id)
        if not item:
            continue
        item.shipment_id = shipment.id
        assigned_item_ids.add(item.id)
    db.session.commit()
    new_item_ids = assigned_item_ids
    for item_id in sorted((new_item_ids - previous_item_ids)):
        create_inventory_event(
            item_id,
            'Shipment assigned',
            {
                'shipment_id': shipment.id,
                'shipment_reference': reference,
                'shipment_status': status,
                'shipment_created_by': actor if created else shipment_to_dict(shipment).get('created_by'),
            },
            actor=actor,
        )
    for item_id in sorted((previous_item_ids - new_item_ids)):
        create_inventory_event(item_id, 'Shipment removed', {'shipment_id': shipment.id, 'shipment_reference': reference}, actor=actor)
    create_audit_log(
        'Shipment saved',
        {
            'shipment_id': shipment.id,
            'reference_hash': lookup_hash,
            'reference': reference,
            'item_count': len(item_ids),
            'status': status,
            'created': created,
            'created_by': actor if created else shipment_to_dict(shipment).get('created_by'),
            'updated_by': actor,
        },
    )
    return shipment_to_dict(shipment)

def card_expiry_warnings(days=7):
    now = datetime.now()
    end = (now + timedelta(days=days))
    warnings = []
    for card in RFIDTag.query.filter(RFIDTag.expires_at.isnot(None)).all():
        if not card.expires_at:
            continue
        if now <= card.expires_at:
            if not card.expires_at <= end:
                continue
        else:
            continue
        warnings.append({**card_to_dict(card), 'days_remaining': max(0, (card.expires_at - now).days)})
    return sorted(warnings, key=(lambda card: (card.get('expires_at') or '')))

def selected_settings_for_backup():
    keys = ['company_name', SETUP_SETTING_KEY, 'arduino_serial_port', 'arduino_baud_rate', 'denied_alert_threshold', 'denied_alert_window_seconds', 'denied_alert_cooldown_seconds', 'denied_alert_duration_seconds', 'maintenance_enabled', 'maintenance_disable_gate', 'maintenance_disable_alerts', 'maintenance_reason', 'notifications_enabled', 'notification_webhook_url', 'notification_email_to', 'notification_rule_wrong_scans', 'notification_rule_connection_lost', 'notification_rule_temporary_card_expiry', 'notification_rule_temporary_card_expiry_hours', 'notification_rule_in_transit_overdue', 'notification_rule_in_transit_overdue_hours', 'notification_rule_cooldown_minutes', 'smtp_host', 'smtp_port', 'smtp_username', 'smtp_password', 'smtp_from', 'smtp_use_tls', 'smtp_use_ssl', 'smtp_timeout_seconds', 'update_manifest_url', 'commissioning_checklist_dismissed']
    return {key: get_system_setting(key) for key in keys if get_system_setting(key) is not None}

def backup_payload():
    audit_snapshot = [
        {
            'id': entry.id,
            'timestamp': entry.timestamp.isoformat(timespec='seconds') if entry.timestamp else None,
            'event_type_hash': entry.event_type_hash,
            'actor_hash': entry.actor_hash,
            'details_hash': entry.details_hash,
            'previous_hash': entry.previous_hash,
            'chain_hash': entry.chain_hash,
        }
        for entry in AuditLog.query.order_by(AuditLog.id.asc()).all()
    ]
    return {'format': 'rfid-gate-backup', 'version': 1, 'exported_at': datetime.now().isoformat(timespec='seconds'), 'settings': selected_settings_for_backup(), 'users': [{**user_to_dict(user), 'password_hash': user.password_hash} for user in UserAccount.query.order_by(UserAccount.id.asc()).all()], 'cards': [card_to_dict(card) for card in RFIDTag.query.order_by(RFIDTag.id.asc()).all()], 'inventory': [inventory_item_to_dict(item) for item in InventoryItem.query.order_by(InventoryItem.id.asc()).all()], 'shipments': [shipment_to_dict(shipment) for shipment in Shipment.query.order_by(Shipment.id.asc()).all()], 'audit_snapshot': audit_snapshot}

def encrypted_backup_document():
    payload = backup_payload()
    encrypted_payload = privacy.encrypt(json.dumps(payload, sort_keys=True, separators=(',', ':')))
    return {'format': 'rfid-gate-encrypted-backup', 'version': 1, 'created_at': payload['exported_at'], 'encrypted_payload': encrypted_payload}

def restore_backup_document(document):
    encrypted_payload = document.get('encrypted_payload') if isinstance(document, dict) else None
    if not encrypted_payload:
        raise ValueError('Backup file does not contain an encrypted payload.')
    payload = json.loads(privacy.decrypt(encrypted_payload))
    if payload.get('format') != 'rfid-gate-backup':
        raise ValueError('This backup file is not a DockGuard backup.')
    for key, value in (payload.get('settings') or {}).items():
        set_system_setting(key, value)
    for user_data in (payload.get('users') or []):
        username = user_data.get('username')
        if not username:
            continue
        lookup_hash = username_hash(username)
        user = (UserAccount.query.filter_by(username_hash=lookup_hash).first() or UserAccount(username_hash=lookup_hash))
        db.session.add(user)
        user.username = protect_text(username)
        user.username_hash = lookup_hash
        user.password_hash = (user_data.get('password_hash') or generate_password_hash(secrets.token_urlsafe(18)))
        user.role = protect_text(normalize_role(user_data.get('role')))
        user.role_hash = role_hash(user_data.get('role'))
        user.is_active = bool(user_data.get('is_active', True))
    db.session.commit()
    for card in (payload.get('cards') or []):
        valid_from = datetime.fromisoformat(card['valid_from']) if card.get('valid_from') else None
        expires_at = datetime.fromisoformat(card['expires_at']) if card.get('expires_at') else None
        save_authorized_card(card.get('uid'), card.get('direction'), card.get('owner_name'), is_temporary=bool(card.get('is_temporary')), valid_from=valid_from, expires_at=expires_at)
    shipment_by_reference = {}
    for shipment in (payload.get('shipments') or []):
        restored = save_shipment({**shipment, 'id': None, 'shipment_id': None, 'item_ids': []})
        shipment_by_reference[restored['reference']] = restored
    for item_data in (payload.get('inventory') or []):
        sku_key = sku_hash(item_data.get('sku'))
        existing = InventoryItem.query.filter_by(sku_hash=sku_key).first() if sku_key else None
        clean_item_data = dict(item_data)
        clean_item_data.pop('id', None)
        if existing:
            clean_item_data['item_id'] = existing.id
        restored_item = register_inventory_item(clean_item_data)
        if not clean_item_data.get('shipment_reference'):
            continue
        shipment = Shipment.query.filter_by(reference_hash=shipment_hash(clean_item_data['shipment_reference'])).first()
        item = db.session.get(InventoryItem, restored_item['id'])
        if not shipment:
            continue
        if not item:
            continue
        item.shipment_id = shipment.id
    db.session.commit()
    load_saved_serial_config()
    load_saved_alert_config()
    create_audit_log('Encrypted backup restored', {'users': len((payload.get('users') or [])), 'cards': len((payload.get('cards') or [])), 'inventory': len((payload.get('inventory') or [])), 'shipments': len((payload.get('shipments') or []))})
    return payload

def health_dashboard_payload():
    notification_rule_status = evaluate_scheduled_notification_rules()
    with serial_lock:
        status = dict(dashboard_state)
        serial_line_count = len(serial_lines)
    uptime_seconds = int((datetime.now() - APP_STARTED_AT).total_seconds())
    return {'started_at': APP_STARTED_AT.strftime('%Y-%m-%d %H:%M:%S'), 'uptime_seconds': uptime_seconds, 'uptime_label': str(timedelta(seconds=uptime_seconds)), 'connection': status.get('connection'), 'serial_enabled': status.get('serial_enabled'), 'port': status.get('port'), 'baud_rate': status.get('baud_rate'), 'firmware_version': status.get('firmware_version'), 'firmware_expected': FIRMWARE_EXPECTED_VERSION, 'firmware_ok': bool(status.get('firmware_ok')), 'firmware_checked_at': status.get('firmware_checked_at'), 'reader_versions': status.get('reader_versions') or {'IN': None, 'OUT': None}, 'last_event': status.get('last_event'), 'serial_line_count': serial_line_count, 'total_cards': RFIDTag.query.count(), 'active_cards': RFIDTag.query.filter_by(is_active=True).count(), 'inventory_items': InventoryItem.query.count(), 'shipments': Shipment.query.count(), 'alerts_24h': SecurityAlert.query.filter(SecurityAlert.timestamp >= (datetime.now() - timedelta(hours=24))).count(), 'expiring_cards': card_expiry_warnings(), 'maintenance': get_maintenance_config(), 'notifications': get_notification_config(public=True), 'notification_rule_status': notification_rule_status, 'audit_integrity': public_audit_integrity()}

def get_public_system_config():
    with serial_lock:
        status = dict(dashboard_state)
    return {'company_name': (get_system_setting('company_name') or 'Main Warehouse'), 'setup_completed': is_setup_complete(), 'maintenance': get_maintenance_config(), 'notifications': get_notification_config(public=True), 'firmware': {'expected_version': FIRMWARE_EXPECTED_VERSION, 'version': status.get('firmware_version'), 'ok': bool(status.get('firmware_ok')), 'checked_at': status.get('firmware_checked_at')}}

def get_connection_history():
    event_hashes = [audit_hash(event_type, 'event-type') for event_type in CONNECTION_AUDIT_EVENTS]
    entries = AuditLog.query.filter(AuditLog.event_type_hash.in_(event_hashes)).order_by(AuditLog.id.desc()).limit(CONNECTION_HISTORY_LIMIT).all()
    return [audit_log_to_dict(entry) for entry in entries]

def get_alert_settings_history():
    event_hashes = [audit_hash(event_type, 'event-type') for event_type in ALERT_SETTINGS_AUDIT_EVENTS]
    entries = AuditLog.query.filter(AuditLog.event_type_hash.in_(event_hashes)).order_by(AuditLog.id.desc()).limit(ALERT_SETTINGS_HISTORY_LIMIT).all()
    return [audit_log_to_dict(entry) for entry in entries]

def get_user_activity(limit=USER_ACTIVITY_LIMIT):
    known_users = {user.username_hash: reveal_text(user.username) for user in UserAccount.query.all()}
    event_hashes = [audit_hash(event_type, 'event-type') for event_type in USER_ACTIVITY_AUDIT_EVENTS]
    entries = AuditLog.query.filter(AuditLog.event_type_hash.in_(event_hashes)).order_by(AuditLog.id.desc()).limit(limit).all()
    activity = []
    for entry in entries:
        item = audit_log_to_dict(entry)
        details = (item.get('details') or {})
        target_hash = details.get('target_username_hash')
        actor_hash_value = details.get('username_hash')
        if target_hash and not details.get('target_username'):
            details['target_username'] = known_users.get(target_hash, 'Removed user')
        if actor_hash_value and not details.get('username'):
            details['username'] = known_users.get(actor_hash_value, (item.get('actor') or 'Unknown user'))
        item['details'] = details
        activity.append(item)
    return activity

def get_dismissed_security_alert_ids():
    event_hash = audit_hash('Security alert dismissed', 'event-type')
    dismissed_ids = set()
    entries = AuditLog.query.filter_by(event_type_hash=event_hash).order_by(AuditLog.id.desc()).all()
    for entry in entries:
        details = (audit_log_to_dict(entry).get('details') or {})
        try:
            dismissed_ids.add(int(details.get('alert_id')))
        except (TypeError, ValueError):
            continue
    return dismissed_ids

def record_connection_history(config, event):
    details = {'port': normalize_serial_port(config.get('port'), DEFAULT_SERIAL_CONFIG['port']), 'baud_rate': normalize_baud_rate(config.get('baud_rate'), DEFAULT_BAUD_RATE)}
    entry = create_audit_log(event, details=details)
    return audit_log_to_dict(entry)

def record_serial_connection_event(flask_app, config, event):
    try:
        with flask_app.app_context():
            record_connection_history(config, event)
    except Exception as exc:
        flask_app.logger.warning('Could not record serial connection history: %s', exc)
    return None

def load_saved_alert_config():
    saved = {}
    key_map = {'threshold': 'denied_alert_threshold', 'window_seconds': 'denied_alert_window_seconds', 'cooldown_seconds': 'denied_alert_cooldown_seconds', 'duration_seconds': 'denied_alert_duration_seconds'}
    for config_key, setting_key in key_map.items():
        value = get_system_setting(setting_key)
        if value is None:
            continue
        saved[config_key] = value
    if saved:
        update_denied_alert_config(saved)
        return None

def save_alert_config(config):
    normalized = update_denied_alert_config(config)
    set_system_setting('denied_alert_threshold', normalized['threshold'])
    set_system_setting('denied_alert_window_seconds', normalized['window_seconds'])
    set_system_setting('denied_alert_cooldown_seconds', normalized['cooldown_seconds'])
    set_system_setting('denied_alert_duration_seconds', normalized['duration_seconds'])
    return normalized

def record_alert_settings_change(previous_config, saved_config, source='Manual update'):
    changed_fields = [key for key in ('threshold', 'window_seconds', 'cooldown_seconds', 'duration_seconds') if int(previous_config.get(key, 0)) != int(saved_config.get(key, 0))]
    entry = create_audit_log('Alert settings updated', details={'source': str((source or 'Manual update'))[:80], 'changed_fields': changed_fields, 'previous': previous_config, 'updated': saved_config})
    return audit_log_to_dict(entry)

def record_alert_buzzer_test(config):
    entry = create_audit_log('Alert buzzer test requested', details={'duration_seconds': config['duration_seconds'], 'threshold': config['threshold'], 'window_seconds': config['window_seconds'], 'cooldown_seconds': config['cooldown_seconds']})
    return audit_log_to_dict(entry)

def load_saved_serial_config():
    saved = {}
    port = get_system_setting('arduino_serial_port')
    baud_rate = get_system_setting('arduino_baud_rate')
    if port is not None:
        saved['port'] = port
    if baud_rate is not None:
        saved['baud_rate'] = baud_rate
    if saved:
        set_runtime_serial_config(saved, enabled=True)
        return None
    set_runtime_serial_config(DEFAULT_SERIAL_CONFIG, enabled=True)

def save_serial_config(config, event='Connection settings saved'):
    normalized = set_runtime_serial_config(config, enabled=True)
    set_system_setting('arduino_serial_port', normalized['port'])
    set_system_setting('arduino_baud_rate', normalized['baud_rate'])
    record_connection_history(normalized, event)
    return normalized

def protect_uid(uid):
    if uid:
        return protect_text(normalize_uid(uid))

def reveal_uid(value):
    uid = reveal_text(value)
    if uid:
        return normalize_uid(uid)

def reveal_action(value):
    action = reveal_text(value)
    if action:
        return normalize_action(action)
    return action

def reveal_status(value):
    status = reveal_text(value)
    if status:
        return normalize_status(status)
    return status

def reveal_direction(value):
    direction = reveal_text(value)
    if direction:
        return normalize_direction(direction)

def reveal_int(value, fallback=0):
    try:
        return int(reveal_text(value))
    except (TypeError, ValueError):
        return fallback

def set_inventory_status(item, status, direction=None):
    normalized_status = normalize_status(status)
    normalized_direction = normalize_direction(direction)
    item.status = protect_text(normalized_status)
    item.status_hash = status_hash(normalized_status)
    item.last_direction = protect_text(normalized_direction) if normalized_direction else None
    item.last_direction_hash = direction_hash(normalized_direction) if normalized_direction else None
    item.last_updated = datetime.now()

def inventory_item_to_dict(item):
    name = reveal_text(item.name)
    sku = reveal_text(item.sku) if getattr(item, 'sku', None) else ''
    quantity = reveal_text(item.quantity) if getattr(item, 'quantity', None) else ''
    unit = reveal_text(item.unit) if getattr(item, 'unit', None) else ''
    location = reveal_text(item.location) if getattr(item, 'location', None) else ''
    destination = reveal_text(item.destination) if getattr(item, 'destination', None) else ''
    notes = reveal_text(item.notes) if getattr(item, 'notes', None) else ''
    in_uid = reveal_uid(item.rfid_uid)
    out_uid = reveal_uid(item.out_rfid_uid)
    status = reveal_status(item.status)
    last_direction = reveal_direction(item.last_direction)
    shipment = db.session.get(Shipment, item.shipment_id) if getattr(item, 'shipment_id', None) else None
    if item.last_updated:
        return {'id': item.id, 'name': name, 'sku': sku, 'quantity': quantity, 'unit': unit, 'location': location, 'destination': destination, 'notes': notes, 'rfid_uid': in_uid, 'in_rfid_uid': in_uid, 'out_rfid_uid': out_uid, 'status': status, 'last_direction': last_direction, 'shipment_id': item.shipment_id, 'shipment_reference': reveal_text(shipment.reference) if shipment else '', 'created_at': item.created_at.strftime('%Y-%m-%d %H:%M:%S') if getattr(item, 'created_at', None) else None, 'last_updated': item.last_updated.strftime('%Y-%m-%d %H:%M:%S')}
    return {'id': item.id, 'name': name, 'sku': sku, 'quantity': quantity, 'unit': unit, 'location': location, 'destination': destination, 'notes': notes, 'rfid_uid': in_uid, 'in_rfid_uid': in_uid, 'out_rfid_uid': out_uid, 'status': status, 'last_direction': last_direction, 'shipment_id': item.shipment_id, 'shipment_reference': reveal_text(shipment.reference) if shipment else '', 'created_at': item.created_at.strftime('%Y-%m-%d %H:%M:%S') if getattr(item, 'created_at', None) else None, 'last_updated': None}

def access_log_to_dict(log):
    return {'id': log.id, 'tag_uid': reveal_uid(log.tag_uid), 'timestamp': log.timestamp.strftime('%Y-%m-%d %H:%M:%S'), 'access_granted': log.access_granted, 'action': reveal_action(log.action)}

def is_demo_mode_enabled():
    with demo_mode_lock:
        return bool(demo_mode_state.get('enabled'))

def demo_status():
    with demo_mode_lock:
        return dict(demo_mode_state)

def set_demo_mode(enabled, actor=None):
    with demo_mode_lock:
        demo_mode_state['enabled'] = bool(enabled)
        if enabled:
            demo_mode_state['started_at'] = timestamp_now()
            demo_mode_state['started_by'] = (actor or current_actor_name())
        else:
            demo_mode_state['started_at'] = None
            demo_mode_state['started_by'] = None
        return dict(demo_mode_state)

def demo_logs_payload():
    now = datetime.now()
    rows = [('2C:C5:69:05', 'RECEIVED', True, 2), ('59:BE:6F:05', 'SENT', True, 8), ('7A:41:19:B2', 'IN_DENIED', False, 14), ('EC:10:86:04', 'RECEIVED', True, 21), ('59:BE:6F:05', 'SENT', True, 35), ('2C:C5:69:05', 'RECEIVED', True, 49)]
    return [{'id': (9000 + index), 'tag_uid': uid, 'timestamp': (now - timedelta(minutes=minutes_ago)).strftime('%Y-%m-%d %H:%M:%S'), 'access_granted': granted, 'action': action} for index, (uid, action, granted, minutes_ago) in enumerate(rows, start=1)]

def demo_stats_payload():
    wrong_scans_by_hour = [{'hour': hour, 'denied': 0} for hour in range(24)]
    wrong_scans_by_hour[datetime.now().hour]['denied'] = 1
    return {'total': 12, 'granted': 11, 'denied': 1, 'sent': 4, 'received': 7, 'demo_mode': True, 'kpis': {'received_today': 7, 'sent_today': 4, 'denied_today': 1, 'in_transit': 2, 'average_warehouse_hours': 3.4, 'overdue_in_transit': 0, 'overdue_threshold_hours': get_notification_rules()['in_transit_overdue_hours'], 'wrong_scans_by_hour': wrong_scans_by_hour}}

def demo_status_payload():
    state = demo_status()
    return {'connection': 'connected', 'port': 'DEMO', 'baud_rate': DEFAULT_BAUD_RATE, 'serial_enabled': True, 'firmware_version': FIRMWARE_EXPECTED_VERSION, 'firmware_ok': True, 'firmware_checked_at': state.get('started_at') or timestamp_now(), 'firmware_expected': FIRMWARE_EXPECTED_VERSION, 'reader_versions': {'IN': '0xB2', 'OUT': '0xB2'}, 'goods_status': 'RECEIVED', 'last_event': 'Demo gate received a warehouse item', 'last_uid': '2C:C5:69:05', 'last_direction': 'IN', 'last_correct_uid': '2C:C5:69:05', 'last_incorrect_uid': '7A:41:19:B2', 'last_scan_granted': True, 'security_alert_active': False, 'security_alert_count': 0, 'security_alert_window_seconds': DENIED_ALERT_WINDOW_SECONDS, 'security_alert_threshold': DENIED_ALERT_THRESHOLD, 'security_alert_duration_seconds': DENIED_ALERT_DURATION_SECONDS, 'last_security_alert': None, 'last_security_alert_uid': None, 'last_security_alert_direction': None, 'security_alert_card_count': 0, 'updated_at': timestamp_now(), 'app_runtime_id': APP_RUNTIME_ID, 'demo_mode': True, 'demo_started_at': state.get('started_at'), 'demo_started_by': state.get('started_by')}

def demo_inventory_items():
    now = datetime.now()
    return [{'id': 9001, 'name': 'Medical cold-chain crate', 'sku': 'DG-DEMO-001', 'quantity': '18', 'unit': 'cartons', 'location': 'Receiving Bay A', 'destination': 'Hospital Route 4', 'notes': 'Demo item only. Not stored in the database.', 'rfid_uid': '2C:C5:69:05', 'in_rfid_uid': '2C:C5:69:05', 'out_rfid_uid': '59:BE:6F:05', 'status': 'RECEIVED', 'last_direction': 'IN', 'shipment_id': None, 'shipment_reference': 'DEMO-ROUTE-4', 'created_at': (now - timedelta(hours=4)).strftime('%Y-%m-%d %H:%M:%S'), 'last_updated': (now - timedelta(minutes=2)).strftime('%Y-%m-%d %H:%M:%S')}, {'id': 9002, 'name': 'Electronics service pallet', 'sku': 'DG-DEMO-002', 'quantity': '6', 'unit': 'pallets', 'location': 'Outbound Lane 2', 'destination': 'North Depot', 'notes': 'Demo item only. Not stored in the database.', 'rfid_uid': 'EC:10:86:04', 'in_rfid_uid': 'EC:10:86:04', 'out_rfid_uid': '09:76:98:04', 'status': 'IN_TRANSIT', 'last_direction': 'OUT', 'shipment_id': None, 'shipment_reference': 'DEMO-NORTH', 'created_at': (now - timedelta(hours=6)).strftime('%Y-%m-%d %H:%M:%S'), 'last_updated': (now - timedelta(minutes=8)).strftime('%Y-%m-%d %H:%M:%S')}]

def demo_inventory_payload():
    items = demo_inventory_items()
    status_counts = Counter(((item.get('status') or 'IN_WAREHOUSE') for item in items))
    return {'items': items, 'summary': {'total': len(items), 'tagged': len(items), 'in_warehouse': status_counts.get('IN_WAREHOUSE', 0), 'received': status_counts.get('RECEIVED', 0), 'in_transit': status_counts.get('IN_TRANSIT', 0)}, 'available_uids': [], 'available_cards': {'IN': [], 'OUT': []}, 'latest_scans': {'IN': {'direction': 'IN', 'uid': '2C:C5:69:05', 'timestamp': timestamp_now()}, 'OUT': {'direction': 'OUT', 'uid': '59:BE:6F:05', 'timestamp': timestamp_now()}}, 'pending_scan': {'IN': None, 'OUT': None}, 'scan_feedback': {'state': 'idle'}, 'demo_mode': True}

def demo_inventory_timeline(item_id):
    item = next((row for row in demo_inventory_items() if int(row['id']) == int(item_id)), None)
    if not item:
        return None
    now = datetime.now()
    timeline = [
        {
            'id': 'demo-registered',
            'timestamp': (now - timedelta(hours=3)).strftime('%Y-%m-%d %H:%M:%S'),
            'event': 'Item registered',
            'actor': 'Demo admin',
            'details': {'item': item['name'], 'sku': item['sku'], 'status': 'In warehouse'},
        },
        {
            'id': 'demo-linked',
            'timestamp': (now - timedelta(hours=2, minutes=15)).strftime('%Y-%m-%d %H:%M:%S'),
            'event': 'Cards linked',
            'actor': 'Demo admin',
            'details': {'in_card': item['in_rfid_uid'], 'out_card': item['out_rfid_uid']},
        },
        {
            'id': 'demo-latest',
            'timestamp': item['last_updated'],
            'event': 'Item sent to delivery' if item['status'] == 'IN_TRANSIT' else 'Received at warehouse',
            'actor': 'Gate',
            'details': {
                'status': 'In Transit' if item['status'] == 'IN_TRANSIT' else 'Received',
                'card': item['out_rfid_uid'] if item['status'] == 'IN_TRANSIT' else item['in_rfid_uid'],
            },
        },
    ]
    return {'item': item, 'timeline': timeline}

def demo_mode_public_status():
    state = demo_status()
    if state.get('enabled'):
        return {'enabled': bool(state.get('enabled')), 'started_at': state.get('started_at'), 'started_by': state.get('started_by'), 'message': 'Presentation mode is running with sample warehouse data.'}
    return {'enabled': bool(state.get('enabled')), 'started_at': state.get('started_at'), 'started_by': state.get('started_by'), 'message': 'Presentation mode is off.'}

def audit_event_exists(event_type):
    return AuditLog.query.filter_by(event_type_hash=audit_hash(event_type, 'event-type')).first() is not None

def commissioning_checklist_payload():
    with serial_lock:
        status = dict(dashboard_state)
    reader_versions = (status.get('reader_versions') or {})
    active_cards = RFIDTag.query.filter_by(is_active=True).count()
    inventory_items = [inventory_item_to_dict(item) for item in InventoryItem.query.all()]
    linked_goods = sum((1 for item in inventory_items if item.get('rfid_uid') or item.get('out_rfid_uid')))
    audit_integrity = public_audit_integrity()
    backup_exported = audit_event_exists('Encrypted backup exported')
    notifications = get_notification_config(public=True)
    items = [
        {
            'key': 'admin',
            'title': 'Admin account created',
            'detail': f"{active_admin_count()} active admin account(s)",
            'complete': active_admin_count() > 0,
            'area': 'Setup',
        },
        {
            'key': 'connection',
            'title': 'Gate connected',
            'detail': 'Gate controller is connected' if status.get('connection') == 'connected' else 'Connect the Arduino gate controller',
            'complete': status.get('connection') == 'connected',
            'area': 'Connection',
        },
        {
            'key': 'firmware',
            'title': 'Gate software current',
            'detail': f"{status.get('firmware_version')} / expected {FIRMWARE_EXPECTED_VERSION}" if status.get('firmware_version') else f"Expected {FIRMWARE_EXPECTED_VERSION}",
            'complete': bool(status.get('firmware_ok')),
            'area': 'Connection',
        },
        {
            'key': 'readers',
            'title': 'Both readers reporting',
            'detail': f"IN {reader_versions.get('IN', '--')} / OUT {reader_versions.get('OUT', '--')}",
            'complete': bool(reader_versions.get('IN')) and bool(reader_versions.get('OUT')),
            'area': 'Connection',
        },
        {
            'key': 'cards',
            'title': 'Access cards registered',
            'detail': f"{active_cards} active authorized card(s)",
            'complete': active_cards > 0,
            'area': 'Admin',
        },
        {
            'key': 'goods',
            'title': 'Goods workflow tested',
            'detail': f"{linked_goods} goods item(s) linked to cards",
            'complete': linked_goods > 0,
            'area': 'Goods',
        },
        {
            'key': 'backup',
            'title': 'Backup export recorded',
            'detail': 'Encrypted backup exported' if backup_exported else 'Create an encrypted backup after setup',
            'complete': backup_exported,
            'area': 'Auditor',
        },
        {
            'key': 'notifications',
            'title': 'Notifications configured',
            'detail': 'Enabled' if notifications.get('enabled') else 'Optional: configure alert email/webhook',
            'complete': bool(notifications.get('enabled')),
            'area': 'Alerts',
            'optional': True,
        },
    ]
    required_items = [item for item in items if not (item.get('optional'))]
    completed_required = sum((1 for item in required_items if item.get('complete')))
    return {'items': items, 'completed_required': completed_required, 'required_total': len(required_items), 'percent': int(round(((completed_required / len(required_items)) * 100))) if required_items else 100, 'complete': completed_required == len(required_items), 'dismissed': get_bool_setting('commissioning_checklist_dismissed', False), 'demo_mode': is_demo_mode_enabled()}

def current_actor_name(default='system'):
    if has_request_context():
        return (session.get('username') or default)
    return default

def safe_json_details(details):
    return json.dumps((details or {}), sort_keys=True, default=str)

def create_inventory_event(item_or_id, event_type, details=None, actor=None):
    item_id = item_or_id.id if hasattr(item_or_id, 'id') else item_or_id
    if not item_id:
        return None
    actor_name = (str((actor or current_actor_name())).strip() or 'system')
    detail_text = safe_json_details((details or {}))
    event = InventoryEvent(inventory_item_id=int(item_id), event_type=protect_text(str((event_type or 'Inventory event')).strip()), event_type_hash=inventory_event_type_hash(event_type), actor=protect_text(actor_name), actor_hash=username_hash(actor_name), details=protect_text(detail_text), details_hash=blind_text(detail_text, 'inventory-event-details'))
    db.session.add(event)
    db.session.commit()
    return inventory_event_to_dict(event)

def inventory_event_to_dict(event):
    raw_details = reveal_text(event.details) if event.details else '{}'
    try:
        details = json.loads(raw_details) if raw_details else {}
    except json.JSONDecodeError:
        details = {}
    return {
        'timestamp': event.timestamp.strftime('%Y-%m-%d %H:%M:%S') if event.timestamp else None,
        'event': reveal_text(event.event_type),
        'actor': reveal_text(event.actor) if event.actor else '--',
        'details': details,
        'source': 'inventory_event',
    }

def timeline_entry_is_denied_scan(entry):
    details = (entry.get('details') or {})
    action = str((details.get('action') or '')).upper()
    event = str((entry.get('event') or '')).lower()
    return (details.get('access_granted') is False or action.endswith('_DENIED') or 'denied' in event)

def inventory_timeline_for_item(item):
    item_data = inventory_item_to_dict(item)
    event_rows = InventoryEvent.query.filter_by(inventory_item_id=item.id).order_by(InventoryEvent.timestamp.asc(), InventoryEvent.id.asc()).all()
    timeline = [inventory_event_to_dict(event) for event in event_rows]
    registration_indexes = [index for index, entry in enumerate(timeline) if entry.get('event') == 'Item registered']
    if len(registration_indexes) > 1:
        timeline = timeline[registration_indexes[-1]:]
    has_registration_event = any((entry.get('event') == 'Item registered' for entry in timeline))
    if not has_registration_event:
        timeline.append({'id': 'record-created', 'timestamp': (item_data.get('created_at') or item_data.get('last_updated')), 'event': 'Item registered', 'actor': '--', 'details': {'name': item_data.get('name'), 'sku': item_data.get('sku'), 'status': item_data.get('status')}, 'source': 'inventory_record'})
    timeline.sort(key=(lambda entry: ((entry.get('timestamp') or ''), str((entry.get('id') or '')))))
    timeline = [entry for entry in timeline if not (timeline_entry_is_denied_scan(entry))]
    return timeline[-120:]

def audit_category(event_name):
    event = str((event_name or '')).lower()
    if 'maintenance' in event:
        return 'Maintenance'
    if 'connection' in event or 'diagnostic' in event or 'arduino' in event:
        return 'Device'
    if 'alert' in event or 'security' in event:
        return 'Security'
    if 'shipment' in event or 'inventory' in event:
        return 'Inventory'
    if ('user account' in event or event.startswith('login') or event == 'logout'):
        return 'Identity'
    if 'notification' in event:
        return 'Notification'
    if 'backup' in event or 'audit' in event:
        return 'Governance'
    return 'System'

def timeline_sort_key(entry):
    return ((entry.get('timestamp') or ''), str((entry.get('id') or '')))

def shipment_timeline_for_shipment(shipment):
    shipment_data = shipment_to_dict(shipment)
    items = InventoryItem.query.filter_by(shipment_id=shipment.id).order_by(InventoryItem.id.asc()).all()
    timeline = [{'id': f"shipment-created-{shipment.id}", 'timestamp': shipment_data.get('created_at'), 'event': 'Shipment created', 'actor': (shipment_data.get('created_by') or '--'), 'details': {'shipment_reference': shipment_data.get('reference'), 'shipment_status': shipment_data.get('status'), 'destination': shipment_data.get('destination'), 'carrier': shipment_data.get('carrier'), 'item_count': shipment_data.get('item_count')}, 'source': 'shipment'}, {'id': f"shipment-updated-{shipment.id}", 'timestamp': shipment_data.get('updated_at'), 'event': 'Shipment last updated', 'actor': (shipment_data.get('updated_by') or '--'), 'details': {'shipment_reference': shipment_data.get('reference'), 'shipment_status': shipment_data.get('status'), 'item_count': shipment_data.get('item_count')}, 'source': 'shipment'}]
    shipment_event_hash = audit_hash('Shipment saved', 'event-type')
    for entry in AuditLog.query.filter_by(event_type_hash=shipment_event_hash).order_by(AuditLog.id.asc()).all():
        audit_item = audit_log_to_dict(entry)
        details = (audit_item.get('details') or {})
        if int((details.get('shipment_id') or 0)) != shipment.id:
            continue
        timeline.append({
            'id': f"audit-{audit_item['id']}",
            'timestamp': audit_item.get('timestamp'),
            'event': 'Shipment created' if details.get('created') else 'Shipment updated',
            'actor': (audit_item.get('actor') or '--'),
            'details': {
                'shipment_reference': details.get('reference'),
                'shipment_status': details.get('status'),
                'item_count': details.get('item_count'),
                'shipment_created_by': details.get('created_by'),
                'updated_by': details.get('updated_by'),
            },
            'source': 'audit_log',
        })
    for item in items:
        item_data = inventory_item_to_dict(item)
        for event in inventory_timeline_for_item(item):
            details = dict((event.get('details') or {}))
            details.setdefault('item', item_data.get('name'))
            details.setdefault('sku', item_data.get('sku'))
            timeline.append({**event, 'id': f"item-{item.id}-{event.get('id')}", 'item_id': item.id, 'item_name': item_data.get('name'), 'event': event.get('event') or 'Inventory event', 'details': details})
    seen = set()
    deduped = []
    for entry in sorted(timeline, key=timeline_sort_key):
        key = (entry.get('timestamp'), entry.get('event'), json.dumps((entry.get('details') or {}), sort_keys=True, default=str))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(entry)
    return deduped[-160:]

def parse_report_date(value=None):
    if not value:
        return datetime.now().date()
    try:
        return datetime.strptime(str(value), '%Y-%m-%d').date()
    except (TypeError, ValueError):
        return datetime.now().date()

def day_bounds(report_date=None):
    selected_date = parse_report_date(report_date)
    start = datetime.combine(selected_date, datetime.min.time())
    end = (start + timedelta(days=1))
    return (selected_date, start, end)

def daily_warehouse_report(report_date=None):
    selected_date, start, end = day_bounds(report_date)
    logs = AccessLog.query.filter(AccessLog.timestamp >= start, AccessLog.timestamp < end).order_by(AccessLog.timestamp.desc(), AccessLog.id.desc()).all()
    inventory_events = InventoryEvent.query.filter(InventoryEvent.timestamp >= start, InventoryEvent.timestamp < end).order_by(InventoryEvent.timestamp.desc(), InventoryEvent.id.desc()).limit(10).all()
    items = InventoryItem.query.all()
    shipments = Shipment.query.all()
    now = datetime.now()
    overdue_hours = get_notification_rules()['in_transit_overdue_hours']
    overdue_cutoff = (now - timedelta(hours=overdue_hours))
    def log_action(log):
        return (reveal_action(log.action) or 'UNKNOWN')

    received = [log for log in logs if log_action(log) == 'RECEIVED']
    sent = [log for log in logs if log_action(log) == 'SENT']
    status_counts = Counter(((reveal_status(item.status) or 'IN_WAREHOUSE') for item in items))
    registered_today = [item for item in items if item.created_at and start <= item.created_at < end]
    shipments_created_today = [shipment for shipment in shipments if shipment.created_at and start <= shipment.created_at < end]
    shipments_updated_today = [shipment for shipment in shipments if shipment.updated_at and start <= shipment.updated_at < end]
    overdue_items = [inventory_item_to_dict(item) for item in items if reveal_status(item.status) == 'IN_TRANSIT' if item.last_updated if item.last_updated <= overdue_cutoff]
    activity = []
    for event in inventory_events:
        event_data = inventory_event_to_dict(event)
        details = (event_data.get('details') or {})
        activity.append({'timestamp': event_data.get('timestamp'), 'event': (event_data.get('event') or 'Inventory event'), 'actor': (event_data.get('actor') or '--'), 'item': (details.get('item') or details.get('name') or ''), 'status': (details.get('status') or details.get('shipment_status') or '')})
    return {'date': selected_date.isoformat(), 'generated_at': timestamp_now(), 'summary': {'received': len(received), 'sent': len(sent), 'registered_items': len(registered_today), 'shipments_created': len(shipments_created_today), 'shipments_updated': len(shipments_updated_today), 'shipment_updates': len({shipment.id for shipment in (shipments_created_today + shipments_updated_today)}), 'overdue_in_transit': len(overdue_items)}, 'inventory_status': {'in_warehouse': status_counts.get('IN_WAREHOUSE', 0), 'received': status_counts.get('RECEIVED', 0), 'in_transit': status_counts.get('IN_TRANSIT', 0), 'other': sum((count for status, count in status_counts.items() if status not in frozenset({'IN_TRANSIT', 'IN_WAREHOUSE', 'RECEIVED'})))}, 'activity': activity}

def shipment_item_movement_summary(item):
    hashes = [hash_value for hash_value in (item.rfid_uid_hash, item.out_rfid_uid_hash) if hash_value]
    if not hashes:
        return {'received_at': '--', 'sent_at': '--', 'scan_count': 0}
    logs = AccessLog.query.filter(AccessLog.tag_uid_hash.in_(hashes), AccessLog.access_granted.is_(True)).order_by(AccessLog.timestamp.asc(), AccessLog.id.asc()).all()
    received_at = None
    sent_at = None
    for log in logs:
        action = reveal_action(log.action)
        if action == 'RECEIVED':
            received_at = log.timestamp
        else:
            if not action == 'SENT':
                continue
            sent_at = log.timestamp
    return {
        'received_at': received_at.strftime('%Y-%m-%d %H:%M') if received_at else '--',
        'sent_at': sent_at.strftime('%Y-%m-%d %H:%M') if sent_at else '--',
        'scan_count': len(logs),
    }

def pdf_text(value, fallback='--'):
    text_value = str(value if (value is not None and value != '') else fallback)
    return html.escape(text_value)

def shipment_document_pdf(shipment):
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_RIGHT
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError('PDF support requires reportlab. Run: pip install reportlab') from exc
    else:
        shipment_data = shipment_to_dict(shipment)
        items = InventoryItem.query.filter_by(shipment_id=shipment.id).order_by(InventoryItem.id.asc()).all()
        if not get_system_setting('company_name'):
            get_system_setting('company_name')
        company_name = 'Main Warehouse'
        generated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        buffer = io.BytesIO()
        if not shipment_data.get('reference'):
            shipment_data.get('reference')
        document = SimpleDocTemplate(buffer, pagesize=landscape(A4), rightMargin=(14 * mm), leftMargin=(14 * mm), topMargin=(12 * mm), bottomMargin=(12 * mm), title=f"Shipment {shipment.id}")
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name='DocTitle', parent=styles['Title'], fontName='Helvetica-Bold', fontSize=22, leading=26, textColor=colors.HexColor('#0f172a'), spaceAfter=8))
        styles.add(ParagraphStyle(name='SectionTitle', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=12, leading=15, textColor=colors.HexColor('#0f172a'), spaceBefore=10, spaceAfter=6))
        styles.add(ParagraphStyle(name='Small', parent=styles['BodyText'], fontSize=8, leading=10, textColor=colors.HexColor('#334155')))
        styles.add(ParagraphStyle(name='HeaderCell', parent=styles['Small'], fontName='Helvetica-Bold', textColor=colors.white))
        styles.add(ParagraphStyle(name='SmallRight', parent=styles['Small'], alignment=TA_RIGHT))
        styles.add(ParagraphStyle(name='Cell', parent=styles['BodyText'], fontSize=7.4, leading=9.2, textColor=colors.HexColor('#0f172a')))
        styles.add(ParagraphStyle(name='MutedCell', parent=styles['Cell'], textColor=colors.HexColor('#64748b')))
        def paragraph(value, style='Cell'):
            return Paragraph(pdf_text(value), styles[style])
        if not shipment_data.get('reference'):
            shipment_data.get('reference')
        elements = [Table([[Paragraph(pdf_text(company_name), styles['SectionTitle']), Paragraph(f"Generated {pdf_text(generated_at)}", styles['SmallRight'])], [Paragraph('Shipment Document', styles['DocTitle']), Paragraph(pdf_text(f"Reference {shipment.id}"), styles['SmallRight'])]], colWidths=[(185 * mm), (80 * mm)]), Spacer(1, 6)]
        detail_table = Table([['Reference', paragraph(shipment_data.get('reference')), 'Status', paragraph(readable_status(shipment_data.get('status')))], ['Destination', paragraph(shipment_data.get('destination')), 'Carrier', paragraph(shipment_data.get('carrier'))], ['Created by', paragraph(shipment_data.get('created_by')), 'Created at', paragraph(shipment_data.get('created_at'))], ['Updated by', paragraph(shipment_data.get('updated_by')), 'Updated at', paragraph(shipment_data.get('updated_at'))]], colWidths=[(24 * mm), (92 * mm), (24 * mm), (92 * mm)])
        detail_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')), ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#cbd5e1')), ('INNERGRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#e2e8f0')), ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'), ('FONTNAME', (2, 0), (2, -1), 'Helvetica-Bold'), ('FONTSIZE', (0, 0), (-1, -1), 8), ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#0f172a')), ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 6), ('RIGHTPADDING', (0, 0), (-1, -1), 6), ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]))
        elements.extend([detail_table, Paragraph('Shipment Items', styles['SectionTitle'])])
        item_rows = [[paragraph('Item', 'HeaderCell'), paragraph('SKU', 'HeaderCell'), paragraph('Qty', 'HeaderCell'), paragraph('Location', 'HeaderCell'), paragraph('IN card', 'HeaderCell'), paragraph('OUT card', 'HeaderCell'), paragraph('Status', 'HeaderCell'), paragraph('Received', 'HeaderCell'), paragraph('Sent', 'HeaderCell')]]
        for item in items:
            item_data = inventory_item_to_dict(item)
            movement = shipment_item_movement_summary(item)
            item_rows.append([paragraph(item_data.get('name')), paragraph(item_data.get('sku')), paragraph(' '.join(filter(None, [item_data.get('quantity'), item_data.get('unit')]))), paragraph(item_data.get('location')), paragraph(item_data.get('in_rfid_uid'), 'MutedCell'), paragraph(item_data.get('out_rfid_uid'), 'MutedCell'), paragraph(readable_status(item_data.get('status'))), paragraph(movement['received_at'], 'MutedCell'), paragraph(movement['sent_at'], 'MutedCell')])
        if len(item_rows) == 1:
            item_rows.append(([Paragraph('No inventory items are assigned to this shipment yet.', styles['Cell'])] + ([''] * 8)))
        item_table = Table(item_rows, repeatRows=1, colWidths=[(45 * mm), (28 * mm), (20 * mm), (35 * mm), (29 * mm), (29 * mm), (24 * mm), (25 * mm), (25 * mm)])
        item_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')), ('TEXTCOLOR', (0, 0), (-1, 0), colors.white), ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#cbd5e1')), ('INNERGRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#e2e8f0')), ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#ffffff')), ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 5), ('RIGHTPADDING', (0, 0), (-1, -1), 5), ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]))
        elements.append(item_table)
        if shipment_data.get('notes'):
            elements.extend([Paragraph('Notes', styles['SectionTitle']), Paragraph(pdf_text(shipment_data.get('notes')), styles['Small'])])
        timeline = [entry for entry in shipment_timeline_for_shipment(shipment) if not (timeline_entry_is_denied_scan(entry))][-8:]
        if timeline:
            elements.append(Paragraph('Latest Movement Timeline', styles['SectionTitle']))
            timeline_rows = [[paragraph('Time', 'Small'), paragraph('Event', 'Small'), paragraph('Actor', 'Small'), paragraph('Details', 'Small')]]
            for entry in timeline:
                if not entry.get('details'):
                    entry.get('details')
                details = {}
                timeline_rows.append([paragraph(entry.get('timestamp'), 'MutedCell'), paragraph(entry.get('event')), paragraph(entry.get('actor'), 'MutedCell'), paragraph(' / '.join((f"{key.replace('_', ' ')}: {value}" for key, value in details.items() if value is not None if value != '' if key not in frozenset({'access_granted', 'access_log_id', 'card_uid', 'shipment_id'}))))])
                continue
            timeline_table = Table(timeline_rows, repeatRows=1, colWidths=[(36 * mm), (38 * mm), (32 * mm), (154 * mm)])
            timeline_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e0f2fe')), ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#bae6fd')), ('INNERGRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#e2e8f0')), ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 5), ('RIGHTPADDING', (0, 0), (-1, -1), 5), ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]))
            elements.append(timeline_table)
        def footer(canvas, doc):
            canvas.saveState()
            canvas.setFont('Helvetica', 7)
            canvas.setFillColor(colors.HexColor('#64748b'))
            canvas.drawString((14 * mm), (8 * mm), 'Generated by DockGuard')
            canvas.drawRightString((283 * mm), (8 * mm), f"Page {doc.page}")
            canvas.restoreState()
        document.build(elements, onFirstPage=footer, onLaterPages=footer)
        buffer.seek(0)
        return buffer.getvalue()

def readable_status(value):
    return str((value or '--')).replace('_', ' ').title()

def month_bounds(value=None):
    selected = (value or datetime.now())
    start = selected.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    next_month = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    return (start, next_month)

def build_suspicion_heatmap(logs, alerts, action_reader, log_action, start_at=None, end_at=None, range_label=None):
    now = datetime.now()
    start_at = (start_at or (now - timedelta(days=6))).replace(hour=0, minute=0, second=0, microsecond=0)
    end_at = (end_at or (now + timedelta(days=1)))
    last_day = min((end_at - timedelta(days=1)).date(), now.date())
    day_starts = []
    current_day = start_at.date()
    while current_day <= last_day:
        day_starts.append(datetime.combine(current_day, datetime.min.time()))
        current_day += timedelta(days=1)
    if not day_starts:
        day_starts = [datetime.combine(now.date(), datetime.min.time())]
    day_keys = [day.strftime('%Y-%m-%d') for day in day_starts]
    cells = {(day_key, hour): {'date': day_key, 'day_label': day.strftime('%a %m-%d'), 'hour': hour, 'attempts': 0, 'denied': 0, 'alerts': 0, 'readers': {'IN': 0, 'OUT': 0, '--': 0}} for day_key, day in zip(day_keys, day_starts) for hour in range(24)}
    reader_hotspots = {'IN': {'reader': 'IN', 'attempts': 0, 'denied': 0, 'alerts': 0}, 'OUT': {'reader': 'OUT', 'attempts': 0, 'denied': 0, 'alerts': 0}, '--': {'reader': '--', 'attempts': 0, 'denied': 0, 'alerts': 0}}
    for log in logs:
        if not log.timestamp:
            continue
        day_key = log.timestamp.strftime('%Y-%m-%d')
        key = (day_key, log.timestamp.hour)
        if key not in cells:
            continue
        reader = action_reader(log_action(log))
        cell = cells[key]
        cell['attempts'] += 1
        cell['readers'][reader] = (cell['readers'].get(reader, 0) + 1)
        row = reader_hotspots.setdefault(reader, {'reader': reader, 'attempts': 0, 'denied': 0, 'alerts': 0})
        row['attempts'] += 1
        if log.access_granted:
            continue
        cell['denied'] += 1
        row['denied'] += 1
    for alert in alerts:
        if not alert.timestamp:
            continue
        key = (alert.timestamp.strftime('%Y-%m-%d'), alert.timestamp.hour)
        if key not in cells:
            continue
        reader = (reveal_direction(alert.direction) or '--')
        cells[key]['alerts'] += 1
        row = reader_hotspots.setdefault(reader, {'reader': reader, 'attempts': 0, 'denied': 0, 'alerts': 0})
        row['alerts'] += 1
    peak_cells = []
    rows = []
    max_score = 0
    for day_key, day in zip(day_keys, day_starts):
        hour_cells = []
        for hour in range(24):
            cell = cells[(day_key, hour)]
            denied_rate = (cell['denied'] / cell['attempts']) if cell['attempts'] else 0
            score = min(100, int(round(((((cell['denied'] * 22) + (cell['alerts'] * 35)) + (denied_rate * 34)) + (max(0, (cell['attempts'] - 6)) * 2)))))
            cell['score'] = score
            cell['denied_rate'] = round((denied_rate * 100), 1)
            cell['level'] = 'high' if score >= 65 else ('medium' if score >= 30 else 'low')
            max_score = max(max_score, score)
            hour_cells.append(cell)
            if not score > 0:
                continue
            peak_cells.append(dict(cell))
        rows.append({'date': day_key, 'day_label': day.strftime('%a %m-%d'), 'hours': hour_cells})
    peak_cells = sorted(peak_cells, key=(lambda cell: cell['score']), reverse=True)[:6]
    hotspot_rows = []
    for row in reader_hotspots.values():
        attempts = (row.get('attempts') or 0)
        denied = (row.get('denied') or 0)
        alerts_count = (row.get('alerts') or 0)
        if not attempts and not denied and not alerts_count:
            continue
        row = dict(row)
        row['denied_rate'] = round((denied / attempts) * 100, 1) if attempts else 0
        row['score'] = min(100, int(round((((denied * 18) + (alerts_count * 30)) + (row['denied_rate'] * 0.35)))))
        hotspot_rows.append(row)
    return {'days': rows, 'peak_cells': peak_cells, 'reader_hotspots': sorted(hotspot_rows, key=(lambda row: row['score']), reverse=True), 'max_score': max_score, 'range_label': (range_label or f"{day_starts[0].strftime('%Y-%m-%d')} to {day_starts[-1].strftime('%Y-%m-%d')}")}

def security_heatmap_day_history(current_day_start):
    day_rows = {}
    logs = AccessLog.query.filter(AccessLog.timestamp.isnot(None)).all()
    alerts = SecurityAlert.query.filter(SecurityAlert.timestamp.isnot(None)).all()
    def row_for(timestamp):
        day_start = timestamp.replace(hour=0, minute=0, second=0, microsecond=0)
        key = day_start.strftime('%Y-%m-%d')
        if day_start == current_day_start:
            return None
        row = day_rows.setdefault(key, {'date': key, 'label': day_start.strftime('%a %Y-%m-%d'), 'attempts': 0, 'denied': 0, 'alerts': 0, 'score': 0})
        return row

    for log in logs:
        row = row_for(log.timestamp)
        if not row:
            continue
        row['attempts'] += 1
        if log.access_granted:
            continue
        row['denied'] += 1
    for alert in alerts:
        row = row_for(alert.timestamp)
        if not row:
            continue
        row['alerts'] += 1
    for row in day_rows.values():
        attempts = row['attempts']
        denied = row['denied']
        denied_rate = (denied / attempts) if attempts else 0
        row['denied_rate'] = round((denied_rate * 100), 1)
        row['score'] = min(100, int(round(((((denied * 10) + (row['alerts'] * 22)) + (denied_rate * 35)) + (max(0, (attempts - 80)) * 0.08)))))
        row['level'] = 'HIGH' if row['score'] >= 65 else ('MEDIUM' if row['score'] >= 30 else 'LOW')
    return sorted(day_rows.values(), key=(lambda row: row['date']), reverse=True)[:31]

def audit_replay_payload(start_at=None, end_at=None, event_filter=None, actor_filter=None, limit=250):
    try:
        limit = int((limit or 250))
    except (TypeError, ValueError):
        limit = 250
    limit = max(25, min(limit, 1000))
    query = AuditLog.query.order_by(AuditLog.id.asc())
    if start_at:
        query = query.filter(AuditLog.timestamp >= start_at)
    if end_at:
        query = query.filter(AuditLog.timestamp <= end_at)
    event_filter = str((event_filter or '')).strip().casefold()
    actor_filter = str((actor_filter or '')).strip().casefold()
    entries = []
    first_timestamp = None
    category_counts = Counter()
    for entry in query.all():
        item = audit_log_to_dict(entry)
        if event_filter and event_filter not in str((item.get('event') or '')).casefold():
            continue
        if actor_filter and actor_filter not in str((item.get('actor') or '')).casefold():
            continue
        if first_timestamp is None:
            first_timestamp = entry.timestamp
        category = audit_category(item.get('event'))
        category_counts[category] += 1
        relative_seconds = int((entry.timestamp - first_timestamp).total_seconds()) if (first_timestamp and entry.timestamp) else 0
        entries.append({**item, 'category': category, 'relative_seconds': relative_seconds, 'sequence': len(entries) + 1})
        if not len(entries) >= limit:
            continue
        break
    return {'generated_at': timestamp_now(), 'events': entries, 'total': len(entries), 'category_counts': [{'category': key, 'count': value} for key, value in category_counts.most_common()], 'audit_integrity': public_audit_integrity()}

def get_or_create_audit_signing_key():
    stored = get_system_setting('audit_signing_private_key_pem')
    if stored:
        return serialization.load_pem_private_key(stored.encode('utf-8'), password=None)
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption()).decode('utf-8')
    set_system_setting('audit_signing_private_key_pem', private_pem)
    create_audit_log('Audit signing key created', {'algorithm': 'Ed25519', 'created_at': timestamp_now()})
    return private_key

def audit_public_key_material(private_key):
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    fingerprint = hashlib.sha256(public_bytes).hexdigest()
    return {'algorithm': 'Ed25519', 'public_key_base64': base64.b64encode(public_bytes).decode('ascii'), 'public_key_sha256': fingerprint}

def signed_audit_package_document():
    private_key = get_or_create_audit_signing_key()
    key_info = audit_public_key_material(private_key)
    entries = [audit_log_to_dict(entry, include_proof=True) for entry in AuditLog.query.order_by(AuditLog.id.asc()).all()]
    payload = {'format': 'dockguard-signed-audit-package', 'version': 1, 'created_at': timestamp_now(), 'app_version': APP_VERSION, 'company_name': (get_system_setting('company_name') or 'Main Warehouse'), 'audit_integrity': public_audit_integrity(), 'system_snapshot': {'setup_completed': is_setup_complete(), 'active_users': UserAccount.query.filter_by(is_active=True).count(), 'active_cards': RFIDTag.query.filter_by(is_active=True).count(), 'inventory_items': InventoryItem.query.count(), 'security_alerts': SecurityAlert.query.count(), 'firmware_expected': FIRMWARE_EXPECTED_VERSION}, 'records': entries}
    canonical_payload = json.dumps(payload, sort_keys=True, separators=(',', ':'), default=str).encode('utf-8')
    signature = private_key.sign(canonical_payload)
    return {'package': payload, 'signature': {**key_info, 'payload_sha256': hashlib.sha256(canonical_payload).hexdigest(), 'signature_base64': base64.b64encode(signature).decode('ascii'), 'canonicalization': 'json.dumps(sort_keys=True,separators=(comma,colon),default=str)'}}

def maintenance_proof_report(limit=12):
    event_hashes = [audit_hash(event_type, 'event-type') for event_type in ('Maintenance mode started', 'Maintenance mode ended', 'Maintenance mode updated')]
    maintenance_entries = [audit_log_to_dict(entry) for entry in AuditLog.query.filter(AuditLog.event_type_hash.in_(event_hashes)).order_by(AuditLog.id.asc()).all()]
    sessions = []
    open_session = None
    for entry in maintenance_entries:
        details = (entry.get('details') or {})
        event = entry.get('event')
        if event == 'Maintenance mode started':
            open_session = {'id': entry.get('id'), 'state': 'Running', 'reason': (details.get('reason') or ''), 'started_at': (details.get('started_at') or entry.get('timestamp')), 'ended_at': '', 'started_by': (entry.get('actor') or '--'), 'ended_by': '', 'updates': [], 'gate_disabled': True, 'alerts_disabled': True}
            sessions.append(open_session)
        elif event == 'Maintenance mode updated':
            target = (open_session or (sessions[-1] if sessions else None))
            if target:
                target['updates'].append({'timestamp': entry.get('timestamp'), 'actor': (entry.get('actor') or '--'), 'reason': (details.get('reason') or '')})
            else:
                continue
                if not event == 'Maintenance mode ended':
                    continue
                started_at = (details.get('started_at') or '')
                target = open_session
                if started_at:
                    target = next((session for session in reversed(sessions) if session.get('started_at') == started_at), target)
                if not target:
                    target = {'id': entry.get('id'), 'state': 'Ended', 'reason': (details.get('reason') or ''), 'started_at': started_at, 'ended_at': (details.get('ended_at') or entry.get('timestamp')), 'started_by': '--', 'ended_by': (entry.get('actor') or '--'), 'updates': [], 'gate_disabled': True, 'alerts_disabled': True}
                    sessions.append(target)
                target['state'] = 'Ended'
                target['reason'] = (target.get('reason') or details.get('reason') or '')
                target['ended_at'] = (details.get('ended_at') or entry.get('timestamp'))
                target['ended_by'] = (entry.get('actor') or '--')
                if not open_session is target:
                    continue
                open_session = None
    diagnostic_hash = audit_hash('Device diagnostic test', 'event-type')
    diagnostic_entries = [audit_log_to_dict(entry) for entry in AuditLog.query.filter_by(event_type_hash=diagnostic_hash).order_by(AuditLog.id.asc()).all()]
    for session_item in sessions:
        start_dt = parse_optional_local_datetime(session_item.get('started_at'))
        end_dt = (parse_optional_local_datetime(session_item.get('ended_at')) or datetime.now())
        diagnostics = []
        for diagnostic in diagnostic_entries:
            diagnostic_dt = parse_optional_local_datetime(diagnostic.get('timestamp'))
            if not diagnostic_dt or not start_dt or diagnostic_dt < start_dt or diagnostic_dt > end_dt:
                continue
            details = (diagnostic.get('details') or {})
            diagnostics.append({'timestamp': diagnostic.get('timestamp'), 'actor': (diagnostic.get('actor') or '--'), 'test': (details.get('test') or 'Device diagnostic'), 'result': (details.get('result') or 'logged'), 'command': (details.get('command') or '')})
        failed = [item for item in diagnostics if str((item.get('result') or '')).casefold() in frozenset({'failed', 'timed out', 'timeout'})]
        passed = [item for item in diagnostics if str((item.get('result') or '')).casefold() in frozenset({'command sent', 'passed'})]
        session_item['diagnostics'] = diagnostics[-12:]
        session_item['diagnostic_count'] = len(diagnostics)
        session_item['diagnostics_passed'] = len(passed)
        session_item['diagnostics_failed'] = len(failed)
        session_item['duration_minutes'] = int(round((end_dt - start_dt).total_seconds() / 60)) if (start_dt and end_dt and end_dt >= start_dt) else 0
    sessions = list(reversed(sessions))[:limit]
    return {'generated_at': timestamp_now(), 'sessions': sessions, 'audit_integrity': public_audit_integrity()}
    round(((end_dt - start_dt).total_seconds() / 60), 1)

def card_is_expired(card, now=None):
    now = (now or datetime.now())
    return bool((getattr(card, 'expires_at', None) and card.expires_at <= now))

def card_has_started(card, now=None):
    now = (now or datetime.now())
    return ((not getattr(card, 'valid_from', None)) or card.valid_from <= now)

def card_permission_status(card, now=None):
    now = (now or datetime.now())
    if not card.is_active:
        return 'disabled'
    if card_is_expired(card, now):
        return 'expired'
    if not card_has_started(card, now):
        return 'scheduled'
    return 'active'

def card_is_currently_valid(card, now=None):
    return card_permission_status(card, now) == 'active'

def deactivate_expired_authorized_cards():
    expired_cards = RFIDTag.query.filter(RFIDTag.is_active.is_(True), RFIDTag.expires_at.isnot(None), RFIDTag.expires_at <= datetime.now()).all()
    for card in expired_cards:
        card.is_active = False
    if expired_cards:
        db.session.commit()
        app.logger.info('Auto-disabled %s expired authorized card(s).', len(expired_cards))
    return len(expired_cards)

def card_to_dict(card):
    return {'id': card.id, 'uid': reveal_uid(card.uid), 'owner_name': reveal_text(card.owner_name), 'direction': reveal_direction(card.direction), 'is_active': card.is_active, 'is_temporary': bool(getattr(card, 'is_temporary', False)), 'valid_from': card.valid_from.strftime('%Y-%m-%d %H:%M:%S') if getattr(card, 'valid_from', None) else None, 'expires_at': card.expires_at.strftime('%Y-%m-%d %H:%M:%S') if getattr(card, 'expires_at', None) else None, 'created_at': card.created_at.strftime('%Y-%m-%d %H:%M:%S') if getattr(card, 'created_at', None) else None, 'permission_status': card_permission_status(card)}

def security_alert_to_dict(alert):
    return {
        'id': alert.id,
        'timestamp': alert.timestamp.strftime('%Y-%m-%d %H:%M:%S') if alert.timestamp else None,
        'uid': reveal_uid(alert.tag_uid),
        'reader': (reveal_direction(alert.direction) or '--'),
        'wrong_count': reveal_int(alert.wrong_count),
        'card_wrong_count': reveal_int(alert.card_wrong_count),
        'threshold': reveal_int(alert.threshold),
        'window_seconds': reveal_int(alert.window_seconds),
        'alert_duration_seconds': reveal_int(alert.alert_duration_seconds),
        'reason': reveal_text(alert.reason),
    }

def create_access_log(flask_app, uid, access_granted, action):
    with flask_app.app_context():
        normalized_uid = normalize_uid(uid)
        normalized_action = normalize_action(action)
        new_log = AccessLog(tag_uid=protect_uid(normalized_uid), tag_uid_hash=uid_hash(normalized_uid), access_granted=access_granted, action=protect_text(normalized_action), action_hash=action_hash(normalized_action))
        db.session.add(new_log)
        db.session.commit()
        return access_log_to_dict(new_log)

def create_security_alert(flask_app, alert_info):
    if (not alert_info or not alert_info.get('triggered')):
        return None
    with flask_app.app_context():
        uid = normalize_uid(alert_info.get('uid'))
        direction = (normalize_direction(alert_info.get('direction')) or None)
        alert = SecurityAlert(
            tag_uid=protect_uid(uid),
            tag_uid_hash=uid_hash(uid),
            direction=protect_text(direction) if direction else None,
            direction_hash=direction_hash(direction) if direction else None,
            wrong_count=protect_text(alert_info.get('count', 0)),
            card_wrong_count=protect_text(alert_info.get('card_count', 0)),
            threshold=protect_text(alert_info.get('threshold', 0)),
            window_seconds=protect_text(alert_info.get('window_seconds', 0)),
            alert_duration_seconds=protect_text(alert_info.get('duration_seconds', 0)),
            reason=protect_text(alert_info.get('reason', 'Security alert')),
        )
        db.session.add(alert)
        db.session.commit()
        return security_alert_to_dict(alert)

def add_column_if_missing(table_name, existing_columns, column_sql):
    column_name = column_sql.split()[0]
    if column_name not in existing_columns:
        db.session.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column_sql}"))
        existing_columns.add(column_name)
        return None

def ensure_database_schema():
    inspector = inspect(db.engine)
    table_names = set(inspector.get_table_names())
    if 'inventory_items' in table_names:
        columns = {column['name'] for column in inspector.get_columns('inventory_items')}
        add_column_if_missing('inventory_items', columns, 'sku VARCHAR(512)')
        add_column_if_missing('inventory_items', columns, 'sku_hash VARCHAR(64)')
        add_column_if_missing('inventory_items', columns, 'quantity VARCHAR(255)')
        add_column_if_missing('inventory_items', columns, 'unit VARCHAR(255)')
        add_column_if_missing('inventory_items', columns, 'location VARCHAR(512)')
        add_column_if_missing('inventory_items', columns, 'destination VARCHAR(512)')
        add_column_if_missing('inventory_items', columns, 'notes TEXT')
        add_column_if_missing('inventory_items', columns, 'out_rfid_uid VARCHAR(512)')
        add_column_if_missing('inventory_items', columns, 'name_hash VARCHAR(64)')
        add_column_if_missing('inventory_items', columns, 'rfid_uid_hash VARCHAR(64)')
        add_column_if_missing('inventory_items', columns, 'out_rfid_uid_hash VARCHAR(64)')
        add_column_if_missing('inventory_items', columns, 'status_hash VARCHAR(64)')
        add_column_if_missing('inventory_items', columns, 'last_direction_hash VARCHAR(64)')
        add_column_if_missing('inventory_items', columns, 'shipment_id INTEGER')
        add_column_if_missing('inventory_items', columns, 'created_at DATETIME')
    if 'access_logs' in table_names:
        columns = {column['name'] for column in inspector.get_columns('access_logs')}
        add_column_if_missing('access_logs', columns, 'tag_uid_hash VARCHAR(64)')
        add_column_if_missing('access_logs', columns, 'action_hash VARCHAR(64)')
    if 'shipments' in table_names:
        columns = {column['name'] for column in inspector.get_columns('shipments')}
        add_column_if_missing('shipments', columns, 'created_by VARCHAR(512)')
        add_column_if_missing('shipments', columns, 'created_by_hash VARCHAR(64)')
        add_column_if_missing('shipments', columns, 'updated_by VARCHAR(512)')
        add_column_if_missing('shipments', columns, 'updated_by_hash VARCHAR(64)')
    if 'rfid_tags' in table_names:
        columns = {column['name'] for column in inspector.get_columns('rfid_tags')}
        add_column_if_missing('rfid_tags', columns, 'uid_hash VARCHAR(64)')
        add_column_if_missing('rfid_tags', columns, 'owner_name_hash VARCHAR(64)')
        add_column_if_missing('rfid_tags', columns, 'direction VARCHAR(255)')
        add_column_if_missing('rfid_tags', columns, 'direction_hash VARCHAR(64)')
        add_column_if_missing('rfid_tags', columns, 'is_temporary BOOLEAN')
        add_column_if_missing('rfid_tags', columns, 'valid_from DATETIME')
        add_column_if_missing('rfid_tags', columns, 'expires_at DATETIME')
        add_column_if_missing('rfid_tags', columns, 'inventory_item_id INTEGER')
        add_column_if_missing('rfid_tags', columns, 'created_at DATETIME')
    if 'security_alerts' in table_names:
        columns = {column['name'] for column in inspector.get_columns('security_alerts')}
        add_column_if_missing('security_alerts', columns, 'alert_duration_seconds VARCHAR(255)')
    db.session.commit()

def migrate_private_data():
    for item in InventoryItem.query.all():
        plain_name = reveal_text(item.name)
        plain_sku = reveal_text(item.sku) if getattr(item, 'sku', None) else None
        plain_quantity = reveal_text(item.quantity) if getattr(item, 'quantity', None) else None
        plain_unit = reveal_text(item.unit) if getattr(item, 'unit', None) else None
        plain_location = reveal_text(item.location) if getattr(item, 'location', None) else None
        plain_destination = reveal_text(item.destination) if getattr(item, 'destination', None) else None
        plain_notes = reveal_text(item.notes) if getattr(item, 'notes', None) else None
        plain_in_uid = reveal_uid(item.rfid_uid) if item.rfid_uid else None
        plain_out_uid = reveal_uid(item.out_rfid_uid) if item.out_rfid_uid else None
        plain_status = (reveal_status(item.status) or 'IN_WAREHOUSE')
        plain_direction = reveal_direction(item.last_direction) if item.last_direction else None
        item.name = protect_text(plain_name)
        item.name_hash = inventory_record_hash(plain_name, plain_sku, item.id)
        item.sku = protect_text(plain_sku) if plain_sku else None
        item.sku_hash = sku_hash(plain_sku)
        item.quantity = protect_text(plain_quantity) if plain_quantity else None
        item.unit = protect_text(plain_unit) if plain_unit else None
        item.location = protect_text(plain_location) if plain_location else None
        item.destination = protect_text(plain_destination) if plain_destination else None
        item.notes = protect_text(plain_notes) if plain_notes else None
        item.rfid_uid = protect_uid(plain_in_uid) if plain_in_uid else None
        item.rfid_uid_hash = uid_hash(plain_in_uid) if plain_in_uid else None
        item.out_rfid_uid = protect_uid(plain_out_uid) if plain_out_uid else None
        item.out_rfid_uid_hash = uid_hash(plain_out_uid) if plain_out_uid else None
        item.status = protect_text(plain_status)
        item.status_hash = status_hash(plain_status)
        item.last_direction = protect_text(plain_direction) if plain_direction else None
        item.last_direction_hash = direction_hash(plain_direction) if plain_direction else None
    for log in AccessLog.query.all():
        plain_uid = reveal_uid(log.tag_uid)
        plain_action = reveal_action(log.action)
        log.tag_uid = protect_uid(plain_uid)
        log.tag_uid_hash = uid_hash(plain_uid)
        log.action = protect_text(plain_action)
        log.action_hash = action_hash(plain_action)
    for card in RFIDTag.query.all():
        plain_uid = reveal_uid(card.uid)
        plain_owner = reveal_text(card.owner_name) if card.owner_name else None
        plain_direction = reveal_direction(card.direction) if card.direction else 'IN'
        card.uid = protect_uid(plain_uid)
        card.uid_hash = uid_hash(plain_uid)
        card.owner_name = protect_text(plain_owner) if plain_owner else None
        card.owner_name_hash = owner_hash(plain_owner)
        card.direction = protect_text(plain_direction)
        card.direction_hash = direction_hash(plain_direction)
    for setting in SystemSetting.query.all():
        plain_key = reveal_text(setting.setting_key)
        plain_value = reveal_text(setting.setting_value) if setting.setting_value else None
        setting.setting_key = protect_text(plain_key)
        setting.setting_key_hash = setting_key_hash(plain_key)
        setting.setting_value = protect_text(plain_value) if plain_value is not None else None
        setting.setting_value_hash = setting_value_hash(plain_value) if plain_value is not None else None
    for alert in SecurityAlert.query.all():
        plain_uid = reveal_uid(alert.tag_uid)
        plain_direction = reveal_direction(alert.direction) if alert.direction else None
        plain_wrong_count = reveal_text(alert.wrong_count)
        plain_card_wrong_count = reveal_text(alert.card_wrong_count) if alert.card_wrong_count else None
        plain_threshold = reveal_text(alert.threshold)
        plain_window_seconds = reveal_text(alert.window_seconds)
        plain_duration_seconds = reveal_text(alert.alert_duration_seconds) if alert.alert_duration_seconds else None
        plain_reason = reveal_text(alert.reason) if alert.reason else None
        alert.tag_uid = protect_uid(plain_uid)
        alert.tag_uid_hash = uid_hash(plain_uid)
        alert.direction = protect_text(plain_direction) if plain_direction else None
        alert.direction_hash = direction_hash(plain_direction) if plain_direction else None
        alert.wrong_count = protect_text(plain_wrong_count)
        alert.card_wrong_count = protect_text(plain_card_wrong_count) if plain_card_wrong_count is not None else None
        alert.threshold = protect_text(plain_threshold)
        alert.window_seconds = protect_text(plain_window_seconds)
        alert.alert_duration_seconds = protect_text(plain_duration_seconds) if plain_duration_seconds is not None else None
        alert.reason = protect_text(plain_reason) if plain_reason else None
    db.session.commit()

def ensure_inventory_schema():
    ensure_database_schema()

def purge_legacy_seed_cards():
    """Remove old demo cards so installations start with company-owned cards only."""
    removed = 0
    for uid, direction in LEGACY_SEED_CARD_UIDS:
        cards = RFIDTag.query.filter_by(uid_hash=uid_hash(uid), direction_hash=direction_hash(direction)).all()
        for card in cards:
            db.session.delete(card)
            removed += 1
    if removed:
        db.session.commit()
        app.logger.info('Removed %s legacy default RFID card(s).', removed)
        return None

def purge_legacy_seed_inventory_items():
    """Remove old unlinked demo goods without touching company-entered inventory."""
    removed = 0
    for item in InventoryItem.query.all():
        data = inventory_item_to_dict(item)
        has_company_data = any([data.get('rfid_uid'), data.get('out_rfid_uid'), data.get('sku'), data.get('quantity'), data.get('unit'), data.get('location'), data.get('destination'), data.get('notes')])
        if not data.get('name') in LEGACY_SEED_INVENTORY_NAMES:
            continue
        if has_company_data:
            continue
        db.session.delete(item)
        removed += 1
    if removed:
        db.session.commit()
        app.logger.info('Removed %s legacy demo inventory item(s).', removed)
        return None

def purge_unauthorized_inventory_links():
    """Clear inventory card links unless the linked card is valid in Authorized Cards."""
    cleared = 0
    for item in InventoryItem.query.all():
        in_uid = reveal_uid(item.rfid_uid)
        out_uid = reveal_uid(item.out_rfid_uid)
        if in_uid and not get_assignable_authorized_card(in_uid, 'IN'):
            item.rfid_uid = None
            item.rfid_uid_hash = None
            cleared += 1
        if out_uid and not get_assignable_authorized_card(out_uid, 'OUT'):
            item.out_rfid_uid = None
            item.out_rfid_uid_hash = None
            cleared += 1
        if item.rfid_uid:
            continue
        if item.out_rfid_uid:
            continue
        if not reveal_status(item.status) in frozenset({'IN_TRANSIT', 'RECEIVED'}):
            continue
        set_inventory_status(item, 'IN_WAREHOUSE')
    if cleared:
        db.session.commit()
        app.logger.info('Cleared %s unauthorized inventory card link(s).', cleared)
        return None

def clear_admin_card_inventory_scopes():
    """Remove legacy Admin-side item assignments; Inventory owns card-to-item links."""
    scoped_cards = RFIDTag.query.filter(RFIDTag.inventory_item_id.isnot(None)).all()
    for card in scoped_cards:
        card.inventory_item_id = None
    if scoped_cards:
        db.session.commit()
        app.logger.info('Cleared %s legacy Admin card inventory assignment(s).', len(scoped_cards))
        return None

def backfill_authorized_card_created_dates():
    missing_dates = RFIDTag.query.filter(RFIDTag.created_at.is_(None)).all()
    for card in missing_dates:
        card.created_at = datetime.now()
    if missing_dates:
        db.session.commit()
        app.logger.info('Backfilled %s authorized card added date(s).', len(missing_dates))
        return None

def backfill_inventory_created_dates():
    missing_dates = InventoryItem.query.filter(InventoryItem.created_at.is_(None)).all()
    for item in missing_dates:
        item.created_at = (item.last_updated or datetime.now())
    if missing_dates:
        db.session.commit()
        app.logger.info('Backfilled %s inventory created date(s).', len(missing_dates))
        return None

def backfill_shipment_actor_fields():
    missing_actor_shipments = Shipment.query.filter(Shipment.created_by.is_(None)).all()
    for shipment in missing_actor_shipments:
        shipment.created_by = protect_text('Unknown')
        shipment.created_by_hash = username_hash('Unknown')
        shipment.updated_by = protect_text('Unknown')
        shipment.updated_by_hash = username_hash('Unknown')
    if missing_actor_shipments:
        db.session.commit()
        app.logger.info('Backfilled %s shipment actor field(s).', len(missing_actor_shipments))
        return None

def temporary_card_is_linked_to_inventory(uid, direction):
    normalized_uid = normalize_uid(uid)
    normalized_direction = normalize_direction(direction)
    if not normalized_uid or not normalized_direction:
        return False
    lookup_hash = uid_hash(normalized_uid)
    if normalized_direction == 'IN':
        return InventoryItem.query.filter_by(rfid_uid_hash=lookup_hash).first() is not None
    return InventoryItem.query.filter_by(out_rfid_uid_hash=lookup_hash).first() is not None

def is_card_authorized(uid, direction):
    deactivate_expired_authorized_cards()
    maintenance = get_maintenance_config()
    if maintenance['enabled'] and maintenance['disable_gate']:
        return False
    normalized_uid = normalize_uid(uid)
    normalized_direction = normalize_direction(direction)
    card = RFIDTag.query.filter_by(uid_hash=uid_hash(normalized_uid), is_active=True).first()
    if not card:
        return False
    card_direction = reveal_direction(card.direction)
    if card_direction != normalized_direction or not card_is_currently_valid(card):
        return False
    if getattr(card, 'is_temporary', False):
        return temporary_card_is_linked_to_inventory(normalized_uid, normalized_direction)
    return True

def save_authorized_card(uid, direction, owner_name, is_temporary=False, valid_from=None, expires_at=None):
    normalized_uid = normalize_uid(uid)
    normalized_direction = normalize_direction(direction)
    owner_name = str((owner_name or f"{normalized_direction} card")).strip()
    if is_temporary:
        if not valid_from or not expires_at:
            raise ValueError('Temporary cards need a start and end date/time.')
        if expires_at <= valid_from:
            raise ValueError('Temporary card end date/time must be after the start date/time.')
    card = RFIDTag.query.filter_by(uid_hash=uid_hash(normalized_uid)).first()
    if not card:
        card = RFIDTag()
        card.created_at = datetime.now()
        db.session.add(card)
    elif not getattr(card, 'created_at', None):
        card.created_at = datetime.now()
    card.uid = protect_uid(normalized_uid)
    card.uid_hash = uid_hash(normalized_uid)
    card.owner_name = protect_text(owner_name)
    card.owner_name_hash = owner_hash(owner_name)
    card.direction = protect_text(normalized_direction)
    card.direction_hash = direction_hash(normalized_direction)
    card.is_active = True
    card.is_temporary = bool(is_temporary)
    card.valid_from = valid_from_dt if is_temporary else None
    card.expires_at = expires_dt if is_temporary else None
    card.inventory_item_id = None
    db.session.commit()
    return card

def get_active_authorized_card(uid, direction):
    deactivate_expired_authorized_cards()
    normalized_uid = normalize_uid(uid)
    normalized_direction = normalize_direction(direction)
    if not normalized_uid or not normalized_direction:
        return None
    card = RFIDTag.query.filter_by(uid_hash=uid_hash(normalized_uid), is_active=True).first()
    if not card or reveal_direction(card.direction) != normalized_direction:
        return None
    if not card_is_currently_valid(card):
        return None
    return card

def get_assignable_authorized_card(uid, direction):
    deactivate_expired_authorized_cards()
    normalized_uid = normalize_uid(uid)
    normalized_direction = normalize_direction(direction)
    if not normalized_uid or not normalized_direction:
        return None
    card = RFIDTag.query.filter_by(uid_hash=uid_hash(normalized_uid), is_active=True).first()
    if not card or reveal_direction(card.direction) != normalized_direction:
        return None
    if card_is_expired(card):
        return None
    return card

def apply_inventory_links(item, rfid_uid=None, out_rfid_uid=None):
    chosen_uids = [uid for uid in (rfid_uid, out_rfid_uid) if uid]
    chosen_hashes = [uid_hash(uid) for uid in chosen_uids]
    previous_links = {'in_card': reveal_uid(item.rfid_uid), 'out_card': reveal_uid(item.out_rfid_uid)}
    reassigned_items = []
    for previous_item in InventoryItem.query.filter(InventoryItem.id != item.id).all():
        changed = False
        previous_item_links = {'in_card': reveal_uid(previous_item.rfid_uid), 'out_card': reveal_uid(previous_item.out_rfid_uid)}
        if previous_item.rfid_uid_hash in chosen_hashes:
            previous_item.rfid_uid = None
            previous_item.rfid_uid_hash = None
            changed = True
        if previous_item.out_rfid_uid_hash in chosen_hashes:
            previous_item.out_rfid_uid = None
            previous_item.out_rfid_uid_hash = None
            changed = True
        if changed and not previous_item.rfid_uid and not previous_item.out_rfid_uid:
            set_inventory_status(previous_item, 'IN_WAREHOUSE')
        if not changed:
            continue
        reassigned_items.append((previous_item.id, previous_item_links))
    item.rfid_uid = protect_uid(rfid_uid) if rfid_uid else None
    item.rfid_uid_hash = uid_hash(rfid_uid) if rfid_uid else None
    item.out_rfid_uid = protect_uid(out_rfid_uid) if out_rfid_uid else None
    item.out_rfid_uid_hash = uid_hash(out_rfid_uid) if out_rfid_uid else None
    set_inventory_status(item, 'IN_WAREHOUSE')
    db.session.commit()
    linked_item = inventory_item_to_dict(item)
    new_links = {'in_card': linked_item.get('in_rfid_uid'), 'out_card': linked_item.get('out_rfid_uid')}
    for previous_item_id, previous_item_links in reassigned_items:
        create_inventory_event(previous_item_id, 'Cards unlinked', {'reason': 'Card reassigned to another inventory item', **previous_item_links})
    if previous_links != new_links:
        create_inventory_event(item.id, 'Cards linked', {'previous_in_card': previous_links.get('in_card'), 'previous_out_card': previous_links.get('out_card'), 'in_card': new_links.get('in_card'), 'out_card': new_links.get('out_card')})
    return linked_item

def link_inventory_tag(item, uid):
    current_out_uid = reveal_uid(item.out_rfid_uid)
    return link_inventory_cards(item, uid, current_out_uid)

def require_authorized_inventory_card(uid, direction):
    normalized_uid = normalize_optional_uid(uid)
    normalized_direction = normalize_direction(direction)
    if not normalized_uid:
        return None
    if not get_assignable_authorized_card(normalized_uid, normalized_direction):
        raise ValueError(f"{normalized_direction} inventory card must be added and active in Authorized Cards first.")
    return normalized_uid

def link_inventory_cards(item, in_rfid_uid=None, out_rfid_uid=None):
    in_uid = require_authorized_inventory_card(in_rfid_uid, 'IN')
    out_uid = require_authorized_inventory_card(out_rfid_uid, 'OUT')
    item = db.session.get(InventoryItem, item.id)
    return apply_inventory_links(item, in_uid, out_uid)

def available_authorized_cards_by_direction():
    deactivate_expired_authorized_cards()
    cards = {'IN': [], 'OUT': []}
    for card in RFIDTag.query.filter_by(is_active=True).all():
        direction = reveal_direction(card.direction)
        if not direction in cards:
            continue
        if card_is_expired(card):
            continue
        cards[direction].append(card_to_dict(card))
    for direction in cards:
        cards[direction].sort(key=(lambda card: (card.get('owner_name') or '').casefold()))
    return cards

def register_inventory_item(data):
    item_id = (data.get('item_id') or data.get('id'))
    name = str((data.get('name') or '')).strip()
    sku = str((data.get('sku') or '')).strip()
    quantity = str((data.get('quantity') or '')).strip()
    unit = str((data.get('unit') or '')).strip()
    location = str((data.get('location') or '')).strip()
    destination = str((data.get('destination') or '')).strip()
    notes = str((data.get('notes') or '')).strip()
    in_rfid_uid = normalize_optional_uid((data.get('in_rfid_uid') or data.get('rfid_uid')))
    out_rfid_uid = normalize_optional_uid(data.get('out_rfid_uid'))
    if not name:
        raise ValueError('Enter the warehouse item name before saving.')
    item = db.session.get(InventoryItem, item_id) if item_id else None
    if item_id and not item:
        raise LookupError('Inventory item not found.')
    sku_key = sku_hash(sku)
    if sku_key:
        duplicate_sku = InventoryItem.query.filter_by(sku_hash=sku_key).first()
        if duplicate_sku and (not item or duplicate_sku.id != item.id):
            raise ValueError('A warehouse item with this SKU or batch already exists.')
    created = False
    if not item:
        item = InventoryItem()
        db.session.add(item)
        created = True
    item.name = protect_text(name)
    item.sku = protect_text(sku) if sku else None
    item.sku_hash = sku_key
    item.quantity = protect_text(quantity) if quantity else None
    item.unit = protect_text(unit) if unit else None
    item.location = protect_text(location) if location else None
    item.destination = protect_text(destination) if destination else None
    item.notes = protect_text(notes) if notes else None
    if not item.status:
        set_inventory_status(item, 'IN_WAREHOUSE')
    if not getattr(item, 'created_at', None):
        item.created_at = datetime.now()
    db.session.flush()
    item.name_hash = inventory_record_hash(name, sku, item.id)
    db.session.commit()
    saved_item = inventory_item_to_dict(item)
    create_inventory_event(item.id, 'Item registered' if created else 'Item updated', {'name': saved_item.get('name'), 'sku': saved_item.get('sku'), 'quantity': saved_item.get('quantity'), 'unit': saved_item.get('unit'), 'location': saved_item.get('location'), 'destination': saved_item.get('destination'), 'status': saved_item.get('status')})
    if in_rfid_uid or out_rfid_uid:
        item = db.session.get(InventoryItem, item.id)
        return link_inventory_cards(item, in_rfid_uid, out_rfid_uid)
    return saved_item

def update_inventory_for_scan(flask_app, uid, direction, access_granted, access_log_id=None):
    if not access_granted:
        return None
    with flask_app.app_context():
        lookup_hash = uid_hash(uid)
        item = InventoryItem.query.filter_by(rfid_uid_hash=lookup_hash).first() if direction == 'IN' else InventoryItem.query.filter_by(out_rfid_uid_hash=lookup_hash).first()
        if not item:
            return None
        new_status = 'RECEIVED' if direction == 'IN' else 'IN_TRANSIT'
        set_inventory_status(item, new_status, direction)
        db.session.commit()
        item_data = inventory_item_to_dict(item)
        create_inventory_event(item.id, 'Item received' if direction == 'IN' else 'Item sent to delivery', {'card_uid': normalize_uid(uid), 'direction': direction, 'status': item_data.get('status'), 'access_log_id': access_log_id}, actor='Gate')
        return item_data

def process_arduino_line(line, flask_app, ser=None):
    """Parse the serial format printed by rfid_gate.ino and update the site."""
    clean_line = line.strip()
    if not clean_line:
        return None
    print(clean_line)
    add_serial_line(clean_line)
    upper_line = clean_line.upper()
    scan_match = SCAN_LINE_RE.search(clean_line)
    scan_request_match = SCAN_REQUEST_RE.search(clean_line)
    diagnostic_scan_match = DIAGNOSTIC_SCAN_RE.search(clean_line)
    reader_version_match = READER_VERSION_RE.search(clean_line)
    if upper_line.startswith('RFID_GATE_FW:'):
        version = clean_line.split(':', 1)[1].strip()
        firmware_ok = version == FIRMWARE_EXPECTED_VERSION
        update_dashboard_state(connection='connected', firmware_version=version, firmware_ok=firmware_ok, firmware_checked_at=timestamp_now())
        if firmware_ok:
            firmware_warning_sound_state['key'] = ''
            firmware_warning_sound_state['last_at'] = 0.0
            return None
        notify_firmware_warning_on_device(ser, version)
        return None
    if reader_version_match:
        direction, version = reader_version_match.groups()
        direction = normalize_direction(direction)
        version = f"0x{version.upper()}"
        with serial_lock:
            reader_versions = dict((dashboard_state.get('reader_versions') or {}))
        reader_versions[direction] = version
        update_dashboard_state(connection='connected', reader_versions=reader_versions)
        return None
    if upper_line == 'PONG':
        mark_serial_test_response()
        return None
    if diagnostic_scan_match:
        direction, uid = diagnostic_scan_match.groups()
        direction = normalize_direction(direction)
        uid = normalize_uid(uid)
        remember_card_scan(uid, direction)
        update_dashboard_state(connection='connected', goods_status='WAITING', last_scan_granted=None, security_alert_active=False)
        return None
    if scan_match:
        direction, uid, result = scan_match.groups()
        direction = direction.upper()
        uid = normalize_uid(uid)
        remember_card_scan(uid, direction)
        if maintenance_scan_ignored(flask_app, ser, direction, uid):
            return None
        access_granted = result.upper() == 'GRANTED'
        action = 'RECEIVED' if direction == 'IN' else 'SENT'
        if not access_granted:
            action = f"{direction}_DENIED"
        access_log = create_access_log(flask_app, uid, access_granted, action)
        inventory_item = update_inventory_for_scan(flask_app, uid, direction, access_granted, access_log_id=access_log.get('id') if access_log else None)
        with flask_app.app_context():
            alert_info = record_denied_alert_window(uid, direction, access_granted)
            decision_command = serial_decision_command(access_granted, alert_info)
        if ser and alert_info.get('triggered'):
            send_serial_command(ser, decision_command, f"{direction} post-denial alert")
        if access_granted:
            inventory_text = f" for {inventory_item['name']}" if inventory_item else ''
            update_dashboard_state(connection='connected', goods_status=action, last_event=f"Goods {action.lower()}{inventory_text} with card {uid}", last_uid=uid, last_direction=direction, last_correct_uid=uid, last_scan_granted=True, security_alert_active=False)
            return None
        update_dashboard_state(**denied_dashboard_fields(direction, uid, alert_info))
        log_denied_alert(flask_app, alert_info)
        return None
    if scan_request_match:
        direction, uid = scan_request_match.groups()
        direction = normalize_direction(direction)
        uid = normalize_uid(uid)
        remember_card_scan(uid, direction)
        if maintenance_scan_ignored(flask_app, ser, direction, uid):
            return None
        enrollment_request = get_enrollment_request(direction)
        if enrollment_request:
            with flask_app.app_context():
                try:
                    card = save_authorized_card(uid, direction, enrollment_request['owner_name'], is_temporary=enrollment_request.get('is_temporary', False), valid_from=enrollment_request.get('valid_from'), expires_at=enrollment_request.get('expires_at_datetime'))
                    card_error = None
                    if card:
                        card_data = card_to_dict(card)
                except ValueError as exc:
                    card = None
                    card_error = str(exc)
            if not card:
                if ser:
                    send_serial_command(ser, 'DENY', f"{direction} enrollment failed")
                set_scan_feedback('cards', 'error', (card_error or 'Could not add authorized card.'), direction=direction, uid=uid)
                add_serial_line(f"Authorized card enrollment failed for {uid}: {card_error}", 'error')
                return None
            if ser:
                send_serial_command(ser, 'ENROLL', f"{direction} enrollment")
            update_dashboard_state(connection='connected', goods_status='WAITING', last_event=f"Enrolled {direction} card {uid} as {card_data['owner_name']}", last_uid=uid, last_direction=direction, last_correct_uid=uid, last_scan_granted=True)
            set_scan_feedback('cards', 'success', f"{card_data['owner_name']} added successfully.", direction=direction, uid=uid, owner_name=card_data['owner_name'])
            add_serial_line(f"Enrolled {direction} card {uid}", 'system')
            return None
        inventory_card_request = get_inventory_card_read_request()
        if inventory_card_request:
            with flask_app.app_context():
                authorized_card = get_assignable_authorized_card(uid, direction)
            if authorized_card:
                if ser:
                    send_serial_command(ser, 'ENROLL', f"{direction} inventory read-only card scan")
                update_dashboard_state(connection='connected', goods_status='WAITING', last_event=f"Read {direction} card {uid} for goods setup", last_uid=uid, last_direction=direction, last_correct_uid=uid, last_scan_granted=True, security_alert_active=False)
                set_scan_feedback('inventory', 'success', f"{direction} card {uid} selected.", direction=direction, uid=uid, auto_direction=True)
                add_serial_line(f"Read authorized {direction} card {uid} for goods setup", 'system')
                return None
            if ser:
                send_serial_command(ser, 'DENY', f"{direction} inventory read-only card rejected")
            set_scan_feedback('inventory', 'error', f"{direction} card {uid} must be active in Admin before it can be linked.", direction=direction, uid=uid, auto_direction=True)
            add_serial_line(f"Inventory read-only scan rejected for {direction} card {uid}: card is not active in Admin", 'error')
            return None
        inventory_request = get_inventory_scan_request(direction)
        if inventory_request:
            with flask_app.app_context():
                item = db.session.get(InventoryItem, inventory_request['item_id'])
                if not item:
                    linked_item = None
                    link_error = None
                else:
                    current_in_uid = reveal_uid(item.rfid_uid)
                    current_out_uid = reveal_uid(item.out_rfid_uid)
                    try:
                        linked_item = link_inventory_cards(item, uid, current_out_uid) if direction == 'IN' else link_inventory_cards(item, current_in_uid, uid)
                        link_error = None
                    except ValueError as exc:
                        linked_item = None
                        link_error = str(exc)
            if linked_item:
                if ser:
                    send_serial_command(ser, 'ENROLL', f"{direction} inventory authorized-card link")
                update_dashboard_state(connection='connected', goods_status='WAITING', last_event=f"Linked authorized {direction} card {uid} to {linked_item['name']}", last_uid=uid, last_direction=direction, last_correct_uid=uid, last_scan_granted=True)
                set_scan_feedback('inventory', 'success', f"{linked_item['name']} authorized {direction} card linked successfully.", direction=direction, uid=uid, item_id=linked_item['id'], item_name=linked_item['name'])
                add_serial_line(f"Linked authorized {direction} card {uid} to {linked_item['name']}", 'system')
                return None
            if ser:
                send_serial_command(ser, 'DENY', f"{direction} inventory link failed")
            set_scan_feedback('inventory', 'error', (link_error or 'Inventory item was not found. Choose the warehouse item and arm scan again.'), direction=direction, uid=uid, item_id=inventory_request['item_id'], item_name=inventory_request.get('item_name'))
            add_serial_line(f"Inventory authorized-card link failed for {uid}: {(link_error or 'item not found')}", 'error')
            return None
        with flask_app.app_context():
            access_granted = is_card_authorized(uid, direction)
        action = 'RECEIVED' if direction == 'IN' else 'SENT'
        if not access_granted:
            action = f"{direction}_DENIED"
        access_log = create_access_log(flask_app, uid, access_granted, action)
        inventory_item = update_inventory_for_scan(flask_app, uid, direction, access_granted, access_log_id=access_log.get('id') if access_log else None)
        with flask_app.app_context():
            alert_info = record_denied_alert_window(uid, direction, access_granted)
            decision_command = serial_decision_command(access_granted, alert_info)
        if ser:
            send_serial_command(ser, decision_command, f"{direction} access decision")
        if access_granted:
            inventory_text = f" for {inventory_item['name']}" if inventory_item else ''
            update_dashboard_state(connection='connected', goods_status='RECEIVED' if direction == 'IN' else 'SENT', last_event=f"Goods {action.lower()}{inventory_text} with card {uid}", last_uid=uid, last_direction=direction, last_correct_uid=uid, last_scan_granted=True, security_alert_active=False)
            return None
        update_dashboard_state(**denied_dashboard_fields(direction, uid, alert_info))
        log_denied_alert(flask_app, alert_info)
        return None
    if upper_line in frozenset({'RECEIVED', 'SENT'}):
        update_dashboard_state(connection='connected', goods_status=upper_line, last_event=f"Goods {upper_line.lower()}", last_scan_granted=True)
        return None
    if upper_line == 'SYSTEM READY':
        update_dashboard_state(connection='connected', goods_status='WAITING', last_event='Gate controller is ready')
        return None
    if UID_ONLY_RE.match(clean_line):
        uid = normalize_uid(clean_line)
        if maintenance_scan_ignored(flask_app, ser, 'UID', uid):
            return None
        with flask_app.app_context():
            tag = RFIDTag.query.filter_by(uid_hash=uid_hash(uid), is_active=True).first()
            access_granted = tag is not None
            action = 'AUTHORIZED' if access_granted else 'DENIED'
            db.session.add(AccessLog(tag_uid=protect_uid(uid), tag_uid_hash=uid_hash(uid), access_granted=access_granted, action=protect_text(action), action_hash=action_hash(action)))
            db.session.commit()
        with flask_app.app_context():
            alert_info = record_denied_alert_window(uid, 'UID', access_granted)
            decision_command = serial_decision_command(access_granted, alert_info)
        if ser:
            send_serial_command(ser, decision_command, 'UID-only access decision')
        if access_granted:
            update_dashboard_state(connection='connected', goods_status=action, last_event=f"UID-only scan granted for {uid}", last_uid=uid, last_correct_uid=uid, last_scan_granted=True, security_alert_active=False)
            return None
        update_dashboard_state(**denied_dashboard_fields('UID-only', uid, alert_info))
        log_denied_alert(flask_app, alert_info)
        return None
    return None

def read_from_arduino(flask_app):
    """Background thread to constantly listen for RFID scans from Arduino."""
    global serial_current
    while True:
        with serial_control_lock:
            enabled = serial_enabled
            config = dict(serial_config)
            generation = serial_generation
        if not enabled:
            time.sleep(0.5)
        else:
            active_serial = None
            try:
                add_serial_line(f"Connecting to Arduino on {config['port']} at {config['baud_rate']} baud...", 'system')
                update_dashboard_state(connection='connecting', port=config['port'], baud_rate=config['baud_rate'], serial_enabled=True)
                with serial.Serial(config['port'], config['baud_rate'], timeout=1) as ser:
                    with serial_control_lock:
                        if serial_enabled:
                            if serial_generation != generation:
                                with serial_control_lock:
                                    if serial_current is active_serial:
                                        serial_current = None
                            else:
                                serial_current = ser
                                active_serial = ser
                                time.sleep(2)
                                add_serial_line('Serial connection established.', 'system')
                                record_serial_connection_event(flask_app, config, 'Connection successful')
                                update_dashboard_state(connection='connected', port=config['port'], baud_rate=config['baud_rate'], serial_enabled=True, last_event='Serial connection established')
                                notify_connection_success_on_device(ser)
                                last_port_check_at = 0
                                while True:
                                    with serial_control_lock:
                                        if serial_enabled:
                                            if serial_generation != generation:
                                                break
                                    now = time.monotonic()
                                    if (now - last_port_check_at) >= SERIAL_PORT_CHECK_INTERVAL_SECONDS:
                                        last_port_check_at = now
                                        if not is_serial_port_active(config['port']):
                                            raise serial.SerialException(f"{config['port']} is no longer detected by this PC")
                                    raw_line = ser.readline()
                                    if not raw_line:
                                        continue
                                    line = raw_line.decode('utf-8', errors='replace').strip()
                                    process_arduino_line(line, flask_app, ser)
            except Exception as exc:
                with serial_control_lock:
                    ignored_shutdown = (not serial_enabled) or (serial_generation != generation)
                if not ignored_shutdown:
                    with serial_control_lock:
                        if serial_current is active_serial:
                            serial_current = None
                    message = f"Serial Error: {exc}"
                    print(message)
                    flask_app.logger.exception('Serial reader crashed')
                    add_serial_line(message, 'error')
                    had_open_connection = active_serial is not None
                    if had_open_connection:
                        record_serial_connection_event(flask_app, config, 'Connection lost')
                        notify_connection_lost(flask_app, config, f"Arduino disconnected from {config['port']}.")
                    update_dashboard_state(
                        connection='disconnected',
                        port=config['port'],
                        baud_rate=config['baud_rate'],
                        serial_enabled=True,
                        last_event=f"Arduino disconnected from {config['port']}" if had_open_connection else f"Waiting for Arduino on {config['port']}",
                    )
                    time.sleep(3)
            finally:
                with serial_control_lock:
                    if serial_current is active_serial:
                        serial_current = None
        continue

@app.route('/setup', methods=['GET', 'POST'])
def setup():
    """First-time installer wizard for company-specific deployment."""
    if is_setup_complete() and not is_authenticated():
        return redirect(url_for('login'))
    error = None
    generated_password = generate_strong_password()
    if request.method == 'POST':
        company_name = (str((request.form.get('company_name') or '')).strip() or 'Main Warehouse')
        username = normalize_username(request.form.get('username'))
        password = (request.form.get('password') or '')
        password_confirm = (request.form.get('password_confirm') or '')
        try:
            if not has_valid_csrf():
                raise ValueError('Session expired. Please try again.')
            if password != password_confirm:
                raise ValueError('Password confirmation does not match.')
            admin_user = save_user_account(username, password, role='ADMIN', is_active=True)
            set_system_setting('company_name', company_name[:120])
            save_serial_config({'port': (request.form.get('serial_port') or DEFAULT_SERIAL_CONFIG['port']), 'baud_rate': (request.form.get('baud_rate') or DEFAULT_BAUD_RATE)}, event='Installer setup connection saved')
            save_alert_config({'threshold': (request.form.get('alert_threshold') or DEFAULT_DENIED_ALERT_CONFIG['threshold']), 'window_seconds': (request.form.get('alert_window_seconds') or DEFAULT_DENIED_ALERT_CONFIG['window_seconds']), 'cooldown_seconds': (request.form.get('alert_cooldown_seconds') or DEFAULT_DENIED_ALERT_CONFIG['cooldown_seconds']), 'duration_seconds': (request.form.get('alert_duration_seconds') or DEFAULT_DENIED_ALERT_CONFIG['duration_seconds'])})
            smtp_public = save_smtp_settings(request.form)
            notification_rules = {'wrong_scans': truthy_form_value(request.form.get('notification_wrong_scans')), 'connection_lost': truthy_form_value(request.form.get('notification_connection_lost')), 'temporary_card_expiry': truthy_form_value(request.form.get('notification_temporary_card_expiry')), 'temporary_card_expiry_hours': (request.form.get('notification_temporary_card_expiry_hours') or DEFAULT_NOTIFICATION_RULES['temporary_card_expiry_hours']), 'in_transit_overdue': truthy_form_value(request.form.get('notification_in_transit_overdue')), 'in_transit_overdue_hours': (request.form.get('notification_in_transit_overdue_hours') or DEFAULT_NOTIFICATION_RULES['in_transit_overdue_hours']), 'cooldown_minutes': (request.form.get('notification_cooldown_minutes') or DEFAULT_NOTIFICATION_RULES['cooldown_minutes'])}
            save_notification_config({'enabled': truthy_form_value(request.form.get('notifications_enabled')), 'email_to': (request.form.get('notification_email_to') or ''), 'webhook_url': (request.form.get('notification_webhook_url') or ''), 'rules': notification_rules})
            set_system_setting(SETUP_SETTING_KEY, '1')
            create_audit_log('Installer setup completed', {'company_name': company_name, 'admin_user': username, 'smtp_configured': smtp_public['configured'], 'notifications_enabled': truthy_form_value(request.form.get('notifications_enabled'))}, actor=username)
            start_authenticated_session(username, 'ADMIN')
            return redirect(url_for('dashboard'))
        except (TypeError, ValueError) as exc:
            error = str(exc)
    return render_template('setup.html', csrf_token=get_csrf_token(), error=error, generated_password=generated_password, default_port=DEFAULT_SERIAL_CONFIG['port'], serial_port_options=build_serial_port_options(DEFAULT_SERIAL_CONFIG['port']), default_baud=DEFAULT_BAUD_RATE, standard_baud_rates=STANDARD_BAUD_RATES, defaults=DEFAULT_DENIED_ALERT_CONFIG, smtp=get_smtp_config(public=True), notifications=get_notification_config(public=False), notification_defaults=DEFAULT_NOTIFICATION_RULES)

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Admin login for the gate dashboard."""
    if not is_setup_complete() and request.method == 'GET':
        return redirect(url_for('setup'))
    error = None
    next_url = safe_next_url((request.args.get('next') or request.form.get('next')))
    if request.method == 'POST':
        client_key = get_client_key()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        authenticated_user = None
        if not has_valid_csrf():
            error = 'Session expired. Please try again.'
        elif is_login_limited(client_key):
            error = 'Too many failed attempts. Please wait and try again.'
        else:
            authenticated_user = authenticate_user(username, password)
            if authenticated_user:
                if isinstance(authenticated_user, dict):
                    start_authenticated_session(authenticated_user['username'], authenticated_user['role'])
                else:
                    user_data = user_to_dict(authenticated_user)
                    start_authenticated_session(user_data['username'], user_data['role'])
                clear_failed_logins(client_key)
                create_audit_log('Login succeeded', {'username': session.get('username'), 'username_hash': username_hash(session.get('username')), 'client': client_key, 'role': session.get('role')}, actor=session.get('username'))
                app.logger.info('Login succeeded for %s from %s', username, client_key)
                return redirect(next_url)
            record_failed_login(client_key)
            create_audit_log('Login failed', {'username': username, 'username_hash': username_hash(username), 'client': client_key}, actor='system')
            app.logger.warning('Login failed for %s from %s', (username or '<blank>'), client_key)
            error = 'Invalid username or password.'
    return render_template('login.html', csrf_token=get_csrf_token(), next_url=next_url, error=error, app_env=APP_ENV, setup_complete=is_setup_complete())

@app.route('/logout', methods=['POST'])
def logout():
    username = session.get('username', '<unknown>')
    create_audit_log('Logout', {'username': username, 'username_hash': username_hash(username)}, actor=username)
    session.clear()
    app.logger.info('Admin logged out: %s', username)
    return redirect(url_for('login'))

@app.route('/health')
def health():
    return jsonify({'status': 'ok'})

@app.route('/api/system')
def get_system_config_api():
    return jsonify(get_public_system_config())

@app.route('/api/health/dashboard')
def get_health_dashboard_api():
    return jsonify(health_dashboard_payload())

@app.route('/api/security/alerts/dismiss', methods=['POST'])
@role_required('ADMIN')
def dismiss_security_alert_api():
    data = (request.get_json(silent=True) or {})
    alert = db.session.get(SecurityAlert, data.get('alert_id'))
    if not alert:
        return (jsonify({'error': 'Security alert not found.'}), 404)
    if alert.id in get_dismissed_security_alert_ids():
        return jsonify({'ok': True, 'message': 'Security alert was already dismissed.'})
    details = security_alert_to_dict(alert)
    create_audit_log('Security alert dismissed', {'alert_id': alert.id, 'alert_timestamp': details.get('timestamp'), 'reader': details.get('reader'), 'uid_hash': alert.tag_uid_hash, 'wrong_count': details.get('wrong_count'), 'card_wrong_count': details.get('card_wrong_count')})
    return jsonify({'ok': True, 'message': 'Security alert dismissal recorded.'})

@app.route('/api/users')
@role_required('ADMIN')
def get_users_api():
    current = current_user_account()
    users = [{**user_to_dict(user), 'is_current_user': bool((current and current.id == user.id))} for user in UserAccount.query.order_by(UserAccount.id.asc()).all()]
    return jsonify({'users': users, 'current_user_id': current.id if current else None, 'current_role': current_user_role()})

@app.route('/api/users/activity')
@role_required('ADMIN')
def get_user_activity_api():
    return jsonify({'activity': get_user_activity(), 'audit_integrity': public_audit_integrity()})

@app.route('/api/users', methods=['POST'])
@role_required('ADMIN')
def save_user_api():
    data = (request.get_json(silent=True) or {})
    password = (data.get('password') or None)
    password_confirm = (data.get('password_confirm') or None)
    if (password or password_confirm) and password != password_confirm:
        return (jsonify({'error': 'Password confirmation does not match.'}), 400)
    normalized_username = normalize_username(data.get('username'))
    existing = UserAccount.query.filter_by(username_hash=username_hash(normalized_username)).first() if normalized_username else None
    current = current_user_account()
    requested_role = normalize_role((data.get('role') or 'OPERATOR'))
    requested_active = bool(data.get('is_active', True))
    if existing and current and existing.id == current.id and (requested_role != 'ADMIN' or not requested_active):
        return (jsonify({'error': 'You cannot remove admin access from your own signed-in account.'}), 400)
    if existing and user_is_admin(existing) and existing.is_active and (requested_role != 'ADMIN' or not requested_active) and active_admin_count(exclude_user_id=existing.id) < 1:
        return (jsonify({'error': 'At least one active admin account must remain.'}), 400)
    try:
        user = save_user_account(normalized_username, password=password, role=requested_role, is_active=requested_active)
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        return jsonify(user_to_dict(user))

@app.route('/api/users/toggle', methods=['POST'])
@role_required('ADMIN')
def toggle_user_api():
    data = (request.get_json(silent=True) or {})
    user = db.session.get(UserAccount, data.get('user_id'))
    requested_active = bool(data.get('is_active'))
    guard_error = user_management_guard(user, requested_active=requested_active)
    if guard_error:
        if user:
            return (jsonify({'error': guard_error}), 400)
        return (jsonify({'error': guard_error}), 404)
    previous_active = bool(user.is_active)
    role = normalize_role(reveal_text(user.role))
    target_username = reveal_text(user.username)
    user.is_active = requested_active
    db.session.commit()
    create_audit_log('User account reactivated' if requested_active else 'User account suspended', {'target_user_id': user.id, 'target_username': target_username, 'target_username_hash': user.username_hash, 'role': role, 'previous_active': previous_active, 'is_active': requested_active})
    return jsonify(user_to_dict(user))

@app.route('/api/users/delete', methods=['POST'])
@role_required('ADMIN')
def delete_user_api():
    data = (request.get_json(silent=True) or {})
    user = db.session.get(UserAccount, data.get('user_id'))
    guard_error = user_management_guard(user, deleting=True)
    if guard_error:
        if user:
            return (jsonify({'error': guard_error}), 400)
        return (jsonify({'error': guard_error}), 404)
    details = {
        'target_user_id': user.id,
        'target_username': reveal_text(user.username),
        'target_username_hash': user.username_hash,
        'role': normalize_role(reveal_text(user.role)),
        'was_active': bool(user.is_active),
        'created_at': user.created_at.strftime('%Y-%m-%d %H:%M:%S') if user.created_at else None,
        'last_login_at': user.last_login_at.strftime('%Y-%m-%d %H:%M:%S') if user.last_login_at else None,
    }
    db.session.delete(user)
    db.session.commit()
    create_audit_log('User account deleted', details)
    return jsonify({'ok': True})

@app.route('/api/shipments')
def get_shipments_api():
    shipments = [shipment_to_dict(shipment) for shipment in Shipment.query.order_by(Shipment.updated_at.desc()).all()]
    return jsonify({'shipments': shipments, 'items': [inventory_item_to_dict(item) for item in InventoryItem.query.order_by(InventoryItem.id.asc()).all()]})

@app.route('/api/shipments', methods=['POST'])
@role_required('OPERATOR')
def save_shipment_api():
    data = (request.get_json(silent=True) or {})
    try:
        shipment = save_shipment(data)
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        return jsonify(shipment)

@app.route('/api/shipments/<int:shipment_id>/timeline')
def get_shipment_timeline_api(shipment_id):
    shipment = db.session.get(Shipment, shipment_id)
    if not shipment:
        return (jsonify({'error': 'Shipment not found.'}), 404)
    return jsonify({'shipment': shipment_to_dict(shipment), 'timeline': shipment_timeline_for_shipment(shipment)})

@app.route('/api/shipments/<int:shipment_id>/document')
def get_shipment_document_api(shipment_id):
    shipment = db.session.get(Shipment, shipment_id)
    if not shipment:
        return (jsonify({'error': 'Shipment not found.'}), 404)
    try:
        pdf_bytes = shipment_document_pdf(shipment)
    except RuntimeError as exc:
        return (jsonify({'error': str(exc)}), 503)
    else:
        shipment_data = shipment_to_dict(shipment)
        if not shipment_data.get('reference'):
            shipment_data.get('reference')
        if not re.sub('[^A-Za-z0-9_.-]+', '-', str(shipment.id)).strip('-'):
            re.sub('[^A-Za-z0-9_.-]+', '-', str(shipment.id)).strip('-')
        reference = str(shipment.id)
        create_audit_log('Shipment document exported', {'shipment_id': shipment.id, 'reference': shipment_data.get('reference'), 'item_count': shipment_data.get('item_count')})
        return Response(pdf_bytes, mimetype='application/pdf', headers={'Content-Disposition': f"attachment; filename=\"shipment-{reference}.pdf\""})

@app.route('/api/reports/daily')
def get_daily_warehouse_report_api():
    return jsonify(daily_warehouse_report(request.args.get('date')))

@app.route('/api/system/maintenance', methods=['POST'])
@role_required('ADMIN')
def save_maintenance_api():
    return jsonify(save_maintenance_config((request.get_json(silent=True) or {})))

@app.route('/api/system/maintenance/history')
@role_required('ADMIN')
def get_maintenance_history_api():
    return jsonify({'history': get_maintenance_history(), 'audit_integrity': public_audit_integrity()})

@app.route('/api/system/maintenance/report')
@role_required('ADMIN')
def get_maintenance_report_api():
    return jsonify(maintenance_proof_report())

@app.route('/api/system/maintenance/report/export')
@role_required('ADMIN')
def export_maintenance_report_api():
    report = maintenance_proof_report(limit=200)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['state', 'reason', 'started_at', 'ended_at', 'started_by', 'ended_by', 'duration_minutes', 'gate_disabled', 'alerts_disabled', 'diagnostic_count', 'diagnostics_passed', 'diagnostics_failed'])
    for session_item in report['sessions']:
        writer.writerow([
            (session_item.get('state') or ''),
            (session_item.get('reason') or ''),
            (session_item.get('started_at') or ''),
            (session_item.get('ended_at') or ''),
            (session_item.get('started_by') or ''),
            (session_item.get('ended_by') or ''),
            (session_item.get('duration_minutes') or 0),
            'yes' if session_item.get('gate_disabled') else 'no',
            'yes' if session_item.get('alerts_disabled') else 'no',
            (session_item.get('diagnostic_count') or 0),
            (session_item.get('diagnostics_passed') or 0),
            (session_item.get('diagnostics_failed') or 0),
        ])
    filename = f"rfid-gate-maintenance-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"
    return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': f"attachment; filename=\"{filename}\""})

@app.route('/api/system/shutdown', methods=['POST'])
@role_required('ADMIN')
def shutdown_local_server_api():
    if not is_local_request():
        return (jsonify({'error': 'Local server shutdown is only allowed from localhost.'}), 403)
    create_audit_log('Local server shutdown requested', {'remote_addr': request.remote_addr, 'host': request.host})
    add_serial_line('Local server shutdown requested by admin.', 'system')
    stop_process_after_response()
    return jsonify({'ok': True, 'message': 'Local server is shutting down. Start DockGuard again when needed.'})

@app.route('/api/notifications', methods=['GET'])
@role_required('ADMIN')
def get_notifications_api():
    return jsonify(get_notification_config(public=False))

@app.route('/api/notifications', methods=['POST'])
@role_required('ADMIN')
def save_notifications_api():
    try:
        return jsonify(save_notification_config((request.get_json(silent=True) or {})))
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)

@app.route('/api/notifications/test', methods=['POST'])
@role_required('ADMIN')
def test_notifications_api():
    result = send_notification_event('DockGuard notification test', 'The notification channel is reachable from the DockGuard web app.', severity='test', payload={'requested_by': session.get('username')})
    return jsonify(result)

@app.route('/api/backup/export')
@role_required('ADMIN')
def export_backup_api():
    document = encrypted_backup_document()
    create_audit_log('Encrypted backup exported', {'exported_at': document.get('created_at'), 'format': document.get('format'), 'version': document.get('version')})
    filename = f"dockguard-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    return Response(json.dumps(document, indent=2), mimetype='application/json', headers={'Content-Disposition': f"attachment; filename=\"{filename}\""})

@app.route('/api/backup/restore', methods=['POST'])
@role_required('ADMIN')
def restore_backup_api():
    data = (request.get_json(silent=True) or {})
    try:
        payload = restore_backup_document(data)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        if not payload.get('users'):
            payload.get('users')
        if not payload.get('cards'):
            payload.get('cards')
        if not payload.get('inventory'):
            payload.get('inventory')
        if not payload.get('shipments'):
            payload.get('shipments')
        return jsonify({'ok': True, 'restored_at': timestamp_now(), 'users': len([]), 'cards': len([]), 'inventory': len([]), 'shipments': len([])})

@app.route('/api/audit/logs')
@exact_role_required('AUDITOR')
def get_audit_logs_api():
    entries = AuditLog.query.order_by(AuditLog.id.desc()).all()
    return jsonify({'logs': [audit_log_to_dict(entry) for entry in entries], 'audit_integrity': public_audit_integrity(), 'total': len(entries)})

@app.route('/api/audit/replay')
@exact_role_required('AUDITOR')
def get_audit_replay_api():
    start_at = parse_optional_local_datetime(request.args.get('start'))
    end_at = parse_optional_local_datetime(request.args.get('end'))
    if start_at and end_at and end_at < start_at:
        return (jsonify({'error': 'Replay end time must be after start time.'}), 400)
    return jsonify(audit_replay_payload(start_at=start_at, end_at=end_at, event_filter=request.args.get('event'), actor_filter=request.args.get('actor'), limit=(request.args.get('limit') or 250)))

@app.route('/api/audit/export')
@exact_role_required('AUDITOR')
def export_audit_api():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['id', 'timestamp', 'event', 'actor', 'details_json', 'previous_hash', 'chain_hash', 'proof'])
    for entry in AuditLog.query.order_by(AuditLog.id.asc()).all():
        row = audit_log_to_dict(entry, include_proof=True)
        writer.writerow([row['id'], row['timestamp'], row['event'], row['actor'], json.dumps((row.get('details') or {}), sort_keys=True), (row.get('previous_hash') or ''), (row.get('chain_hash') or ''), (row.get('proof') or '')])
    filename = f"rfid-gate-audit-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"
    return Response(output.getvalue(), mimetype='text/csv', headers={'Content-Disposition': f"attachment; filename=\"{filename}\""})

@app.route('/api/audit/package')
@exact_role_required('AUDITOR')
def export_signed_audit_package_api():
    document = signed_audit_package_document()
    signature = (document.get('signature') or {})
    record_count = len(((document.get('package') or {}).get('records') or []))
    create_audit_log('Signed audit package exported', {'records': record_count, 'payload_sha256': signature.get('payload_sha256'), 'public_key_sha256': signature.get('public_key_sha256'), 'algorithm': signature.get('algorithm')})
    filename = f"dockguard-signed-audit-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    return Response(json.dumps(document, indent=2, sort_keys=True, default=str), mimetype='application/json', headers={'Content-Disposition': f"attachment; filename=\"{filename}\""})

@app.route('/')
def dashboard():
    """Renders the main web interface."""
    return render_template('index.html', csrf_token=get_csrf_token(), admin_username=session.get('username', 'admin'), user_role=current_user_role(), company_name=(get_system_setting('company_name') or 'Main Warehouse'), dashboard_refresh_ms=(get_dashboard_refresh_seconds() * 1000))

@app.route('/connection')
@role_required('ADMIN')
def connection_page():
    """Renders the Arduino connection management page."""
    return render_template('connection.html', csrf_token=get_csrf_token(), admin_username=session.get('username', 'admin'), user_role=current_user_role(), company_name=(get_system_setting('company_name') or 'Main Warehouse'))

@app.route('/settings')
@role_required('ADMIN')
def settings_page():
    """Renders the admin settings hub."""
    return render_template('settings.html', csrf_token=get_csrf_token(), admin_username=session.get('username', 'admin'), user_role=current_user_role(), company_name=(get_system_setting('company_name') or 'Main Warehouse'))

@app.route('/settings/general')
def general_settings_page():
    """Renders the general application settings page."""
    user_role = current_user_role()
    return render_template('general_settings.html', csrf_token=get_csrf_token(), admin_username=session.get('username', 'admin'), user_role=user_role, can_edit_general=user_role == 'ADMIN', company_name=(get_system_setting('company_name') or 'Main Warehouse'), app_version=APP_VERSION)

@app.route('/alerts')
@role_required('ADMIN')
def alert_settings_page():
    """Renders the security alert settings page."""
    return render_template('alerts.html', csrf_token=get_csrf_token(), admin_username=session.get('username', 'admin'), user_role=current_user_role(), company_name=(get_system_setting('company_name') or 'Main Warehouse'))

@app.route('/api/logs')
def get_logs():
    """API endpoint to fetch real-time logs for the dashboard."""
    if is_demo_mode_enabled():
        return jsonify(demo_logs_payload())
    logs = AccessLog.query.order_by(AccessLog.timestamp.desc()).limit(20).all()
    return jsonify([access_log_to_dict(log) for log in logs])

@app.route('/api/stats')
def get_stats():
    """API endpoint to fetch total counts for the dashboard."""
    if is_demo_mode_enabled():
        return jsonify(demo_stats_payload())
    now = datetime.now()
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    total_granted = AccessLog.query.filter_by(access_granted=True).count()
    total_denied = AccessLog.query.filter_by(access_granted=False).count()
    total_sent = AccessLog.query.filter_by(action_hash=action_hash('SENT')).count()
    total_received = AccessLog.query.filter_by(action_hash=action_hash('RECEIVED')).count()
    total_scans = total_granted + total_denied
    logs_today = AccessLog.query.filter(AccessLog.timestamp >= today_start).all()
    received_today = sum((1 for log in logs_today if reveal_action(log.action) == 'RECEIVED'))
    sent_today = sum((1 for log in logs_today if reveal_action(log.action) == 'SENT'))
    denied_today = sum((1 for log in logs_today if not log.access_granted))
    wrong_scans_by_hour = [{'hour': hour, 'denied': 0} for hour in range(24)]
    for log in logs_today:
        if log.access_granted:
            continue
        if not log.timestamp:
            continue
        wrong_scans_by_hour[log.timestamp.hour]['denied'] += 1
    inventory_items = [inventory_item_to_dict(item) for item in InventoryItem.query.all()]
    raw_inventory_items = InventoryItem.query.all()
    in_transit_count = sum((1 for item in inventory_items if item.get('status') == 'IN_TRANSIT'))
    in_warehouse_dates = [item.created_at for item in raw_inventory_items if reveal_status(item.status) in frozenset({'IN_WAREHOUSE', 'RECEIVED'}) if item.created_at]
    avg_warehouse_hours = round(sum((((now - dt).total_seconds() / 3600) for dt in in_warehouse_dates)) / len(in_warehouse_dates), 1) if in_warehouse_dates else 0
    overdue_hours = get_notification_rules()['in_transit_overdue_hours']
    overdue_cutoff = (now - timedelta(hours=overdue_hours))
    overdue_in_transit = sum((1 for item in raw_inventory_items if reveal_status(item.status) == 'IN_TRANSIT' if item.last_updated if item.last_updated <= overdue_cutoff))
    return jsonify({'total': total_scans, 'granted': total_granted, 'denied': total_denied, 'sent': total_sent, 'received': total_received, 'kpis': {'received_today': received_today, 'sent_today': sent_today, 'denied_today': denied_today, 'in_transit': in_transit_count, 'average_warehouse_hours': avg_warehouse_hours, 'overdue_in_transit': overdue_in_transit, 'overdue_threshold_hours': overdue_hours, 'wrong_scans_by_hour': wrong_scans_by_hour}})

@app.route('/api/security')
def get_security_dashboard():
    """Summarize scan attempts and suspicious access behavior."""
    logs = AccessLog.query.order_by(AccessLog.timestamp.desc()).limit(2000).all()
    alert_events = SecurityAlert.query.order_by(SecurityAlert.timestamp.desc()).limit(12).all()
    now = datetime.now()
    total_attempts = len(logs)
    denied_logs = [log for log in logs if not (log.access_granted)]
    granted_logs = [log for log in logs if log.access_granted]
    denied_attempts = len(denied_logs)
    granted_attempts = len(granted_logs)
    denied_rate = round(((denied_attempts / total_attempts) * 100), 1) if total_attempts else 0
    def log_action(log):
        return (reveal_action(log.action) or 'UNKNOWN')

    def action_reader(action):
        action = str((action or '')).upper()
        if (action.startswith('OUT') or action == 'SENT'):
            return 'OUT'
        if (action.startswith('IN') or action == 'RECEIVED'):
            return 'IN'
        return '--'

    def window_summary(minutes):
        cutoff = (now - timedelta(minutes=minutes))
        window_logs = [log for log in logs if log.timestamp if log.timestamp >= cutoff]
        window_denied = [log for log in window_logs if not (log.access_granted)]
        total = len(window_logs)
        denied = len(window_denied)
        if total:
            return {'minutes': minutes, 'attempts': total, 'granted': (total - denied), 'denied': denied, 'denied_rate': round(((denied / total) * 100), 1)}
        return {'minutes': minutes, 'attempts': total, 'granted': (total - denied), 'denied': denied, 'denied_rate': 0}

    def clamp_score(value, minimum=0, maximum=100):
        return max(minimum, min(maximum, value))

    def pct(value):
        return round((value * 100), 1)

    def safe_rate(count, total):
        if total:
            return count / total
        return 0

    def level_for_score(score, max_score):
        ratio = (score / max(max_score, 1))
        if ratio >= 0.7:
            return 'HIGH'
        if ratio > 0.22:
            return 'MEDIUM'
        return 'LOW'

    def factor(name, score, max_score, signal, detail, baseline=None, observed=None, confidence=None):
        rounded_score = int(round(clamp_score(score, 0, max_score)))
        row = {'name': name, 'score': rounded_score, 'max_score': max_score, 'signal': signal, 'detail': detail, 'level': level_for_score(rounded_score, max_score)}
        if baseline is not None:
            row['baseline'] = baseline
        if observed is not None:
            row['observed'] = observed
        if confidence is not None:
            row['confidence'] = int(round(clamp_score(confidence)))
        return row

    windows = {'last_5m': window_summary(5), 'last_15m': window_summary(15), 'last_30m': window_summary(30), 'last_24h': window_summary(1440)}
    recent_denied_count = windows['last_30m']['denied']
    alert_event_count_24h = SecurityAlert.query.filter(SecurityAlert.timestamp >= (now - timedelta(hours=24))).count()
    denied_counter = Counter(((log.tag_uid_hash or reveal_uid(log.tag_uid)) for log in denied_logs))
    latest_denied_by_uid = {}
    for log in denied_logs:
        uid_key = (log.tag_uid_hash or reveal_uid(log.tag_uid))
        latest_denied_by_uid.setdefault(uid_key, log)
    repeated_cards = []
    for uid_key, attempts in denied_counter.items():
        if attempts < 2:
            continue
        log = latest_denied_by_uid[uid_key]
        repeated_cards.append({'uid': reveal_uid(log.tag_uid), 'attempts': attempts, 'last_seen': log.timestamp.strftime('%Y-%m-%d %H:%M:%S') if log.timestamp else None, 'last_action': log_action(log)})
    repeated_cards = sorted(repeated_cards, key=(lambda item: item['attempts']), reverse=True)[:8]
    action_counts = Counter((log_action(log) for log in logs))
    activity_breakdown = [{'action': action, 'count': count, 'percent': round(((count / total_attempts) * 100), 1) if total_attempts else 0} for action, count in action_counts.most_common()]
    reader_stats = {'IN': {'reader': 'IN', 'attempts': 0, 'granted': 0, 'denied': 0}, 'OUT': {'reader': 'OUT', 'attempts': 0, 'granted': 0, 'denied': 0}, '--': {'reader': '--', 'attempts': 0, 'granted': 0, 'denied': 0}}
    for log in logs:
        reader = action_reader(log_action(log))
        row = reader_stats.setdefault(reader, {'reader': reader, 'attempts': 0, 'granted': 0, 'denied': 0})
        row['attempts'] += 1
        if log.access_granted:
            row['granted'] += 1
        else:
            row['denied'] += 1
    reader_breakdown = []
    for row in reader_stats.values():
        if not row['attempts']:
            continue
        row = dict(row)
        row['denied_rate'] = round(((row['denied'] / row['attempts']) * 100), 1)
        reader_breakdown.append(row)
    baseline_cutoff = (now - timedelta(minutes=30))
    baseline_logs = [log for log in logs if log.timestamp if log.timestamp < baseline_cutoff]
    baseline_attempts = len(baseline_logs)
    baseline_denied = len([log for log in baseline_logs if not (log.access_granted)])
    baseline_rate = ((baseline_denied + 1) / (baseline_attempts + 12)) if baseline_attempts else 0.03
    recent_attempts_30m = windows['last_30m']['attempts']
    recent_rate_30m = safe_rate(windows['last_30m']['denied'], recent_attempts_30m)
    anomaly_ratio = (recent_rate_30m / max(baseline_rate, 0.02))
    dated_logs = [log for log in logs if log.timestamp]
    if baseline_logs:
        oldest_baseline = min((log.timestamp for log in baseline_logs))
        baseline_hours = max(((baseline_cutoff - oldest_baseline).total_seconds() / 3600), 0.5)
    else:
        baseline_hours = 0.5
    expected_denied_per_hour = (baseline_denied / baseline_hours) if baseline_attempts else 0.4
    expected_denied_30m = max(0.2, (expected_denied_per_hour * 0.5))
    burst_over_expected = (recent_denied_count / expected_denied_30m) if expected_denied_30m else 0
    max_repeat_denied = repeated_cards[0]['attempts'] if repeated_cards else 0
    top_repeat_share = (max_repeat_denied / denied_attempts) if denied_attempts else 0
    consecutive_denied_streak = 0
    for log in logs:
        if log.access_granted:
            break
        consecutive_denied_streak += 1
    denied_by_reader = Counter((action_reader(log_action(log)) for log in denied_logs))
    dominant_reader, dominant_reader_denied = denied_by_reader.most_common(1)[0] if denied_by_reader else ('--', 0)
    dominant_reader_share_value = safe_rate(dominant_reader_denied, denied_attempts)
    dominant_reader_share = round((dominant_reader_share_value * 100), 1)
    reader_attempts = Counter((action_reader(log_action(log)) for log in logs))
    dominant_reader_attempt_share = safe_rate(reader_attempts.get(dominant_reader, 0), total_attempts)
    reader_skew_delta = max(0, (dominant_reader_share_value - dominant_reader_attempt_share))
    recent_alert_count_30m = SecurityAlert.query.filter(SecurityAlert.timestamp >= (now - timedelta(minutes=30))).count()
    with serial_lock:
        connection_state = dashboard_state.get('connection', 'starting')
    audit_integrity = public_audit_integrity()
    conn_score = 12 if not audit_integrity.get('valid') else (10 if str(connection_state).lower() == 'disconnected' else (5 if str(connection_state).lower() == 'connecting' else 0))
    conn_signal = 'Audit chain warning' if not audit_integrity.get('valid') else str(connection_state).title()
    risk_factors = [
        factor(
            'Adaptive denial anomaly',
            min(28, max(0, (anomaly_ratio - 1.2) * 8)) if recent_attempts_30m else 0,
            28,
            f"{round(recent_rate_30m * 100, 1)}% recent denied vs {round(baseline_rate * 100, 1)}% learned baseline",
            'Learns the normal denial rate from older activity and flags recent windows that rise above that baseline.',
            baseline=f"{round(baseline_rate * 100, 1)}%",
            observed=f"{round(recent_rate_30m * 100, 1)}%",
        ),
        factor(
            'Burst velocity',
            min(22, max(0, (burst_over_expected - 1.5) * 6)) if recent_denied_count else 0,
            22,
            f"{recent_denied_count} denied in 30 min; expected about {round(expected_denied_30m, 1)}",
            'Compares the current denial velocity with the learned hourly pace to catch fast attack bursts.',
            baseline=f"{round(expected_denied_per_hour, 1)} denied/hr",
            observed=f"{round(burst_over_expected, 1)}x expected",
        ),
        factor(
            'RFID identity clustering',
            min(20, (max_repeat_denied * 4) + (consecutive_denied_streak * 2)) if max_repeat_denied >= 2 else min(10, consecutive_denied_streak * 2),
            20,
            f"{max_repeat_denied} denials from one card; {consecutive_denied_streak} latest denied streak",
            'Scores repeated failures from the same UID and consecutive failed scans, which are stronger signals than random mistakes.',
            observed=f"{round(top_repeat_share * 100, 1)}% of denials",
        ),
        factor(
            'Reader-side skew',
            min(12, reader_skew_delta * 20) if dominant_reader_denied >= 3 else 0,
            12,
            f"{dominant_reader_share}% of denials on {dominant_reader} reader",
            'Learns whether IN or OUT normally carries traffic, then flags denials that concentrate on one side of the gate.',
            baseline=f"{round(dominant_reader_attempt_share * 100, 1)}% traffic share",
            observed=f"{dominant_reader_share}% denial share",
        ),
        factor(
            'Alert momentum',
            ((recent_alert_count_30m * 9) + (alert_event_count_24h * 3)),
            18,
            f"{recent_alert_count_30m} recent alert(s), {alert_event_count_24h} in 24 hr",
            'Weights buzzer-triggering alert windows heavily because they already passed the repeated-card threshold.',
            observed=f"{recent_alert_count_30m} in 30 min",
        ),
        factor(
            'Connection and audit integrity',
            conn_score,
            12,
            conn_signal,
            'Adds operational risk when the Arduino link is unavailable or the tamper-evident audit chain fails verification.',
            observed=f"{audit_integrity.get('checked', 0)} audit event(s) checked",
        ),
    ]
    raw_risk_score = min(sum((row['score'] for row in risk_factors)), 100)
    confidence = int(round(clamp_score((((18 + (min(total_attempts, 160) * 0.28)) + (min(baseline_attempts, 360) * 0.12)) + (min(len(dated_logs), 500) * 0.04)))))
    confidence_multiplier = (0.72 + ((confidence / 100) * 0.28))
    risk_score = int(round((raw_risk_score * confidence_multiplier)))
    if confidence < 35 and raw_risk_score < 55:
        risk_score = min(risk_score, 28)
    risk_level = 'HIGH' if risk_score >= 65 else ('MEDIUM' if risk_score >= 30 else 'LOW')
    learning_state = 'Learning' if confidence < 45 else ('Calibrating' if confidence < 70 else 'Stable')
    model_profile = {
        'name': 'Adaptive Weighted Risk Engine',
        'version': 'v2.0',
        'learning_state': learning_state,
        'confidence': confidence,
        'raw_score': int(round(raw_risk_score)),
        'adjusted_score': risk_score,
        'baseline_attempts': baseline_attempts,
        'baseline_denied_rate': round(baseline_rate * 100, 1),
        'expected_denied_per_hour': round(expected_denied_per_hour, 2),
        'sample_size': total_attempts,
        'notes': 'Learning from local access history; scores are confidence-adjusted until enough baseline activity exists.' if learning_state != 'Stable' else 'Baseline is stable enough for full adaptive weighting.',
    }
    alerts = []
    for factor in risk_factors:
        if factor['score'] <= 0:
            continue
        alerts.append({'level': factor['level'], 'title': factor['name'], 'detail': f"{factor['signal']}. {factor['detail']}"})
    if not alerts:
        alerts.append({'level': 'LOW', 'title': 'No suspicious scan pattern detected', 'detail': 'The latest access logs do not show repeated denied cards, denial spikes, or connection risk.'})
    recent_denied_attempts = []
    for log in denied_logs[:12]:
        action = log_action(log)
        recent_denied_attempts.append({
            'timestamp': log.timestamp.strftime('%Y-%m-%d %H:%M:%S') if log.timestamp else None,
            'uid': reveal_uid(log.tag_uid),
            'reader': action_reader(action),
            'action': action,
        })
    last_log = access_log_to_dict(logs[0]) if logs else None
    dismissed_alert_ids = get_dismissed_security_alert_ids()
    recent_security_alerts = []
    for alert in alert_events:
        alert_data = security_alert_to_dict(alert)
        alert_data['dismissed'] = alert.id in dismissed_alert_ids
        recent_security_alerts.append(alert_data)
    heatmap_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    heatmap_end = (heatmap_start + timedelta(days=1))
    heatmap_logs = AccessLog.query.filter(AccessLog.timestamp >= heatmap_start, AccessLog.timestamp < heatmap_end).order_by(AccessLog.timestamp.asc(), AccessLog.id.asc()).all()
    heatmap_alerts = SecurityAlert.query.filter(SecurityAlert.timestamp >= heatmap_start, SecurityAlert.timestamp < heatmap_end).order_by(SecurityAlert.timestamp.asc(), SecurityAlert.id.asc()).all()
    suspicion_heatmap = build_suspicion_heatmap(heatmap_logs, heatmap_alerts, action_reader, log_action, start_at=heatmap_start, end_at=heatmap_end, range_label=f"Today / {heatmap_start.strftime('%Y-%m-%d')}")
    suspicion_heatmap_history = security_heatmap_day_history(heatmap_start)
    return jsonify({'risk_level': risk_level, 'risk_score': risk_score, 'model_profile': model_profile, 'total_attempts': total_attempts, 'granted_attempts': granted_attempts, 'denied_attempts': denied_attempts, 'denied_rate': denied_rate, 'recent_denied_count': recent_denied_count, 'repeated_cards': repeated_cards, 'alerts': alerts[:6], 'risk_factors': risk_factors, 'windows': windows, 'activity_breakdown': activity_breakdown, 'reader_breakdown': reader_breakdown, 'last_activity': last_log, 'recent_denied_attempts': recent_denied_attempts, 'recent_security_alerts': recent_security_alerts, 'dismissed_security_alert_ids': sorted(dismissed_alert_ids), 'alert_event_count_24h': alert_event_count_24h, 'suspicion_heatmap': suspicion_heatmap, 'suspicion_heatmap_history': suspicion_heatmap_history})

@app.route('/api/status')
def get_status():
    """API endpoint for the current gate and serial connection status."""
    if is_demo_mode_enabled():
        return jsonify(demo_status_payload())
    with serial_lock:
        status = dict(dashboard_state)
    status['firmware_expected'] = FIRMWARE_EXPECTED_VERSION
    status['app_runtime_id'] = APP_RUNTIME_ID
    return jsonify(status)

@app.route('/api/connection')
@role_required('ADMIN')
def get_connection_settings():
    """Fetch current Arduino serial connection settings."""
    config = get_serial_config()
    port_options = build_serial_port_options(config['port'])
    active_ports = [port for port in port_options if port.get('active')]
    history = get_connection_history()
    audit_integrity = public_audit_integrity()
    last_connection = history[0] if history else {}
    with serial_control_lock:
        enabled = serial_enabled
        has_serial = serial_current is not None
    with serial_lock:
        status = dict(dashboard_state)
    return jsonify({'port': config['port'], 'baud_rate': config['baud_rate'], 'enabled': enabled, 'connected': (status.get('connection') == 'connected' and has_serial), 'status': status.get('connection'), 'last_event': status.get('last_event'), 'reader_versions': (status.get('reader_versions') or {'IN': None, 'OUT': None}), 'available_ports': active_ports, 'port_options': port_options, 'standard_baud_rates': STANDARD_BAUD_RATES, 'fallback_baud_rate': DEFAULT_BAUD_RATE, 'connection_history': history, 'last_connection': last_connection, 'audit_integrity': audit_integrity})

@app.route('/api/connection', methods=['POST'])
@role_required('ADMIN')
def update_connection_settings():
    """Save and reconnect to Arduino using admin-selected COM and baud rate."""
    data = (request.get_json(silent=True) or {})
    try:
        config = normalize_serial_config(data, require_standard_baud=True)
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        allowed_ports = {port['device'].lower() for port in list_available_serial_ports()}
        if config['port'].lower() not in allowed_ports:
            return (jsonify({'error': 'Select one of the detected COM ports before saving.'}), 400)
        saved = save_serial_config(config, event='Connection settings saved')
        add_serial_line(f"Connection settings updated: {saved['port']} / {saved['baud_rate']} baud", 'system')
        return jsonify({**saved, 'enabled': True, 'message': 'Connection settings saved. Reconnecting to Arduino.'})

@app.route('/api/connection/connect', methods=['POST'])
@role_required('ADMIN')
def connect_connection():
    """Enable the Arduino serial listener using selected or last saved settings."""
    data = (request.get_json(silent=True) or {})
    current_config = get_serial_config()
    active_ports = list_available_serial_ports()
    active_devices = {port['device'].lower() for port in active_ports}
    if data.get('port'):
        try:
            config = normalize_serial_config(data, require_standard_baud=True)
            if config['port'].lower() not in active_devices:
                return (jsonify({'error': 'Select one of the detected COM ports before connecting.'}), 400)
            config = {'port': current_config['port'], 'baud_rate': normalize_baud_rate(current_config.get('baud_rate'), DEFAULT_BAUD_RATE)}
            saved = save_serial_config(config, event='Connect requested')
            add_serial_line(f"Connection enabled: {saved['port']} / {saved['baud_rate']} baud", 'system')
            return jsonify({**saved, 'enabled': True, 'message': f"Connecting to Arduino on {saved['port']} at {saved['baud_rate']} baud."})
        except (TypeError, ValueError) as exc:
            return (jsonify({'error': str(exc)}), 400)

@app.route('/api/connection/disconnect', methods=['POST'])
@role_required('ADMIN')
def disconnect_connection():
    """Disconnect the Arduino serial listener until settings are saved again."""
    config = disconnect_serial_connection()
    record_connection_history(config, 'Disconnected by admin')
    return jsonify({**config, 'enabled': False, 'message': 'Arduino serial connection disconnected.'})

@app.route('/api/connection/test', methods=['POST'])
@role_required('ADMIN')
def test_connection():
    """Send PING to Arduino and wait for PONG response."""
    global serial_test_result, serial_test_waiting
    with serial_control_lock:
        ser = serial_current
        enabled = serial_enabled
        config = dict(serial_config)
    if enabled:
        if ser is None:
            return (jsonify({'ok': False, 'error': 'Arduino serial connection is not connected.', 'port': config['port'], 'baud_rate': config['baud_rate']}), 409)
    with serial_test_lock:
        serial_test_result = None
        serial_test_waiting = True
        serial_test_event.clear()
    send_serial_command(ser, 'PING', 'connection test')
    if not serial_test_event.wait(timeout=3):
        with serial_test_lock:
            serial_test_waiting = False
        return (jsonify({'ok': False, 'error': 'Arduino did not respond with PONG within 3 seconds.', 'port': config['port'], 'baud_rate': config['baud_rate']}), 504)
    with serial_test_lock:
        result = dict((serial_test_result or {}))
    add_serial_line('Arduino connection test passed.', 'system')
    return jsonify({**result, 'port': config['port'], 'baud_rate': config['baud_rate']})

def current_serial_for_command():
    with serial_control_lock:
        ser = serial_current
        enabled = serial_enabled
        config = dict(serial_config)
    if enabled:
        if ser is None:
            return (None, config)
    return (ser, config)

def record_device_diagnostic(name, result, details=None):
    create_audit_log('Device diagnostic test', {'test': name, 'result': result, **(details or {})})

def start_reader_diagnostic(direction):
    global inventory_card_read_request
    normalized_direction = normalize_direction(direction)
    if not normalized_direction:
        raise ValueError('Choose IN or OUT reader.')
    ser, config = current_serial_for_command()
    if ser is None:
        return ({'ok': False, 'error': 'Arduino serial connection is not connected.', 'port': config['port'], 'baud_rate': config['baud_rate']}, 409)
    now = time.time()
    with serial_lock:
        diagnostic_scan_requests[normalized_direction] = {'direction': normalized_direction, 'started_at': now, 'expires_at': (now + DIAGNOSTIC_SCAN_TTL_SECONDS)}
        enrollment_requests[normalized_direction] = None
        inventory_scan_requests[normalized_direction] = None
        inventory_card_read_request = None
    command = f"DIAG_{normalized_direction}"
    send_serial_command(ser, command, f"{normalized_direction} reader diagnostic")
    record_device_diagnostic(f"{normalized_direction} reader scan", 'waiting', {**config, 'command': command})
    return ({'ok': True, 'waiting': True, 'direction': normalized_direction, 'timeout_seconds': DIAGNOSTIC_SCAN_TTL_SECONDS, 'message': f"Scan any card on the {normalized_direction} reader within {DIAGNOSTIC_SCAN_TTL_SECONDS} seconds."}, 200)

def reader_diagnostic_status(direction):
    normalized_direction = normalize_direction(direction)
    if not normalized_direction:
        return ({'ok': False, 'error': 'Choose IN or OUT reader.'}, 400)
    now = time.time()
    with serial_lock:
        request_data = diagnostic_scan_requests.get(normalized_direction)
        latest_scan = last_card_scans.get(normalized_direction)
        if not request_data:
            return ({'ok': True, 'state': 'idle', 'message': f"{normalized_direction} reader test has not started."}, 200)
        if latest_scan and latest_scan.get('seen_at_epoch', 0) >= request_data['started_at']:
            diagnostic_scan_requests[normalized_direction] = None
            result = {'ok': True, 'state': 'passed', 'direction': normalized_direction, 'uid': latest_scan.get('uid'), 'timestamp': latest_scan.get('timestamp'), 'message': f"{normalized_direction} reader detected card {latest_scan.get('uid')}."}
            record_device_diagnostic(f"{normalized_direction} reader scan", 'passed', {'uid': latest_scan.get('uid')})
            return (result, 200)
        if now > request_data['expires_at']:
            diagnostic_scan_requests[normalized_direction] = None
            record_device_diagnostic(f"{normalized_direction} reader scan", 'timed out')
            return ({'ok': False, 'state': 'failed', 'direction': normalized_direction, 'error': f"No {normalized_direction} reader scan was detected within {DIAGNOSTIC_SCAN_TTL_SECONDS} seconds."}, 408)
        return ({'ok': True, 'state': 'waiting', 'direction': normalized_direction, 'seconds_remaining': max(0, int((request_data['expires_at'] - now))), 'message': f"Waiting for a card on the {normalized_direction} reader."}, 200)

@app.route('/api/connection/diagnostics', methods=['POST'])
@role_required('ADMIN')
def run_connection_diagnostic():
    global serial_test_result, serial_test_waiting
    data = (request.get_json(silent=True) or {})
    test_name = str((data.get('test') or '')).strip().lower()
    if test_name in frozenset({'in_reader', 'out_reader'}):
        direction = 'IN' if test_name == 'in_reader' else 'OUT'
        try:
            result, status_code = start_reader_diagnostic(direction)
            return (jsonify(result), status_code)
            ser, config = current_serial_for_command()
            if ser is None:
                return (jsonify({'ok': False, 'error': 'Arduino serial connection is not connected.', 'port': config['port'], 'baud_rate': config['baud_rate']}), 409)
            if test_name == 'ping':
                with serial_test_lock:
                    serial_test_result = None
                    serial_test_waiting = True
                    serial_test_event.clear()
                send_serial_command(ser, 'PING', 'diagnostic ping')
                if not serial_test_event.wait(timeout=3):
                    with serial_test_lock:
                        serial_test_waiting = False
                    record_device_diagnostic('Arduino response', 'failed', config)
                    return (jsonify({'ok': False, 'error': 'Arduino did not respond with PONG within 3 seconds.', **config}), 504)
                record_device_diagnostic('Arduino response', 'passed', config)
                return jsonify({'ok': True, 'message': 'Arduino responded with PONG.', **config})
            command_map = {'green_gate': ('OPEN', 'Gate, green LED, and correct buzzer test sent.'), 'red_denied': ('DENY', 'Red LED and denied feedback test sent.'), 'buzzer_alert': (f"ALERT:{get_denied_alert_config()['duration_seconds']}", 'Repeated alert buzzer test sent.')}
            if test_name not in command_map:
                return (jsonify({'ok': False, 'error': 'Unknown diagnostic test.'}), 400)
            command, message = command_map[test_name]
            send_serial_command(ser, command, f"{test_name} diagnostic")
            record_device_diagnostic(test_name, 'command sent', {**config, 'command': command})
            return jsonify({'ok': True, 'test': test_name, 'command': command, 'message': message, **config})
        except ValueError as exc:
            return (jsonify({'ok': False, 'error': str(exc)}), 400)

@app.route('/api/connection/diagnostics/scan-status')
@role_required('ADMIN')
def get_connection_reader_diagnostic_status():
    result, status_code = reader_diagnostic_status(request.args.get('direction'))
    return (jsonify(result), status_code)

@app.route('/api/settings/alerts', methods=['GET'])
@role_required('ADMIN')
def get_alert_settings():
    """Fetch runtime buzzer alert settings for repeated incorrect scans."""
    config = get_denied_alert_config()
    return jsonify({**config, 'defaults': dict(DEFAULT_DENIED_ALERT_CONFIG)})

@app.route('/api/settings/alerts', methods=['POST'])
@role_required('ADMIN')
def update_alert_settings():
    """Save buzzer alert settings through the encrypted settings store."""
    global last_denied_alert_at
    data = (request.get_json(silent=True) or {})
    previous_config = get_denied_alert_config()
    config = normalize_denied_alert_config(data)
    saved = save_alert_config(config)
    history_entry = record_alert_settings_change(previous_config, saved, source=(data.get('source') or data.get('preset') or 'Manual update'))
    with denied_alert_lock:
        denied_alert_attempts.clear()
        last_denied_alert_at = 0
    add_serial_line(f"Alert settings updated: {saved['threshold']} incorrect scan(s) / {saved['window_seconds']} sec, {saved['cooldown_seconds']} sec cooldown, {saved['duration_seconds']} sec buzzer duration", 'system')
    return jsonify({**saved, 'history_entry': history_entry, 'message': 'Alert settings saved.'})

@app.route('/api/settings/alerts/history')
@role_required('ADMIN')
def get_alert_settings_history_api():
    """Return tamper-evident alert setting changes."""
    return jsonify({'history': get_alert_settings_history(), 'audit_integrity': public_audit_integrity()})

@app.route('/api/settings/alerts/test', methods=['POST'])
@role_required('ADMIN')
def test_alert_buzzer():
    """Trigger the Arduino security alert buzzer using the current duration."""
    config = get_denied_alert_config()
    with serial_control_lock:
        ser = serial_current
        enabled = serial_enabled
        current_config = dict(serial_config)
    if enabled:
        if not ser:
            return (jsonify({'ok': False, 'error': 'Arduino is not connected. Connect it before testing the alert buzzer.', 'port': current_config['port'], 'baud_rate': current_config['baud_rate']}), 409)
    command = serial_decision_command(False, {'triggered': True, 'duration_seconds': config['duration_seconds']})
    send_serial_command(ser, command, 'manual alert buzzer test')
    history_entry = record_alert_buzzer_test(config)
    add_serial_line(f"Manual alert buzzer test requested for {config['duration_seconds']} second(s).", 'system')
    return jsonify({'ok': True, 'message': f"Alert buzzer test sent for {config['duration_seconds']} second(s).", 'command': command, 'history_entry': history_entry, 'port': current_config['port'], 'baud_rate': current_config['baud_rate']})

@app.route('/api/settings/general', methods=['GET'])
def get_general_settings():
    """Fetch general site-level settings and release metadata."""
    return jsonify(get_general_settings_payload())

@app.route('/api/settings/general', methods=['POST'])
@role_required('ADMIN')
def update_general_settings():
    """Save general site-level settings."""
    data = (request.get_json(silent=True) or {})
    previous = get_general_settings_payload()
    company_name = (str((data.get('company_name') or '')).strip() or 'Main Warehouse')
    if len(company_name) > 120:
        return (jsonify({'error': 'Company name must be 120 characters or less.'}), 400)
    language = str((data.get('ui_language') or 'en')).strip().lower()
    if language != 'en':
        return (jsonify({'error': 'Selected language is not available.'}), 400)
    dashboard_refresh_seconds = clamp_int(data.get('dashboard_refresh_seconds'), 1, 10, DEFAULT_DASHBOARD_REFRESH_SECONDS)
    set_system_setting('company_name', company_name)
    set_system_setting('ui_language', language)
    set_system_setting('dashboard_refresh_seconds', str(dashboard_refresh_seconds))
    saved = get_general_settings_payload()
    create_audit_log('General settings updated', {'previous_company_name': previous.get('company_name'), 'company_name': company_name, 'ui_language': language, 'previous_dashboard_refresh_seconds': previous.get('dashboard_refresh_seconds'), 'dashboard_refresh_seconds': dashboard_refresh_seconds, 'app_version': APP_VERSION})
    add_serial_line(f"General settings updated: {company_name}, refresh every {dashboard_refresh_seconds} sec.", 'system')
    return jsonify({**saved, 'message': 'General settings saved.'})

@app.route('/api/update/status')
def update_status_api():
    """Show current app and firmware update readiness."""
    return jsonify(build_update_status(include_private=has_role('ADMIN')))

@app.route('/api/update/source', methods=['POST'])
@role_required('ADMIN')
def save_update_source_api():
    data = (request.get_json(silent=True) or {})
    previous_url = update_manifest_url()
    try:
        source_url = clean_update_manifest_url(data.get('update_manifest_url'))
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        set_system_setting('update_manifest_url', source_url)
        if not source_url:
            set_system_setting('last_update_check', '')
        create_audit_log('Update source changed', {'previous_configured': bool(previous_url), 'configured': bool(source_url)})
        if source_url:
            return jsonify({**build_update_status(include_private=True), 'message': 'Update source saved.'})
        return jsonify({**build_update_status(include_private=True), 'message': 'Update source cleared.'})

@app.route('/api/update/check', methods=['POST'])
@role_required('ADMIN')
def check_update_api():
    try:
        pass
    finally:
        pass
    return jsonify(run_update_check())

@app.route('/api/demo/status')
def demo_status_api():
    return jsonify(demo_mode_public_status())

@app.route('/api/demo/start', methods=['POST'])
@role_required('ADMIN')
def start_demo_mode_api():
    actor = (session.get('username') or 'admin')
    state = set_demo_mode(True, actor=actor)
    create_audit_log('Presentation mode started', {'started_at': state.get('started_at'), 'mode': 'in-memory demo data'}, actor=actor)
    add_serial_line('Presentation mode started with sample warehouse data.', 'system')
    return jsonify(demo_mode_public_status())

@app.route('/api/demo/stop', methods=['POST'])
@role_required('ADMIN')
def stop_demo_mode_api():
    previous = demo_status()
    actor = (session.get('username') or 'admin')
    state = set_demo_mode(False, actor=actor)
    create_audit_log('Presentation mode stopped', {'started_at': previous.get('started_at'), 'stopped_at': timestamp_now(), 'mode': 'in-memory demo data'}, actor=actor)
    add_serial_line('Presentation mode stopped. Live data restored.', 'system')
    return jsonify(demo_mode_public_status())

@app.route('/api/commissioning/checklist')
@role_required('ADMIN')
def commissioning_checklist_api():
    return jsonify(commissioning_checklist_payload())

@app.route('/api/commissioning/checklist/dismiss', methods=['POST'])
@role_required('ADMIN')
def dismiss_commissioning_checklist_api():
    payload = commissioning_checklist_payload()
    set_system_setting('commissioning_checklist_dismissed', '1')
    create_audit_log('Commissioning checklist dismissed', {'completed_required': payload.get('completed_required'), 'required_total': payload.get('required_total'), 'complete': payload.get('complete')})
    return jsonify(commissioning_checklist_payload())

@app.route('/api/serial')
def get_serial_lines():
    """API endpoint to fetch the recent raw Arduino serial console lines."""
    with serial_lock:
        lines = list(serial_lines)
    return jsonify(lines)

@app.route('/api/inventory')
def get_inventory():
    """API endpoint for registered warehouse items and RFID/status."""
    if is_demo_mode_enabled():
        return jsonify(demo_inventory_payload())
    items = InventoryItem.query.all()
    item_dicts = sorted([inventory_item_to_dict(item) for item in items], key=(lambda item: (item['name'] or '').casefold()))
    status_counts = Counter(((item.get('status') or 'IN_WAREHOUSE') for item in item_dicts))
    linked_count = len([item for item in item_dicts if item.get('rfid_uid') or item.get('out_rfid_uid')])
    with serial_lock:
        latest_scans = {direction: dict(value) if value else None for direction, value in last_card_scans.items()}
        pending_scan = {direction: dict(value) if (value and time.time() <= value['expires_at']) else None for direction, value in inventory_scan_requests.items()}
        return jsonify({'items': item_dicts, 'summary': {'total': len(item_dicts), 'tagged': linked_count, 'in_warehouse': status_counts.get('IN_WAREHOUSE', 0), 'received': status_counts.get('RECEIVED', 0), 'in_transit': status_counts.get('IN_TRANSIT', 0)}, 'available_uids': [], 'available_cards': available_authorized_cards_by_direction(), 'latest_scans': latest_scans, 'pending_scan': pending_scan, 'scan_feedback': get_scan_feedback('inventory')})

@app.route('/api/inventory/scan-card', methods=['POST'])
@role_required('OPERATOR')
def arm_inventory_card_scan():
    """Read the next inventory card UID without opening or denying the gate."""
    ser, config = current_serial_for_command()
    if ser is None:
        return (jsonify({'ok': False, 'error': 'Arduino is not connected. Connect it before scanning a card.', 'port': config['port'], 'baud_rate': config['baud_rate']}), 409)
    request_data = set_inventory_card_read_request()
    set_scan_feedback('inventory', 'idle', '', auto_direction=True)
    return jsonify({'ok': True, 'direction': 'AUTO', 'started_at': request_data['started_at'], 'timeout_seconds': INVENTORY_CARD_SCAN_TTL_SECONDS, 'message': 'Scan the authorized card on its physical reader now.'})

@app.route('/api/inventory/<int:item_id>/timeline')
def get_inventory_timeline_api(item_id):
    if is_demo_mode_enabled():
        demo_payload = demo_inventory_timeline(item_id)
        if demo_payload:
            return jsonify(demo_payload)
    item = db.session.get(InventoryItem, item_id)
    if not item:
        return (jsonify({'error': 'Inventory item not found.'}), 404)
    return jsonify({'item': inventory_item_to_dict(item), 'timeline': inventory_timeline_for_item(item)})

@app.route('/api/inventory/register', methods=['POST'])
@role_required('OPERATOR')
def register_inventory():
    """Create or update a warehouse inventory record."""
    data = (request.get_json(silent=True) or {})
    try:
        item = register_inventory_item(data)
    except LookupError as exc:
        return (jsonify({'error': str(exc)}), 404)
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        linked_cards = len([uid for uid in (item.get('rfid_uid'), item.get('out_rfid_uid')) if uid])
        suffix = f" with {linked_cards} RFID card{'' if linked_cards == 1 else 's'}." if linked_cards else '.'
        set_scan_feedback('inventory', 'success', f"{item['name']} saved{suffix}", item_id=item['id'], item_name=item['name'])
        return jsonify(item)

@app.route('/api/inventory/link', methods=['POST'])
@role_required('OPERATOR')
def link_inventory_item():
    """Link a warehouse item to Admin-authorized IN/OUT cards."""
    data = (request.get_json(silent=True) or {})
    item_id = data.get('item_id')
    in_rfid_uid = normalize_optional_uid((data.get('in_rfid_uid') or data.get('rfid_uid')))
    out_rfid_uid = normalize_optional_uid(data.get('out_rfid_uid'))
    if not item_id:
        return (jsonify({'error': 'Choose a warehouse item first.'}), 400)
    for label, uid in (('IN', in_rfid_uid), ('OUT', out_rfid_uid)):
        if not uid:
            continue
        if UID_ONLY_RE.match(uid):
            continue
        return (jsonify({'error': f"{label} card UID must look like 59:BE:6F:05."}), 400)
    item = db.session.get(InventoryItem, item_id)
    if not item:
        return (jsonify({'error': 'Inventory item not found.'}), 404)
    try:
        linked_item = link_inventory_cards(item, in_rfid_uid, out_rfid_uid)
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)
    else:
        set_scan_feedback('inventory', 'success', f"{linked_item['name']} authorized inventory cards saved.", item_id=linked_item['id'], item_name=linked_item['name'])
        return jsonify(linked_item)

@app.route('/api/inventory/scan-link', methods=['POST'])
@role_required('OPERATOR')
def arm_inventory_scan_link():
    """Arm the next physical scan to link a warehouse item to an Admin-authorized card."""
    data = (request.get_json(silent=True) or {})
    item_id = data.get('item_id')
    direction = normalize_direction(data.get('direction'))
    if not item_id:
        return (jsonify({'error': 'Save or choose a warehouse item before arming scan.'}), 400)
    if not direction:
        return (jsonify({'error': 'Choose IN or OUT before arming inventory card scan.'}), 400)
    item = db.session.get(InventoryItem, item_id)
    if not item:
        return (jsonify({'error': 'Inventory item not found.'}), 404)
    item_name = inventory_item_to_dict(item)['name']
    request_data = set_inventory_scan_request(direction, item.id, item_name)
    return jsonify({'ok': True, 'direction': request_data['direction'], 'item_id': request_data['item_id'], 'item_name': request_data['item_name'], 'message': f"Scan the Admin-authorized {direction} card for {item_name} now."})

@app.route('/api/inventory/unlink', methods=['POST'])
@role_required('OPERATOR')
def unlink_inventory_item():
    """Remove an RFID tag from a warehouse item."""
    data = (request.get_json(silent=True) or {})
    item_id = data.get('item_id')
    item = db.session.get(InventoryItem, item_id)
    if not item:
        return (jsonify({'error': 'Inventory item not found.'}), 404)
    item_data = inventory_item_to_dict(item)
    previous_in_card = reveal_uid(item.rfid_uid)
    previous_out_card = reveal_uid(item.out_rfid_uid)
    item.rfid_uid = None
    item.rfid_uid_hash = None
    item.out_rfid_uid = None
    item.out_rfid_uid_hash = None
    set_inventory_status(item, 'IN_WAREHOUSE')
    db.session.commit()
    create_inventory_event(item.id, 'Cards unlinked', {'in_card': previous_in_card, 'out_card': previous_out_card, 'reason': 'Removed from inventory item'})
    create_audit_log('Inventory cards unlinked', {'item_id': item.id, 'name': item_data.get('name'), 'sku': item_data.get('sku'), 'quantity': item_data.get('quantity'), 'unit': item_data.get('unit'), 'location': item_data.get('location'), 'previous_in_card': previous_in_card, 'previous_out_card': previous_out_card})
    return jsonify(inventory_item_to_dict(item))

@app.route('/api/inventory/delete', methods=['POST'])
@role_required('OPERATOR')
def delete_inventory_item():
    """Delete a warehouse inventory record."""
    data = (request.get_json(silent=True) or {})
    item_id = data.get('item_id')
    item = db.session.get(InventoryItem, item_id)
    if not item:
        return (jsonify({'error': 'Inventory item not found.'}), 404)
    item_data = inventory_item_to_dict(item)
    item_name = item_data['name']
    create_audit_log('Inventory item deleted', {'item_id': item.id, 'name': item_data.get('name'), 'sku': item_data.get('sku'), 'quantity': item_data.get('quantity'), 'unit': item_data.get('unit'), 'location': item_data.get('location'), 'status': item_data.get('status'), 'had_in_card': bool(item_data.get('rfid_uid')), 'had_out_card': bool(item_data.get('out_rfid_uid')), 'created_at': item_data.get('created_at'), 'last_updated': item_data.get('last_updated')})
    InventoryEvent.query.filter_by(inventory_item_id=item.id).delete()
    db.session.delete(item)
    db.session.commit()
    set_scan_feedback('inventory', 'idle')
    return jsonify({'ok': True, 'item_name': item_name, 'message': f"{item_name} was deleted from the goods list."})

@app.route('/api/cards')
@role_required('ADMIN')
def get_cards():
    """API endpoint for admin-managed authorized cards."""
    deactivate_expired_authorized_cards()
    cards = sorted([card_to_dict(card) for card in RFIDTag.query.all()], key=(lambda card: ((card['direction'] or ''), (card['owner_name'] or ''))))
    with serial_lock:
        latest_scans = {direction: dict(value) if value else None for direction, value in last_card_scans.items()}
        pending_enrollment = {direction: dict(value) if (value and time.time() <= value['expires_at']) else None for direction, value in enrollment_requests.items()}
        return jsonify({'cards': cards, 'latest_scans': latest_scans, 'pending_enrollment': pending_enrollment, 'scan_feedback': get_scan_feedback('cards')})

@app.route('/api/cards/enroll', methods=['POST'])
@role_required('ADMIN')
def arm_card_enrollment():
    data = (request.get_json(silent=True) or {})
    direction = normalize_direction(data.get('direction'))
    owner_name = str((data.get('owner_name') or '')).strip()
    is_temporary = bool(data.get('is_temporary'))
    valid_from = None
    expires_at = None
    if is_temporary:
        try:
            valid_from = parse_local_datetime(data.get('valid_from'), 'Start')
            expires_at = parse_local_datetime(data.get('expires_at'), 'End')
            if expires_at <= valid_from:
                return (jsonify({'error': 'End date/time must be after start date/time.'}), 400)
            if direction:
                request_data = set_enrollment_request(direction, owner_name, is_temporary=is_temporary, valid_from=valid_from, expires_at=expires_at)
                message = f"Scan the temporary {direction} card on Arduino now." if is_temporary else f"Scan the {direction} card on Arduino now."
            else:
                request_data = set_enrollment_request_any(owner_name, is_temporary=is_temporary, valid_from=valid_from, expires_at=expires_at)
                message = 'Scan the temporary card on the correct physical reader now.' if is_temporary else 'Scan the card on the correct physical reader now.'
            return jsonify({'ok': True, 'direction': request_data['direction'], 'owner_name': request_data['owner_name'], 'message': message})
        except (TypeError, ValueError) as exc:
            return (jsonify({'error': str(exc)}), 400)

@app.route('/api/cards/add', methods=['POST'])
@role_required('ADMIN')
def add_card():
    """Add or update an authorized card from the latest scanned UID."""
    data = (request.get_json(silent=True) or {})
    direction = normalize_direction(data.get('direction'))
    owner_name = str((data.get('owner_name') or '')).strip()
    uid = normalize_optional_uid(data.get('uid'))
    is_temporary = bool(data.get('is_temporary'))
    valid_from = None
    expires_at = None
    if not direction:
        return (jsonify({'error': 'Choose IN or OUT for this card.'}), 400)
    if not uid:
        with serial_lock:
            latest_scan = last_card_scans.get(direction)
        uid = latest_scan['uid'] if latest_scan else None
    if (not uid or not UID_ONLY_RE.match(uid)):
        return (jsonify({'error': f"Scan a {direction} card first, then add it."}), 400)
    if not owner_name:
        owner_name = f"{direction} card"
    try:
        if is_temporary:
            valid_from = parse_local_datetime(data.get('valid_from'), 'Start')
            expires_at = parse_local_datetime(data.get('expires_at'), 'End')
            card = save_authorized_card(uid, direction, owner_name, is_temporary=True, valid_from=valid_from, expires_at=expires_at)
        else:
            card = save_authorized_card(uid, direction, owner_name)
        return jsonify(card_to_dict(card))
    except ValueError as exc:
        return (jsonify({'error': str(exc)}), 400)

@app.route('/api/cards/toggle', methods=['POST'])
@role_required('ADMIN')
def toggle_card():
    data = (request.get_json(silent=True) or {})
    card = db.session.get(RFIDTag, data.get('card_id'))
    if not card:
        return (jsonify({'error': 'Card not found.'}), 404)
    requested_active = bool(data.get('is_active'))
    if requested_active and card_is_expired(card):
        card.is_active = False
        db.session.commit()
        return (jsonify({'error': 'This temporary card has expired. Add a new permission window.'}), 400)
    card.is_active = requested_active
    db.session.commit()
    return jsonify(card_to_dict(card))

@app.route('/api/cards/delete', methods=['POST'])
@role_required('ADMIN')
def delete_card():
    data = (request.get_json(silent=True) or {})
    card = db.session.get(RFIDTag, data.get('card_id'))
    if not card:
        return (jsonify({'error': 'Card not found.'}), 404)
    db.session.delete(card)
    db.session.commit()
    return jsonify({'ok': True})

def initialize_system():
    with app.app_context():
        db.create_all()
        ensure_database_schema()
        migrate_private_data()
        purge_legacy_seed_cards()
        purge_legacy_seed_inventory_items()
        backfill_authorized_card_created_dates()
        backfill_inventory_created_dates()
        backfill_shipment_actor_fields()
        clear_admin_card_inventory_scopes()
        purge_unauthorized_inventory_links()
        load_saved_serial_config()
        load_saved_alert_config()
        log_audit_integrity_status()

def start_serial_listener():
    global serial_thread_started
    with serial_thread_lock:
        if serial_thread_started:
            return None
        thread = threading.Thread(target=read_from_arduino, args=(app,), daemon=True)
        thread.start()
        serial_thread_started = True
        config = get_serial_config()
        app.logger.info('Serial listener started on %s at %s baud', config['port'], config['baud_rate'])

if __name__ == "__main__":
    initialize_system()
    start_serial_listener()
    app.run(debug=APP_DEBUG, host=APP_HOST, port=APP_PORT, use_reloader=False)

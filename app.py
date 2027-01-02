import csv
import io
import ipaddress
import logging
import os
import re
import sqlite3
import subprocess
import sys
import secrets
import textwrap
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone
from functools import wraps
from contextlib import contextmanager
from flask import (Flask, jsonify, render_template, render_template_string,
                   request, redirect, url_for, session, flash, make_response)
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv
from monitor_db import ping_ip_details
from devices import DEVICES, get_ping_targets
try:
    import bcrypt
except ImportError:
    bcrypt = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

app = Flask(__name__)
csrf = CSRFProtect(app)
# Set SECRET_KEY in .env for a stable session key. A temporary key is used for local testing.
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY') or secrets.token_hex(32)
_db_path = os.path.expanduser(os.getenv('DB_PATH', 'network_monitor.db'))
if not os.path.isabs(_db_path):
    _db_path = os.path.join(BASE_DIR, _db_path)
app.config['DATABASE'] = os.path.abspath(_db_path)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.getenv('COOKIE_SECURE', '0').lower() in ('1', 'true', 'yes')
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@contextmanager
def get_db():
    conn = None
    try:
        conn = sqlite3.connect(app.config['DATABASE'], timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys = ON')
        conn.execute('PRAGMA busy_timeout = 15000')
        yield conn
        conn.commit()
    except sqlite3.Error:
        if conn:
            conn.rollback()
        raise
    finally:
        if conn:
            conn.close()

def current_user():
    if not session.get('user_id'):
        return None
    return {'user_id': session['user_id'], 'username': session.get('username', ''),
            'role': session.get('role', 'viewer'),
            'role_label': 'Administrator' if session.get('role') == 'admin' else 'Viewer'}

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get('user_id'):
            if request.path.startswith('/api/'):
                return jsonify({'error': 'Authentication required'}), 401
            return redirect(url_for('login', next=request.path))
        return view(*args, **kwargs)
    return wrapped

def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get('role') != 'admin':
            return jsonify({'error': 'Administrator permission required'}), 403
        return view(*args, **kwargs)
    return wrapped

def table_exists(conn, table):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None

def ensure_fault_history_event_type(conn):
    if table_exists(conn, 'fault_history'):
        columns = {row[1] for row in conn.execute('PRAGMA table_info(fault_history)')}
        if 'event_type' not in columns:
            conn.execute('ALTER TABLE fault_history ADD COLUMN event_type TEXT')

def ensure_fault_metadata(conn):
    if table_exists(conn, 'faults'):
        columns = {row[1] for row in conn.execute('PRAGMA table_info(faults)')}
        for name, declaration in (
            ('severity', 'TEXT'),
            ('resolved_by', 'TEXT'),
            ('resolution_verification', 'TEXT'),
        ):
            if name not in columns:
                conn.execute(f'ALTER TABLE faults ADD COLUMN {name} {declaration}')
    ensure_fault_history_event_type(conn)

def ensure_evaluation_schema(conn):
    if table_exists(conn, 'test_scenarios'):
        columns = {row[1] for row in conn.execute('PRAGMA table_info(test_scenarios)')}
        if 'baseline_fault_id' not in columns:
            conn.execute('ALTER TABLE test_scenarios ADD COLUMN baseline_fault_id INTEGER DEFAULT 0')

def clean_fault_message(value):
    message = str(value or '')
    if message.startswith('[') and '] ' in message:
        message = message.split('] ', 1)[1]
    for number in range(1, 26):
        code = f'R{number:02d}'
        message = message.replace(f'after {code}:', 'after the fault:')
        message = message.replace(f'Fault {code} ', 'Fault ')
        message = message.replace(f'({code})', '')
    return ' '.join(message.split())

def format_fault_duration(started_at, ended_at=None):
    try:
        start = datetime.fromisoformat(str(started_at).replace('Z', '+00:00'))
        end = (datetime.fromisoformat(str(ended_at).replace('Z', '+00:00'))
               if ended_at else
               (datetime.now(start.tzinfo) if start.tzinfo else datetime.utcnow()))
        # SQLite CURRENT_TIMESTAMP values are UTC but have no timezone suffix.
        # Treat naive database timestamps as UTC rather than the server's local zone.
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        seconds = max(0, int((end - start).total_seconds()))
        days, remainder = divmod(seconds, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes, secs = divmod(remainder, 60)
        if days:
            return f'{days}d {hours}h' + (f' {minutes}m' if minutes else '')
        if hours:
            return f'{hours}h {minutes}m'
        if minutes:
            return f'{minutes}m'
        return f'{secs}s' if secs else '0m'
    except (TypeError, ValueError, OverflowError):
        return '—'

def user_count():
    try:
        with get_db() as conn:
            return conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    except sqlite3.Error:
        return 0

def valid_iso_date(value):
    """Accept only canonical YYYY-MM-DD dates, not permissive strptime variants."""
    try:
        return datetime.strptime(value, '%Y-%m-%d').strftime('%Y-%m-%d') == value
    except (TypeError, ValueError):
        return False


def safe_next_url(target):
    """Allow only local relative redirects after login."""
    if not target:
        return url_for('index')
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or not target.startswith('/') or target.startswith('//'):
        return url_for('index')
    return target

@app.after_request
def no_cache(resp):
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['Expires'] = '0'
    return resp

@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('user_id'):
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        try:
            if bcrypt is None:
                raise RuntimeError('bcrypt package is not installed; install bcrypt before enabling authentication')
            with get_db() as conn:
                row = conn.execute('SELECT user_id, username, role, password_hash, login_fail_count, last_fail_at FROM users WHERE username=?',
                                   (username,)).fetchone()
                if row and row['login_fail_count'] > 5 and row['last_fail_at']:
                    age = conn.execute("SELECT (julianday('now') - julianday(?))*86400", (row['last_fail_at'],)).fetchone()[0]
                    if age is not None and age < 600:
                        flash('Too many failed attempts. Please wait ten minutes and try again.', 'error')
                        return render_template('login.html', college_name='Superior Science College Peshawar')
                valid_password = bool(row and bcrypt.checkpw(password.encode('utf-8'), row['password_hash'].encode('utf-8')))
                if valid_password:
                    conn.execute('UPDATE users SET login_fail_count=0, last_fail_at=NULL WHERE user_id=?', (row['user_id'],))
                elif row:
                    conn.execute("UPDATE users SET login_fail_count=CASE WHEN last_fail_at IS NULL OR (julianday('now')-julianday(last_fail_at))*86400 > 600 THEN 1 ELSE login_fail_count+1 END, last_fail_at=CURRENT_TIMESTAMP WHERE user_id=?", (row['user_id'],))
            if valid_password:
                session.clear()
                session.permanent = True
                session['user_id'] = row['user_id']
                session['username'] = row['username']
                session['role'] = row['role']
                return redirect(safe_next_url(request.args.get('next')))
            flash('Invalid username or password.', 'error')
        except Exception as exc:
            logger.exception('Login failed')
            flash('Login service is unavailable. Check the database and bcrypt installation.', 'error')
    return render_template('login.html', college_name='Superior Science College Peshawar')

@app.route('/register', methods=['GET', 'POST'])
def register():
    count = user_count()
    first_user = count == 0
    signed_in_admin = bool(session.get('user_id') and session.get('role') == 'admin')
    if count and not signed_in_admin:
        flash('Only an existing Administrator can create additional accounts. Please log in.', 'error')
        return redirect(url_for('login'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        requested_role = request.form.get('role', 'viewer').lower()
        if len(username) < 3 or len(username) > 30:
            flash('Username must contain 3 to 30 characters.', 'error')
        elif len(password) < 8:
            flash('Password must contain at least 8 characters.', 'error')
        elif requested_role not in ('admin', 'administrator', 'viewer'):
            flash('Select a valid role.', 'error')
        else:
            if first_user:
                role = 'admin'
            elif signed_in_admin:
                role = 'admin' if requested_role in ('admin','administrator') else 'viewer'
            else:
                if requested_role in ('admin','administrator'):
                    flash('Only an existing Administrator can assign Administrator access.', 'error')
                    return render_template('register.html', first_user=False, can_assign_admin=False, college_name='Superior Science College Peshawar')
                role = 'viewer'
            try:
                if bcrypt is None:
                    raise RuntimeError('bcrypt package is not installed; install bcrypt before enabling registration')
                password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
                with get_db() as conn:
                    conn.execute('INSERT INTO users (username, role, password_hash) VALUES (?,?,?)',
                                 (username, role, password_hash))
                if first_user:
                    flash('First account created as Administrator. Please log in.', 'success')
                    return redirect(url_for('login'))
                flash('User account created successfully.', 'success')
                return redirect(url_for('index'))
            except sqlite3.IntegrityError:
                flash('That username is already registered.', 'error')
            except Exception:
                logger.exception('Registration failed')
                flash('Registration failed. Check database and bcrypt installation.', 'error')
    return render_template('register.html', first_user=first_user, can_assign_admin=(first_user or signed_in_admin),
                           college_name='Superior Science College Peshawar')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    return render_template('index.html', user=current_user())

@app.route('/devices')
@login_required
def devices_page():
    return render_template('section.html', page='devices',
                           page_title='Device Inventory', user=current_user())

@app.route('/faults')
@login_required
def faults_page():
    return render_template('section.html', page='faults',
                           page_title='Active Faults & Diagnosis', user=current_user())

@app.route('/reports')
@login_required
def reports_page():
    return render_template('section.html', page='reports',
                           page_title='Network Reports & Analytics', user=current_user())

@app.route('/logs')
@login_required
def logs_page():
    return render_template('section.html', page='logs',
                           page_title='Monitoring Logs', user=current_user())

@app.route('/services')
@login_required
def services_page():
    return render_template('section.html', page='services',
                           page_title='Service Monitoring', user=current_user())

@app.route('/settings')
@login_required
def settings_page():
    return render_template('section.html', page='settings',
                           page_title='Application Settings', user=current_user())

@app.route('/health')
def health():
    # Do not disclose filesystem paths through a public health endpoint.
    return jsonify({'status': 'ok', 'db_exists': os.path.exists(app.config['DATABASE']),
                    'time': datetime.now().isoformat()})

@app.route('/api/settings')
@login_required
def api_settings():
    """Expose safe runtime timing settings; never return environment secrets."""
    try:
        from monitor_db import POLLING_INTERVAL
        return jsonify({
            'server_poll_interval': int(POLLING_INTERVAL),
            'browser_refresh_options': [15, 30, 60, 120],
            'server_poll_configurable': False,
        })
    except Exception:
        logger.exception('settings status unavailable')
        return jsonify({'error': 'Settings status unavailable'}), 500

@app.route('/api/overview')
@login_required
def api_overview():
    try:
        with get_db() as conn:
            total = conn.execute('SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1').fetchone()[0]
            online = conn.execute("SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND UPPER(status) IN ('UP','ONLINE','ON')").fetchone()[0]
            confirming = conn.execute("SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND UPPER(status)='CONFIRMING'").fetchone()[0]
            degraded = conn.execute("SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND UPPER(status)='DEGRADED'").fetchone()[0]
            offline = conn.execute("SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND UPPER(status) IN ('DOWN','OFFLINE','FAULT','OFF')").fetchone()[0]
            unknown = max(total-online-confirming-degraded-offline,0)
            active_targets = conn.execute("SELECT COALESCE(SUM(CASE WHEN device_type IN ('router','core_switch') THEN 4 ELSE 1 END),0) FROM devices WHERE COALESCE(is_active,1)=1").fetchone()[0]
            critical = conn.execute("SELECT COUNT(*) FROM faults f LEFT JOIN rules r ON f.rule_id=r.rule_id WHERE f.status IN ('open','acknowledged') AND COALESCE(f.severity,r.severity)='Critical'").fetchone()[0]
            warning = conn.execute("SELECT COUNT(*) FROM faults f LEFT JOIN rules r ON f.rule_id=r.rule_id WHERE f.status IN ('open','acknowledged') AND COALESCE(f.severity,r.severity) IN ('Major','Minor','Warning')").fetchone()[0]
            active = conn.execute("SELECT COUNT(*) FROM faults WHERE status IN ('open','acknowledged')").fetchone()[0]
            resolved = conn.execute("SELECT COUNT(*) FROM faults WHERE status='resolved'").fetchone()[0]
            last_checked = conn.execute('SELECT MAX(last_checked_at) FROM devices WHERE COALESCE(is_active,1)=1').fetchone()[0]
            latest_poll_latency = conn.execute('''WITH latest_poll AS (
                    SELECT l.device_id,
                        MAX(strftime('%Y-%m-%d %H:%M:00',l.timestamp)) AS poll_minute
                    FROM monitoring_logs l
                    JOIN devices d ON d.device_id=l.device_id
                    WHERE COALESCE(d.is_active,1)=1
                    GROUP BY l.device_id
                ), latest_samples AS (
                    SELECT l.device_id,
                        SUM(CASE WHEN l.latency_ms IS NOT NULL AND COALESCE(l.received_count,0)>0
                                 THEN l.latency_ms*l.received_count ELSE 0 END) AS latency_total,
                        SUM(CASE WHEN l.latency_ms IS NOT NULL AND COALESCE(l.received_count,0)>0
                                 THEN l.received_count ELSE 0 END) AS latency_samples
                    FROM monitoring_logs l
                    JOIN latest_poll p ON p.device_id=l.device_id
                        AND strftime('%Y-%m-%d %H:%M:00',l.timestamp)=p.poll_minute
                    GROUP BY l.device_id
                )
                SELECT (SELECT COUNT(*) FROM latest_samples),
                    SUM(latency_total)/NULLIF(SUM(latency_samples),0)
                FROM latest_samples''').fetchone()
            if latest_poll_latency[0]:
                # Current dashboard latency follows the latest complete log stream;
                # never replace a current no-reply result with stale hourly latency.
                avg = latest_poll_latency[1]
            else:
                device_hourly = conn.execute('''SELECT SUM(device_latency_total_ms),SUM(device_latency_samples)
                    FROM metrics_hourly WHERE COALESCE(device_sample_count,0)>0''').fetchone()
                if device_hourly[1]:
                    avg = device_hourly[0] / device_hourly[1]
                else:
                    legacy_hourly = conn.execute('''SELECT
                        SUM(CASE WHEN COALESCE(latency_samples,0)>0 THEN COALESCE(latency_total_ms,0)
                                 ELSE COALESCE(avg_latency_ms,0)*COALESCE(up_count,0) END),
                        SUM(CASE WHEN COALESCE(latency_samples,0)>0 THEN latency_samples
                                 WHEN avg_latency_ms IS NOT NULL THEN COALESCE(up_count,0) ELSE 0 END)
                        FROM metrics_hourly''').fetchone()
                    avg = legacy_hourly[0] / legacy_hourly[1] if legacy_hourly[1] else None
            return jsonify({'total': total, 'online': online, 'offline': offline, 'confirming': confirming, 'degraded': degraded, 'unknown': unknown,
                            'ping_targets': int(active_targets), 'health': round(online / total * 100, 1) if total and last_checked else None,
                            'critical': critical, 'warning': warning, 'open_faults': active,
                            'active_faults': active, 'resolved_faults': resolved,
                            'avg_latency': round(avg, 2) if avg is not None else None,
                            'last_updated': last_checked})
    except Exception as exc:
        logger.exception('overview failed')
        return jsonify({'error': 'The requested monitoring data is temporarily unavailable.'}), 500

CANONICAL_DEVICE_NAMES = {item.name for item in DEVICES}


def device_has_history(conn, device_id):
    history_tables = (
        ('monitoring_logs','device_id'),
        ('metrics','device_id'),
        ('metrics_hourly','device_id'),
        ('faults','device_id'),
        ('fault_history','device_id'),
        ('rule_firings','device_id'),
        ('test_scenarios','injected_device_id'),
    )
    for table, column in history_tables:
        if not table_exists(conn, table):
            continue
        columns = {item[1] for item in conn.execute(f'PRAGMA table_info({table})')}
        if column in columns and conn.execute(
            f'SELECT 1 FROM {table} WHERE {column}=? LIMIT 1', (device_id,)
        ).fetchone():
            return True
    return False


@app.route('/api/devices')
@login_required
def api_devices():
    try:
        vlan = request.args.get('vlan', '').strip()
        search = request.args.get('search', '').strip()
        sql = 'SELECT * FROM devices WHERE 1=1'
        params = []
        if vlan and vlan.isdigit():
            sql += " AND vlan_id=?"; params.append(int(vlan))
        if search:
            sql += ' AND (device_name LIKE ? OR ip_address LIKE ?)'
            params.extend([f'%{search}%', f'%{search}%'])
        sql += ' ORDER BY device_id'
        with get_db() as conn:
            rows = conn.execute(sql, params).fetchall()
            output = []
            for row in rows:
                d = dict(row)
                d.update({
                    'id': d['device_id'], 'name': d['device_name'],
                    'hostname': d['device_name'], 'ip': d['ip_address'],
                    'is_active': bool(d.get('is_active', 1)),
                    # VLAN gateway is derived from the approved /24 topology;
                    # it is not a separately editable per-device setting.
                    'gateway_ip': f"192.168.{int(d['vlan_id'])}.1" if d.get('vlan_id') is not None else None
                })
                protected = d['device_name'] in CANONICAL_DEVICE_NAMES
                has_history = device_has_history(conn, d['id'])
                d['can_delete'] = not protected and not has_history
                d['delete_block_reason'] = (
                    'Protected project topology' if protected
                    else ('History retained' if has_history else '')
                )
                status = str(d.get('status') or 'UNKNOWN').upper()
                d['status'] = (
                    'UP' if status in ('UP','ONLINE','ON') else
                    ('DOWN' if status in ('DOWN','FAULT','OFF') else
                     ('CONFIRMING' if status in ('CONFIRMING','PENDING') else
                      ('DEGRADED' if status in ('DEGRADED','PARTIAL') else 'UNKNOWN')))
                )
                d['device_type_label'] = {'pc':'PC','router':'Router','core_switch':'Core Switch','server':'Server'}.get(str(d.get('device_type') or '').lower(), 'Network Device')
                if not d['is_active']:
                    d['display_status'] = 'PAUSED'
                    d['display_status_label'] = 'Monitoring paused'
                    d['status_label'] = 'Inactive'
                elif d['status'] == 'UP':
                    d['display_status'] = 'ON'
                    d['display_status_label'] = 'Online'
                    d['status_label'] = 'Online'
                elif d['status'] == 'DOWN':
                    active = conn.execute("SELECT COUNT(*) FROM faults WHERE device_id=? AND status IN ('open','acknowledged')", (d['id'],)).fetchone()[0]
                    d['display_status'] = 'FAULT' if active else 'OFF'
                    d['display_status_label'] = 'Fault' if active else 'Offline'
                    d['status_label'] = 'Offline'
                elif d['status'] == 'CONFIRMING':
                    d['display_status'] = 'CONFIRMING'
                    d['display_status_label'] = 'Confirming · retrying'
                    d['status_label'] = 'Confirming'
                elif d['status'] == 'DEGRADED':
                    d['display_status'] = 'DEGRADED'
                    d['display_status_label'] = 'Degraded'
                    d['status_label'] = 'Degraded'
                else:
                    d['display_status'] = 'UNKNOWN'
                    d['display_status_label'] = 'Unknown'
                    d['status_label'] = 'Unknown'
                output.append(d)
            return jsonify(output)
    except Exception as exc:
        logger.exception('devices failed')
        return jsonify({'error': 'The requested monitoring data is temporarily unavailable.'}), 500

def validate_inventory_address(ip, vlan):
    try:
        address = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return None, 'Enter a valid IPv4 address.'
    network = ipaddress.IPv4Network(f'192.168.{vlan}.0/24')
    if address not in network or address in (network.network_address, network.broadcast_address):
        return None, f'Use a valid host address from the selected VLAN {vlan} subnet (192.168.{vlan}.0/24).'
    reserved = {
        target['ip'] for target in get_ping_targets()
        if target['device_type'] in ('router', 'core_switch')
    }
    if str(address) in reserved:
        return None, 'This IP address is reserved for network infrastructure.'
    return str(address), None

@app.route('/api/devices', methods=['POST'])
@admin_required
def create_device():
    data = request.get_json(silent=True) or {}
    name = str(data.get('device_name') or '').strip()
    ip = str(data.get('ip_address') or '').strip()
    device_type = str(data.get('device_type') or '').strip().lower()
    vlan = data.get('vlan_id')
    if not name or len(name) > 80:
        return jsonify({'error': 'Enter a device name (1–80 characters).'}), 400
    if device_type not in ('pc', 'server'):
        return jsonify({'error': 'Only Workstation and Server devices can be added here. Core infrastructure is protected.'}), 400
    if not isinstance(vlan, int) or vlan not in (10, 20, 30, 40):
        return jsonify({'error': 'Select a supported VLAN: 10, 20, 30 or 40.'}), 400
    ip, address_error = validate_inventory_address(ip, vlan)
    if address_error:
        return jsonify({'error': address_error}), 400 if 'reserved' not in address_error else 409
    with get_db() as conn:
        if conn.execute('SELECT 1 FROM devices WHERE lower(device_name)=lower(?)', (name,)).fetchone():
            return jsonify({'error': 'A device with this name already exists.'}), 409
        if conn.execute('SELECT 1 FROM devices WHERE ip_address=?', (ip,)).fetchone():
            return jsonify({'error': 'This IP address is already assigned to a device.'}), 409
        row = conn.execute('''INSERT INTO devices(device_name,ip_address,device_type,vlan_id,location,status,is_active)
            VALUES (?,?,?,?,?,'UNKNOWN',1)''', (name,ip,device_type,vlan,name)).lastrowid
    return jsonify({'message': 'Device added to the monitoring inventory.', 'device_id': row}), 201

@app.route('/api/devices/<int:device_id>', methods=['PUT'])
@admin_required
def update_device(device_id):
    data = request.get_json(silent=True) or {}
    name = str(data.get('device_name') or '').strip()
    ip = str(data.get('ip_address') or '').strip()
    device_type = str(data.get('device_type') or '').strip().lower()
    vlan = data.get('vlan_id')
    if not name or len(name) > 80:
        return jsonify({'error': 'Enter a device name (1–80 characters).'}), 400
    if device_type not in ('pc', 'server'):
        return jsonify({'error': 'Only Workstation and Server devices can be edited here.'}), 400
    if not isinstance(vlan, int) or vlan not in (10, 20, 30, 40):
        return jsonify({'error': 'Select a supported VLAN: 10, 20, 30 or 40.'}), 400
    ip, address_error = validate_inventory_address(ip, vlan)
    if address_error:
        return jsonify({'error': address_error}), 400 if 'reserved' not in address_error else 409
    with get_db() as conn:
        existing = conn.execute('SELECT device_type FROM devices WHERE device_id=?', (device_id,)).fetchone()
        if not existing:
            return jsonify({'error': 'Device not found.'}), 404
        if existing['device_type'] not in ('pc','server'):
            return jsonify({'error': 'Core infrastructure devices are protected.'}), 403
        if conn.execute('SELECT 1 FROM devices WHERE lower(device_name)=lower(?) AND device_id<>?', (name,device_id)).fetchone():
            return jsonify({'error': 'A device with this name already exists.'}), 409
        if conn.execute('SELECT 1 FROM devices WHERE ip_address=? AND device_id<>?', (ip,device_id)).fetchone():
            return jsonify({'error': 'This IP address is already assigned to a device.'}), 409
        conn.execute('''UPDATE devices SET device_name=?,ip_address=?,device_type=?,vlan_id=?,location=?,
            status='UNKNOWN',last_checked_at=NULL WHERE device_id=?''',
            (name,ip,device_type,vlan,name,device_id))
    return jsonify({'message': 'Device details updated. Status will refresh on the next monitoring cycle.'})

@app.route('/api/devices/<int:device_id>', methods=['DELETE'])
@admin_required
def delete_device(device_id):
    with get_db() as conn:
        row = conn.execute(
            'SELECT device_name FROM devices WHERE device_id=?', (device_id,)
        ).fetchone()
        if row is None:
            return jsonify({'error':'Device not found.'}), 404
        if row['device_name'] in CANONICAL_DEVICE_NAMES:
            return jsonify({
                'error':'A device in the approved 11-device project topology cannot be permanently deleted. Deactivate it to preserve the topology and audit history.'
            }), 409

        if device_has_history(conn, device_id):
            return jsonify({
                'error':'This device has monitoring, fault or evaluation history. Deactivate it instead so the audit history is preserved.'
            }), 409
        conn.execute('DELETE FROM devices WHERE device_id=?', (device_id,))
    return jsonify({'message':'Device permanently deleted from the inventory.'})


@app.route('/api/devices/<int:device_id>/active', methods=['POST'])
@admin_required
def set_device_active(device_id):
    data = request.get_json(silent=True) or {}
    active = data.get('is_active')
    if active not in (True, False, 0, 1):
        return jsonify({'error': 'Choose whether the device should be active.'}), 400
    with get_db() as conn:
        row = conn.execute('SELECT device_type,is_active FROM devices WHERE device_id=?', (device_id,)).fetchone()
        if not row:
            return jsonify({'error': 'Device not found.'}), 404
        if row['device_type'] in ('router','core_switch'):
            return jsonify({'error': 'Router and Core Switch monitoring cannot be deactivated.'}), 403
        conn.execute('''UPDATE devices SET is_active=?,
            status=CASE WHEN ?=1 THEN 'UNKNOWN' ELSE status END,
            last_checked_at=CASE WHEN ?=1 THEN NULL ELSE last_checked_at END
            WHERE device_id=?''', (int(bool(active)),int(bool(active)),int(bool(active)),device_id))
    return jsonify({'message': 'Device activated.' if active else 'Device deactivated. Its monitoring history and faults have been preserved.'})

@app.route('/api/topology')
@login_required
def api_topology():
    with get_db() as conn:
        rows = conn.execute("SELECT device_id,device_name,ip_address,device_type,vlan_id,status FROM devices WHERE COALESCE(is_active,1)=1 ORDER BY device_id").fetchall()
    target_count = sum(4 if r['device_type'] in ('router','core_switch') else 1 for r in rows)
    return jsonify({'devices': [dict(r) for r in rows], 'vlans': [10,20,30,40], 'ping_targets': target_count})

@app.route('/api/faults')
@login_required
def api_faults():
    try:
        with get_db() as conn:
            ensure_fault_metadata(conn)
            rows = conn.execute('''SELECT f.fault_id AS id, f.fault_id, f.device_id,
                d.device_name AS device, d.device_name, d.ip_address AS ip, d.device_type,
                f.rule_id,
                CASE WHEN f.rule_id='R02' THEN 'Gateway Unreachable'
                     WHEN f.rule_id='R06' THEN 'Router Uplink Failure'
                     WHEN f.rule_id='R09' THEN 'VLAN Unreachable'
                     WHEN f.rule_id='R01' AND d.device_type IN ('router','core_switch','server') THEN d.device_name || ' Unreachable'
                     ELSE COALESCE(r.rule_name,'Unknown Diagnosis') END AS rule_name,
                COALESCE(f.severity,r.severity) AS severity, r.probable_cause AS description,
                r.probable_cause, r.recommended_action, r.verification_step,
                f.detected_at, f.resolved_at, f.status, f.evidence
                FROM faults f JOIN devices d ON f.device_id=d.device_id
                LEFT JOIN rules r ON f.rule_id=r.rule_id
                WHERE f.status IN ('open','acknowledged') ORDER BY f.detected_at DESC''').fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item['duration'] = format_fault_duration(item.get('detected_at'), item.get('resolved_at'))
                item['status_label'] = {'open':'Open','acknowledged':'Acknowledged','resolved':'Resolved'}.get(str(item.get('status') or '').lower(), 'Unknown')
                item['device_type_label'] = {'pc':'PC','router':'Router','core_switch':'Core Switch','server':'Server'}.get(str(item.get('device_type') or '').lower(), 'Network Device')
                item['diagnosis'] = 'Probable cause: ' + str(item.get('probable_cause') or 'Insufficient evidence; inspect the device and link.')
                result.append(item)
            return jsonify(result)
    except Exception as exc:
        logger.exception('faults failed')
        return jsonify({'error': 'The requested monitoring data is temporarily unavailable.'}), 500

@app.route('/api/faults/<int:fault_id>')
@login_required
def api_fault_detail(fault_id):
    with get_db() as conn:
        ensure_fault_metadata(conn)
        row = conn.execute('''SELECT f.*,d.device_name,d.ip_address,d.device_type,
            d.vlan_id,d.last_checked_at,
            CASE WHEN f.rule_id='R02' THEN 'Gateway Unreachable'
                 WHEN f.rule_id='R06' THEN 'Router Uplink Failure'
                 WHEN f.rule_id='R09' THEN 'VLAN Unreachable'
                 WHEN f.rule_id='R01' AND d.device_type IN ('router','core_switch','server') THEN d.device_name || ' Unreachable'
                 ELSE COALESCE(r.rule_name,'Unknown Diagnosis') END AS rule_name,
            COALESCE(f.severity,r.severity) AS severity,
            r.probable_cause,r.recommended_action,r.verification_step
            FROM faults f JOIN devices d ON d.device_id=f.device_id LEFT JOIN rules r ON r.rule_id=f.rule_id
            WHERE f.fault_id=?''', (fault_id,)).fetchone()
        if not row:
            return jsonify({'error':'Fault not found'}), 404
        result = dict(row)
        vlan_id = result.get('vlan_id')
        rule_id = str(result.get('rule_id') or '').upper()
        evidence = str(result.get('evidence') or '')
        affected_vlans = []
        if rule_id == 'R02':
            match = re.search(r'unreachable for \d+ polls:\s*([0-9,\s]+)', evidence, re.IGNORECASE)
            if match:
                affected_vlans = [int(value) for value in re.findall(r'10|20|30|40', match.group(1))]
            if not affected_vlans:
                affected_vlans = [10, 20, 30, 40]
        elif rule_id == 'R06':
            affected_vlans = [10, 20, 30, 40]
        elif rule_id == 'R07':
            match = re.search(r'192\.168\.(10|20|30|40)\.2\b', evidence)
            if match:
                affected_vlans = [int(match.group(1))]
        elif rule_id == 'R09':
            match = re.search(r'\bVLAN\s+(10|20|30|40)\b', evidence, re.IGNORECASE)
            if match:
                affected_vlans = [int(match.group(1))]
        elif rule_id == 'R11':
            affected_vlans = [20]
        elif rule_id == 'R12':
            affected_vlans = [30]
        elif rule_id == 'R13':
            affected_vlans = [40]
        if not affected_vlans and vlan_id is not None:
            affected_vlans = [int(vlan_id)]
        result['affected_vlans'] = affected_vlans
        if len(affected_vlans) == 1:
            result['vlan_id'] = affected_vlans[0]
            if rule_id == 'R07':
                match = re.search(r'192\.168\.(10|20|30|40)\.2\b', evidence)
                if match:
                    result['ip_address'] = match.group(0)
            elif rule_id in ('R02', 'R09', 'R11', 'R12'):
                result['ip_address'] = f"192.168.{affected_vlans[0]}.1"
        result['vlan_label'] = (
            'All VLANs' if rule_id == 'R06' or set(affected_vlans) == {10, 20, 30, 40}
            else ('VLAN ' + ', '.join(str(value) for value in affected_vlans)
                  if affected_vlans else '—')
        )
        gateway_vlans = [10, 20, 30, 40] if rule_id in ('R02', 'R06') else affected_vlans
        gateway_details = []
        for gateway_vlan in gateway_vlans:
            gateway_ip = f"192.168.{gateway_vlan}.1"
            gateway_row = conn.execute('''SELECT status,timestamp FROM monitoring_logs
                WHERE ip_address=? ORDER BY timestamp DESC,log_id DESC LIMIT 1''',
                (gateway_ip,)).fetchone()
            gateway_status = (
                'Online' if gateway_row and gateway_row['status'] == 'UP' else
                'Offline' if gateway_row and gateway_row['status'] == 'DOWN' else 'Unknown'
            )
            gateway_details.append({
                'vlan_id': gateway_vlan,
                'ip': gateway_ip,
                'status': gateway_status,
                'last_checked_at': gateway_row['timestamp'] if gateway_row else None,
            })
        result['gateway_details'] = gateway_details
        primary_gateway = next(
            (item for item in gateway_details if item['vlan_id'] in affected_vlans),
            gateway_details[0] if gateway_details else None
        )
        result['gateway_ip'] = primary_gateway['ip'] if primary_gateway else None
        result['gateway_status'] = primary_gateway['status'] if primary_gateway else 'Unknown'
        result['gateway_last_checked_at'] = primary_gateway['last_checked_at'] if primary_gateway else None
        result['recent_history'] = [
            dict(event) for event in conn.execute('''SELECT event_type,message,created_at,severity
                FROM fault_history WHERE device_id=?
                ORDER BY created_at DESC,alert_id DESC LIMIT 5''',
                (result['device_id'],)).fetchall()
        ]
        last_successful_poll = conn.execute('''SELECT MAX(timestamp) FROM monitoring_logs
            WHERE device_id=? AND UPPER(status)='UP' ''',
            (result['device_id'],)).fetchone()
        result['last_seen'] = last_successful_poll[0] if last_successful_poll else None
    result['duration'] = format_fault_duration(result.get('detected_at'), result.get('resolved_at'))
    result['status_label'] = {'open':'Open','acknowledged':'Acknowledged','resolved':'Resolved'}.get(str(result.get('status') or '').lower(), 'Unknown')
    result['device_type_label'] = {'pc':'PC','router':'Router','core_switch':'Core Switch','server':'Server'}.get(str(result.get('device_type') or '').lower(), 'Network Device')
    return jsonify(result)

@app.route('/fault/<int:fault_id>')
@login_required
def fault_detail_page(fault_id):
    data = api_fault_detail(fault_id)
    if isinstance(data, tuple):
        return render_template('section.html', page='fault_detail',
                               page_title='Fault Details', user=current_user(),
                               fault=None), 404
    return render_template('section.html', page='fault_detail',
                           page_title='Fault Details', user=current_user(),
                           fault=data.get_json())

@app.route('/api/alerts')
@login_required
def api_alerts():
    try:
        limit = min(max(request.args.get('limit', 10, type=int), 1), 200)
        with get_db() as conn:
            ensure_fault_metadata(conn)
            rows = conn.execute('''SELECT fh.alert_id AS id,fh.alert_id,fh.device_id,d.device_name AS device,
                fh.severity,fh.message,fh.event_type,fh.created_at,fh.read_status FROM fault_history fh
                JOIN devices d ON d.device_id=fh.device_id ORDER BY fh.created_at DESC LIMIT ?''', (limit,)).fetchall()
            output = []
            for row in rows:
                item = dict(row)
                raw_message = str(item.get('message') or '')
                rule_code = raw_message[1:].split('] ', 1)[0] if raw_message.startswith('[') and '] ' in raw_message else None
                if item.get('event_type') == 'Fault Detected' and rule_code:
                    fault_severity = conn.execute(
                        'SELECT severity FROM faults WHERE device_id=? AND rule_id=? ORDER BY detected_at DESC,fault_id DESC LIMIT 1',
                        (item['device_id'], rule_code)
                    ).fetchone()
                    if fault_severity and fault_severity['severity']:
                        item['severity'] = fault_severity['severity']
                item['message'] = clean_fault_message(raw_message)
                item['event_label'] = item.get('event_type') or 'Monitoring Event'
                output.append(item)
            return jsonify(output)
    except Exception as exc:
        return jsonify({'error': 'The requested monitoring data is temporarily unavailable.'}), 500

@app.route('/api/recommendation/<rule_id>')
@login_required
def api_recommendation(rule_id):
    with get_db() as conn:
        row = conn.execute('SELECT rule_id,rule_name,probable_cause,recommended_action,verification_step,severity,category FROM rules WHERE rule_id=?', (rule_id,)).fetchone()
    return (jsonify(dict(row)), 200) if row else (jsonify({'error':'Rule not found'}), 404)

@app.route('/api/history')
@login_required
def api_history():
    limit = min(max(request.args.get('limit',100,type=int),1),500)
    with get_db() as conn:
        rows = conn.execute('SELECT m.*,d.device_name AS device_name FROM metrics m JOIN devices d ON m.device_id=d.device_id ORDER BY m.timestamp DESC LIMIT ?', (limit,)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/logs')
@login_required
def api_logs():
    # 64 rows per page keeps the expected 8,726-record history to 137 pages.
    per_page = 64
    page = max(request.args.get('page', 1, type=int), 1)
    search = request.args.get('search', '').strip()
    date_filter = request.args.get('date', '').strip()
    vlan_filter = request.args.get('vlan', '').strip()
    status_filter = request.args.get('status', '').strip().upper()
    where = []
    params = []
    if search:
        where.append('d.device_name LIKE ?')
        params.append(f'%{search}%')
    if date_filter:
        if not valid_iso_date(date_filter):
            return jsonify({'error':'Date filter must use YYYY-MM-DD format'}), 400
        where.append('date(l.timestamp)=?')
        params.append(date_filter)
    if vlan_filter:
        if not vlan_filter.isdigit():
            return jsonify({'error':'VLAN filter must be a numeric VLAN ID'}), 400
        where.append('l.vlan_id=?')
        params.append(int(vlan_filter))
    if status_filter:
        if status_filter not in ('UP','DOWN'):
            return jsonify({'error':'Status filter must be UP or DOWN'}), 400
        where.append('l.status=?')
        params.append(status_filter)
    clause = (' WHERE ' + ' AND '.join(where)) if where else ''
    with get_db() as conn:
        total = conn.execute(
            'SELECT COUNT(*) FROM monitoring_logs l JOIN devices d ON d.device_id=l.device_id' + clause,
            params
        ).fetchone()[0]
        pages = max((total + per_page - 1)//per_page, 1)
        page = min(page, pages)
        rows = conn.execute('''SELECT l.log_id AS metric_id,l.timestamp,d.device_name AS device,
            l.ip_address AS ip_address_assigned,l.vlan_id,
            CASE WHEN l.status='UP' THEN 'Online' ELSE 'Offline' END AS icmp_status,
            l.sent_count,l.received_count,ROUND(l.latency_ms,2) AS latency_ms,
            ROUND(l.packet_loss_percent,1) AS packet_loss_percent,l.message
            FROM monitoring_logs l JOIN devices d ON d.device_id=l.device_id''' + clause +
            ' ORDER BY l.timestamp DESC,l.log_id DESC LIMIT ? OFFSET ?',
            params + [per_page, (page-1)*per_page]
        ).fetchall()
    columns = [
        {'key':'timestamp','label':'Timestamp'},
        {'key':'device','label':'Device'},
        {'key':'ip_address_assigned','label':'IP Address'},
        {'key':'vlan_id','label':'VLAN'},
        {'key':'icmp_status','label':'Status'},
        {'key':'sent_count','label':'Packets Sent'},
        {'key':'received_count','label':'Packets Received'},
        {'key':'latency_ms','label':'Latency (ms)'},
        {'key':'packet_loss_percent','label':'Packet Loss (%)'},
        {'key':'message','label':'Message'},
    ]
    return jsonify({'items':[dict(row) for row in rows], 'columns':columns,
                    'total':total, 'page':page, 'per_page':per_page, 'pages':pages})

@app.route('/api/hourly')
@login_required
def api_hourly():
    device_id = request.args.get('device_id', type=int)
    with get_db() as conn:
        if device_id:
            rows = conn.execute('SELECT mh.*,d.device_name FROM metrics_hourly mh JOIN devices d ON d.device_id=mh.device_id WHERE mh.device_id=? ORDER BY mh.hour_start DESC LIMIT 168', (device_id,)).fetchall()
        else:
            rows = conn.execute('SELECT mh.*,d.device_name FROM metrics_hourly mh JOIN devices d ON d.device_id=mh.device_id ORDER BY mh.hour_start DESC LIMIT 500').fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/graph')
@login_required
def api_graph():
    ranges = {'1h': 1, '6h': 6, '24h': 24, '7d': 168}
    selected = request.args.get('range', '1h')
    if selected not in ranges:
        return jsonify({'error':'range must be 1h, 6h, 24h or 7d'}), 400
    # SQLite CURRENT_TIMESTAMP/strftime('now') are UTC; use the same clock for history cutoffs.
    cutoff = (datetime.utcnow() - timedelta(hours=ranges[selected])).isoformat(sep=' ')
    with get_db() as conn:
        # monitoring_logs contains every target on every poll. Build minute-level
        # samples from this complete stream instead of mixing it with metrics,
        # which intentionally stores only fault-related detail and would bias
        # the graph toward unhealthy periods.
        detailed = []
        if table_exists(conn, 'monitoring_logs'):
            detailed = conn.execute('''WITH device_minute AS (
                SELECT strftime('%Y-%m-%d %H:%M:00',l.timestamp) AS time,
                    l.device_id,
                    CASE WHEN COUNT(*) >= CASE
                              WHEN d.device_type IN ('router','core_switch') THEN 4
                              ELSE 1 END
                              AND MIN(CASE WHEN UPPER(l.status)='UP' THEN 1 ELSE 0 END)=1
                         THEN 1 ELSE 0 END AS is_up,
                    SUM(COALESCE(l.sent_count,0)) AS sent,
                    SUM(COALESCE(l.received_count,0)) AS received,
                    SUM(CASE WHEN l.latency_ms IS NOT NULL AND COALESCE(l.received_count,0)>0
                             THEN l.latency_ms*l.received_count ELSE 0 END) AS latency_total,
                    SUM(CASE WHEN l.latency_ms IS NOT NULL AND COALESCE(l.received_count,0)>0
                             THEN l.received_count ELSE 0 END) AS latency_samples
                FROM monitoring_logs l
                JOIN devices d ON d.device_id=l.device_id
                WHERE l.timestamp>=? AND COALESCE(d.is_active,1)=1
                GROUP BY strftime('%Y-%m-%d %H:%M:00',l.timestamp),l.device_id
            )
            SELECT time,
                ROUND(SUM(is_up)*100.0/COUNT(*),1) AS availability,
                CASE WHEN SUM(latency_samples)>0
                     THEN ROUND(SUM(latency_total)/SUM(latency_samples),2)
                     ELSE NULL END AS latency,
                CASE WHEN SUM(sent)>0
                     THEN ROUND((SUM(sent)-SUM(received))*100.0/SUM(sent),1)
                     ELSE NULL END AS packet_loss,
                SUM(is_up) AS online,COUNT(*) AS total
            FROM device_minute GROUP BY time ORDER BY time''',(cutoff,)).fetchall()
        if detailed:
            points = [dict(row) for row in detailed]
        else:
            # Legacy databases may have hourly aggregates but no recent
            # per-poll log rows. Keep those historical samples visible.
            hourly = conn.execute('''SELECT hour_start AS time,
                ROUND(CASE WHEN SUM(COALESCE(device_latency_samples,0))>0
                     THEN SUM(COALESCE(device_latency_total_ms,0))/SUM(device_latency_samples)
                     WHEN SUM(COALESCE(latency_samples,0))>0
                     THEN SUM(COALESCE(latency_total_ms,0))/SUM(latency_samples)
                     ELSE AVG(avg_latency_ms) END,2) AS latency,
                CASE WHEN SUM(COALESCE(device_sent_count,0))>0
                     THEN ROUND((SUM(COALESCE(device_sent_count,0))-SUM(COALESCE(device_received_count,0)))*100.0/
                          SUM(COALESCE(device_sent_count,0)),1)
                     WHEN SUM(COALESCE(sent_count,0))>0
                     THEN ROUND((SUM(COALESCE(sent_count,0))-SUM(COALESCE(received_count,0)))*100.0/
                          SUM(COALESCE(sent_count,0)),1)
                     WHEN SUM(COALESCE(device_packet_loss_samples,0))>0
                     THEN ROUND(SUM(COALESCE(device_packet_loss_total,0))/SUM(device_packet_loss_samples),1)
                     WHEN SUM(COALESCE(packet_loss_samples,0))>0
                     THEN ROUND(SUM(COALESCE(packet_loss_total,0))/SUM(packet_loss_samples),1)
                     ELSE ROUND(MAX(max_packet_loss),1) END AS packet_loss,
                CASE WHEN SUM(COALESCE(device_sample_count,0))>0
                     THEN ROUND(SUM(COALESCE(device_up_count,0))*100.0/SUM(device_sample_count),1)
                     WHEN SUM(COALESCE(up_count,0)+COALESCE(down_count,0))>0
                     THEN ROUND(SUM(COALESCE(up_count,0))*100.0/
                          SUM(COALESCE(up_count,0)+COALESCE(down_count,0)),1)
                     ELSE NULL END AS availability,
                CASE WHEN SUM(COALESCE(device_sample_count,0))>0
                     THEN SUM(COALESCE(device_up_count,0))
                     ELSE SUM(COALESCE(up_count,0)) END AS online,
                CASE WHEN SUM(COALESCE(device_sample_count,0))>0
                     THEN SUM(COALESCE(device_sample_count,0))
                     ELSE SUM(COALESCE(up_count,0)+COALESCE(down_count,0)) END AS total
                FROM metrics_hourly WHERE hour_start>=? GROUP BY hour_start ORDER BY hour_start''',
                (cutoff,)).fetchall()
            points = [dict(row) for row in hourly]
    return jsonify({'range':selected, 'points':points})

@app.route('/api/service-checks')
@login_required
def api_service_checks():
    try:
        with get_db() as conn:
            if not table_exists(conn, 'service_checks'):
                return jsonify([])
            rows = conn.execute('SELECT check_type,target,status,latency_ms,details,checked_at FROM service_checks ORDER BY checked_at DESC,check_id DESC LIMIT 100').fetchall()
        labels = {'TCP':'TCP Port','HTTP':'HTTP / HTTPS','DNS':'DNS','DHCP':'DHCP','SNMP':'SNMP','SNMP_CPU':'SNMP CPU'}
        output = []
        for row in rows:
            item = dict(row)
            check_type = str(item.get('check_type') or '').upper()
            target = str(item.get('target') or '')
            details = str(item.get('details') or '')
            item['service_label'] = labels.get(check_type, 'Other Service')
            item['host_label'] = '—'
            item['port_label'] = '—'
            if check_type == 'TCP':
                host, separator, port = target.rpartition(':')
                if separator and port.isdigit():
                    item['host_label'], item['port_label'] = host, port
                else:
                    item['host_label'] = target or '—'
            elif check_type == 'HTTP':
                try:
                    parsed = urlsplit(target)
                    host = parsed.hostname
                    configured_port = parsed.port
                except ValueError:
                    host = None
                    configured_port = None
                    item['host_label'] = 'Invalid target'
                    item['port_label'] = 'Invalid'
                else:
                    item['host_label'] = host or '—'
                    default_port = 443 if parsed.scheme.lower() == 'https' else 80
                    item['port_label'] = str(configured_port or default_port) if host else '—'
            elif check_type == 'DNS':
                item['host_label'] = target.split(' -> ', 1)[0].strip() or '—'
                item['port_label'] = '53/UDP'
            elif check_type == 'DHCP':
                item['host_label'] = target or '—'
                item['port_label'] = '67/UDP'
            elif check_type in ('SNMP', 'SNMP_CPU', 'SNMP_INTERFACE', 'SNMP_PORT_VLAN', 'SNMP_BROADCAST'):
                match = re.search(r'SNMP_HOST=([^;\s]+)', details)
                item['host_label'] = match.group(1) if match else (target or '—')
                item['port_label'] = '161/UDP'
            state = str(item.get('status') or '').upper()
            item['status_label'] = 'Online' if state == 'UP' else ('Unavailable' if state == 'DOWN' else 'Check error')
            item['response_label'] = f"{float(item['latency_ms']):.2f} ms" if item.get('latency_ms') is not None else '—'
            output.append(item)
        return jsonify(output)
    except sqlite3.Error:
        logger.exception('service checks query failed')
        return jsonify({'error':'Could not read service-check history'}), 500


@app.route('/api/rules')
@login_required
def api_rules():
    with get_db() as conn:
        rows = conn.execute('SELECT * FROM rules ORDER BY rule_id').fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/fault/<int:fault_id>/acknowledge', methods=['POST'])
@admin_required
def api_acknowledge(fault_id):
    with get_db() as conn:
        ensure_fault_history_event_type(conn)
        cur = conn.execute("UPDATE faults SET status='acknowledged' WHERE fault_id=? AND status='open'", (fault_id,))
        if cur.rowcount == 0:
            return jsonify({'error':'Fault ID not found or already acknowledged'}), 404
        device = conn.execute('SELECT device_id,device_name FROM faults JOIN devices USING(device_id) WHERE fault_id=?',(fault_id,)).fetchone()
        conn.execute("INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,'Info',?,'Fault Acknowledged')",
                     (device['device_id'], f"Fault for {device['device_name']} acknowledged by {session.get('username','admin')}"))
    return jsonify({'status':'acknowledged','id':fault_id})

@app.route('/api/fault/<int:fault_id>/resolve', methods=['POST'])
@admin_required
def api_resolve(fault_id):
    with get_db() as conn:
        ensure_fault_history_event_type(conn)
        # Apply the fault metadata fields here as well, so the first manual
        # resolution works even if the monitor service has not polled yet.
        fault_columns = {row[1] for row in conn.execute('PRAGMA table_info(faults)')}
        if 'severity' not in fault_columns:
            conn.execute('ALTER TABLE faults ADD COLUMN severity TEXT')
        if 'resolved_by' not in fault_columns:
            conn.execute('ALTER TABLE faults ADD COLUMN resolved_by TEXT')
        if 'resolution_verification' not in fault_columns:
            conn.execute('ALTER TABLE faults ADD COLUMN resolution_verification TEXT')
        fault = conn.execute('''SELECT f.fault_id,f.device_id,f.rule_id,f.detected_at,
                d.device_name,d.ip_address,d.vlan_id
            FROM faults f JOIN devices d ON d.device_id=f.device_id
            WHERE f.fault_id=? AND f.status IN ('open','acknowledged')''',
            (fault_id,)).fetchone()
        if fault is None:
            return jsonify({'error':'Fault ID not found or already resolved'}), 404

        if fault['rule_id'] not in ('R01','R02'):
            return jsonify({
                'error':'This diagnosis is cleared automatically when its rule-specific monitoring evidence confirms recovery. Wait for the next monitoring poll.'
            }), 409

        device_ip = str(fault['ip_address'])
        gateway_ip = f"192.168.{int(fault['vlan_id'])}.1"
        try:
            if fault['rule_id'] == 'R02':
                gateway_ips = [f"192.168.{vlan}.1" for vlan in (10,20,30,40)]
                gateway_results = [(ip, ping_ip_details(ip, count=1)) for ip in gateway_ips]
                missing = [ip for ip,result in gateway_results if result[4] <= 0]
                if missing:
                    return jsonify({
                        'error':'One or more VLAN gateways are still unreachable. The shared gateway fault cannot be resolved yet.',
                        'verification':'Unreachable gateway(s): '+', '.join(missing)
                    }), 409
                device_reachable = True
                gateway_reachable = True
                verification = 'All four VLAN gateways replied to one verification ping each.'
            else:
                device_result = ping_ip_details(device_ip, count=3)
                device_reachable = bool(device_result[4] > 0)
                gateway_reachable = None
                if gateway_ip != device_ip:
                    gateway_result = ping_ip_details(gateway_ip, count=1)
                    gateway_reachable = bool(gateway_result[4] > 0)
                if not device_reachable:
                    if gateway_reachable:
                        message = f"{fault['device_name']} is still unreachable. Fault cannot be resolved yet."
                        return jsonify({'error':message,'verification':'Device unreachable; VLAN gateway reachable.'}), 409
                    message = (
                        f"{fault['device_name']} and VLAN {fault['vlan_id']} gateway "
                        f"({gateway_ip}) are both unreachable. Keep the fault open until monitoring confirms recovery."
                    )
                    return jsonify({'error':message,'verification':'Device and VLAN gateway are both unreachable.'}), 409
                gateway_text = (
                    f"VLAN gateway {gateway_ip} replied to 1 verification ping."
                    if gateway_reachable else "No separate gateway check was required for this device."
                )
                verification = f"Device {device_ip} replied to 3 verification pings. {gateway_text}"
        except Exception:
            logger.exception('fault resolution verification failed for fault %s', fault_id)
            return jsonify({'error':'Verification scan failed. Fault remains open.'}), 503

        duration = format_fault_duration(fault['detected_at'])
        resolved = conn.execute('''UPDATE faults SET status='resolved',resolved_at=CURRENT_TIMESTAMP,
            resolved_by=?,resolution_verification=?
            WHERE fault_id=? AND status IN ('open','acknowledged')''',
            (session.get('username','admin'),verification,fault_id))
        if resolved.rowcount != 1:
            return jsonify({'error':'Fault state changed; refresh and try again.'}), 409
        conn.execute("UPDATE devices SET status='UP',last_checked_at=CURRENT_TIMESTAMP WHERE device_id=?",
                     (fault['device_id'],))
        conn.execute("INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,'Info',?,'Fault Resolved')",
                     (fault['device_id'], f"Manually resolved in {duration} - {verification}"))
        if fault['rule_id'] == 'R01':
            conn.execute("INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,'Info',?,'Device Recovered')",
                         (fault['device_id'], f"{fault['device_name']} recovered after verified connectivity checks"))
        else:
            conn.execute("INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,'Info',?,'Condition Recovered')",
                         (fault['device_id'], f"{fault['device_name']} condition {fault['rule_id']} recovered after verified checks"))
    return jsonify({'status':'resolved','id':fault_id,'verification':verification})

@app.route('/api/scan', methods=['POST'])
@admin_required
def api_scan():
    script = os.path.join(BASE_DIR, 'monitor_db.py')
    env = os.environ.copy()
    env['DB_PATH'] = app.config['DATABASE']
    try:
        result = subprocess.run([sys.executable, script, '--once'], cwd=BASE_DIR,
                                env=env, capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            return jsonify({'error':'Scan failed, try again'}), 500
        return jsonify({'success': True,
                        'message':'Scan completed. Device and configured service results have been refreshed.'}), 200
    except subprocess.TimeoutExpired:
        return jsonify({'error':'Scan failed, try again'}), 504
    except Exception:
        logger.exception('scan failed')
        return jsonify({'error':'Scan failed, try again'}), 500

@app.route('/api/report.pdf')
@login_required
def report_pdf():
    start_date = request.args.get('start_date', '').strip()
    end_date = request.args.get('end_date', '').strip()
    if ((start_date and not valid_iso_date(start_date)) or
            (end_date and not valid_iso_date(end_date))):
        return jsonify({'error': 'Dates must use YYYY-MM-DD format'}), 400
    if start_date and end_date and start_date > end_date:
        return jsonify({'error': 'Start date must be on or before end date'}), 400

    fault_clauses, fault_params = [], []
    metric_clauses, metric_params = [], []
    if start_date:
        fault_clauses.append('date(f.detected_at) >= date(?)')
        fault_params.append(start_date)
        metric_clauses.append('date(ts) >= date(?)')
        metric_params.append(start_date)
    if end_date:
        fault_clauses.append('date(f.detected_at) <= date(?)')
        fault_params.append(end_date)
        metric_clauses.append('date(ts) <= date(?)')
        metric_params.append(end_date)
    fault_sql = '''SELECT d.device_name,f.status,f.detected_at,f.resolved_at,f.evidence,
        COALESCE(f.severity,r.severity,'Warning') AS severity,
        CASE WHEN f.rule_id='R02' THEN 'Gateway Unreachable'
             WHEN f.rule_id='R06' THEN 'Router Uplink Failure'
             WHEN f.rule_id='R09' THEN 'VLAN Unreachable'
             WHEN f.rule_id='R01' AND d.device_type IN ('router','core_switch','server') THEN d.device_name || ' Unreachable'
             ELSE COALESCE(r.rule_name,'Network condition') END AS diagnosis
        FROM faults f JOIN devices d ON d.device_id=f.device_id
        LEFT JOIN rules r ON r.rule_id=f.rule_id'''
    if fault_clauses:
        fault_sql += ' WHERE ' + ' AND '.join(fault_clauses)
    fault_sql += ' ORDER BY f.detected_at DESC LIMIT 100'
    metric_sql = 'SELECT MIN(ts), MAX(ts) FROM (SELECT timestamp AS ts FROM monitoring_logs UNION ALL SELECT timestamp AS ts FROM metrics UNION ALL SELECT hour_start AS ts FROM metrics_hourly)'
    if metric_clauses:
        metric_sql += ' WHERE ' + ' AND '.join(metric_clauses)

    with get_db() as conn:
        ensure_fault_metadata(conn)
        devices = conn.execute('SELECT device_name,ip_address,device_type,vlan_id,status,is_active FROM devices ORDER BY device_id').fetchall()
        faults = conn.execute(fault_sql, fault_params).fetchall()
        event_history = []
        if table_exists(conn, 'fault_history'):
            ensure_fault_history_event_type(conn)
            event_where = ' WHERE date(fh.created_at)>=date(?)' if start_date else ''
            event_params = [start_date] if start_date else []
            if end_date:
                event_where += (' AND ' if event_where else ' WHERE ') + 'date(fh.created_at)<=date(?)'
                event_params.append(end_date)
            event_history = conn.execute('''SELECT d.device_name,fh.event_type,fh.severity,fh.message,fh.created_at
                FROM fault_history fh JOIN devices d ON d.device_id=fh.device_id''' +
                event_where + ' ORDER BY fh.created_at DESC,fh.alert_id DESC LIMIT 60',
                event_params).fetchall()
        online = conn.execute("SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND UPPER(status) IN ('UP','ONLINE','ON')").fetchone()[0]
        total = conn.execute('SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1').fetchone()[0]
        last_checked = conn.execute(
            'SELECT MAX(last_checked_at) FROM devices WHERE COALESCE(is_active,1)=1'
        ).fetchone()[0]
        active_fault_sql = "SELECT COUNT(*) FROM faults WHERE status IN ('open','acknowledged')"
        active_fault_params = []
        resolved_fault_sql = "SELECT COUNT(*) FROM faults WHERE status='resolved'"
        resolved_fault_params = []
        if start_date:
            active_fault_sql += " AND date(detected_at)>=date(?)"
            active_fault_params.append(start_date)
            resolved_fault_sql += " AND date(resolved_at)>=date(?)"
            resolved_fault_params.append(start_date)
        if end_date:
            active_fault_sql += " AND date(detected_at)<=date(?)"
            active_fault_params.append(end_date)
            resolved_fault_sql += " AND date(resolved_at)<=date(?)"
            resolved_fault_params.append(end_date)
        active_faults = conn.execute(active_fault_sql, active_fault_params).fetchone()[0]
        resolved_faults = conn.execute(resolved_fault_sql, resolved_fault_params).fetchone()[0]
        date_range = conn.execute(metric_sql, metric_params).fetchone()
        hourly_clauses, hourly_params = [], []
        if start_date:
            hourly_clauses.append('date(hour_start) >= date(?)')
            hourly_params.append(start_date)
        if end_date:
            hourly_clauses.append('date(hour_start) <= date(?)')
            hourly_params.append(end_date)
        hourly_where = (' WHERE ' + ' AND '.join(hourly_clauses)) if hourly_clauses else ''
        metric_summary = conn.execute('''SELECT
            CASE WHEN SUM(COALESCE(device_latency_samples,0))>0
                 THEN SUM(COALESCE(device_latency_total_ms,0))/SUM(device_latency_samples)
                 WHEN SUM(COALESCE(latency_samples,0))>0
                 THEN SUM(COALESCE(latency_total_ms,0))/SUM(latency_samples)
                 ELSE AVG(avg_latency_ms) END AS avg_latency,
            CASE WHEN SUM(COALESCE(device_sent_count,0))>0
                 THEN (SUM(device_sent_count)-SUM(device_received_count))*100.0/SUM(device_sent_count)
                 WHEN SUM(COALESCE(sent_count,0))>0
                 THEN (SUM(sent_count)-SUM(received_count))*100.0/SUM(sent_count)
                 WHEN SUM(COALESCE(device_packet_loss_samples,0))>0
                 THEN SUM(device_packet_loss_total)/SUM(device_packet_loss_samples)
                 WHEN SUM(COALESCE(packet_loss_samples,0))>0
                 THEN SUM(packet_loss_total)/SUM(packet_loss_samples)
                 ELSE MAX(max_packet_loss) END AS packet_loss,
            CASE WHEN SUM(COALESCE(device_sample_count,0))>0
                 THEN SUM(device_up_count)*100.0/SUM(device_sample_count)
                 WHEN SUM(COALESCE(up_count,0)+COALESCE(down_count,0))>0
                 THEN SUM(up_count)*100.0/SUM(up_count+down_count)
                 ELSE NULL END AS availability,
            CASE WHEN SUM(COALESCE(device_sent_count,0))>0
                 THEN SUM(device_sent_count) ELSE SUM(COALESCE(sent_count,0)) END AS packets_sent,
            CASE WHEN SUM(COALESCE(device_sent_count,0))>0
                 THEN SUM(device_received_count) ELSE SUM(COALESCE(received_count,0)) END AS packets_received
            FROM metrics_hourly''' + hourly_where, hourly_params).fetchone()
        detail_clauses, detail_params = [], []
        if start_date:
            detail_clauses.append('date(timestamp)>=date(?)')
            detail_params.append(start_date)
        if end_date:
            detail_clauses.append('date(timestamp)<=date(?)')
            detail_params.append(end_date)
        detail_where = (' WHERE ' + ' AND '.join(detail_clauses)) if detail_clauses else ''
        # monitoring_logs is the complete per-target poll stream. Fault-only
        # metrics rows must never be used as a fallback for network-wide KPIs.
        log_where = detail_where.replace('timestamp', 'l.timestamp')
        # Match the dashboard graph and detailed_log_count: inactive devices
        # must not affect period-wide availability, latency or packet-loss KPIs.
        summary_where = log_where + (' AND ' if log_where else ' WHERE ') + 'COALESCE(d.is_active,1)=1'
        detailed_summary = conn.execute('''WITH device_poll AS (
            SELECT strftime('%Y-%m-%d %H:%M',l.timestamp) AS poll_minute,
                l.device_id,
                CASE WHEN d.device_type IN ('router','core_switch') THEN 4 ELSE 1 END AS expected_targets,
                COUNT(*) AS observed_targets,
                SUM(CASE WHEN UPPER(l.status)='UP' THEN 1 ELSE 0 END) AS up_targets,
                SUM(COALESCE(l.sent_count,0)) AS sent_count,
                SUM(COALESCE(l.received_count,0)) AS received_count,
                SUM(CASE WHEN l.latency_ms IS NOT NULL
                         THEN l.latency_ms*COALESCE(l.received_count,0) ELSE 0 END) AS latency_total,
                SUM(CASE WHEN l.latency_ms IS NOT NULL
                         THEN COALESCE(l.received_count,0) ELSE 0 END) AS latency_samples
            FROM monitoring_logs l JOIN devices d ON d.device_id=l.device_id''' +
            summary_where + '''
            GROUP BY strftime('%Y-%m-%d %H:%M',l.timestamp),l.device_id
        )
        SELECT SUM(latency_total)/NULLIF(SUM(latency_samples),0) AS avg_latency,
            (SUM(sent_count)-SUM(received_count))*100.0/NULLIF(SUM(sent_count),0) AS packet_loss,
            SUM(CASE WHEN observed_targets=expected_targets AND up_targets=expected_targets
                     THEN 1 ELSE 0 END)*100.0
                / NULLIF(SUM(CASE WHEN observed_targets=expected_targets THEN 1 ELSE 0 END),0)
                AS availability,
            SUM(sent_count) AS packets_sent,
            SUM(received_count) AS packets_received
            FROM device_poll''', detail_params).fetchone()
        trend_where = ' WHERE COALESCE(d.is_active,1)=1'
        if log_where:
            trend_where += ' AND ' + log_where.split(' WHERE ', 1)[1]
        detailed_log_count = conn.execute(
            'SELECT COUNT(*) FROM monitoring_logs l JOIN devices d ON d.device_id=l.device_id' + trend_where,
            detail_params
        ).fetchone()[0]
        trend_rows = conn.execute('''WITH device_minute AS (
            SELECT strftime('%Y-%m-%d %H:%M:00',l.timestamp) AS time,
                l.device_id,
                CASE WHEN COUNT(*) >= CASE
                          WHEN d.device_type IN ('router','core_switch') THEN 4
                          ELSE 1 END
                          AND MIN(CASE WHEN UPPER(l.status)='UP' THEN 1 ELSE 0 END)=1
                     THEN 1 ELSE 0 END AS is_up
            FROM monitoring_logs l
            JOIN devices d ON d.device_id=l.device_id''' + trend_where + '''
            GROUP BY strftime('%Y-%m-%d %H:%M:00',l.timestamp),l.device_id
        ), availability_by_minute AS (
            SELECT time,ROUND(SUM(is_up)*100.0/COUNT(*),1) AS availability
            FROM device_minute GROUP BY time ORDER BY time DESC LIMIT 24
        )
        SELECT time,availability FROM availability_by_minute ORDER BY time''', detail_params).fetchall()
        eval_sql = 'SELECT outcome,COUNT(*) AS count FROM test_results'
        eval_params = []
        if start_date or end_date:
            eval_conditions = []
            if start_date:
                eval_conditions.append('date(tested_at)>=date(?)')
                eval_params.append(start_date)
            if end_date:
                eval_conditions.append('date(tested_at)<=date(?)')
                eval_params.append(end_date)
            eval_sql += ' WHERE ' + ' AND '.join(eval_conditions)
        eval_sql += ' GROUP BY outcome'
        eval_counts = {row['outcome']: row['count'] for row in conn.execute(
            eval_sql, eval_params).fetchall()}
        service_rows = []
        if table_exists(conn, 'service_checks'):
            service_sql = '''SELECT check_type,target,status,latency_ms,details,checked_at
                FROM service_checks'''
            service_params = []
            if start_date or end_date:
                service_conditions = []
                if start_date:
                    service_conditions.append('date(checked_at)>=date(?)')
                    service_params.append(start_date)
                if end_date:
                    service_conditions.append('date(checked_at)<=date(?)')
                    service_params.append(end_date)
                service_sql += ' WHERE ' + ' AND '.join(service_conditions)
            service_sql += ' ORDER BY checked_at DESC,check_id DESC LIMIT 30'
            service_rows = conn.execute(service_sql, service_params).fetchall()
        vlan_rows = conn.execute('''SELECT vlan_id,COUNT(*) AS total,
            SUM(CASE WHEN UPPER(status) IN ('UP','ONLINE','ON') THEN 1 ELSE 0 END) AS online,
            SUM(CASE WHEN device_type='pc' THEN 1 ELSE 0 END) AS pcs_total,
            SUM(CASE WHEN device_type='pc' AND UPPER(status) IN ('UP','ONLINE','ON') THEN 1 ELSE 0 END) AS pcs_online,
            SUM(CASE WHEN device_type='server' THEN 1 ELSE 0 END) AS servers_total,
            SUM(CASE WHEN device_type='server' AND UPPER(status) IN ('UP','ONLINE','ON') THEN 1 ELSE 0 END) AS servers_online,
            SUM(CASE WHEN device_type IN ('router','core_switch') THEN 1 ELSE 0 END) AS infrastructure_total,
            SUM(CASE WHEN device_type IN ('router','core_switch') AND UPPER(status) IN ('UP','ONLINE','ON') THEN 1 ELSE 0 END) AS infrastructure_online
            FROM devices WHERE COALESCE(is_active,1)=1 AND vlan_id IS NOT NULL GROUP BY vlan_id ORDER BY vlan_id''').fetchall()

    tp, fp, tn, fn = (eval_counts.get(key, 0) for key in ('TP','FP','TN','FN'))
    eval_total = tp + fp + tn + fn
    precision = tp/(tp+fp)*100 if tp+fp else None
    recall = tp/(tp+fn)*100 if tp+fn else None
    f1 = (2*precision*recall/(precision+recall) if precision+recall else 0.0) if precision is not None and recall is not None else None
    accuracy = (tp+tn)/eval_total*100 if eval_total else None
    period_start = date_range[0] or (start_date or 'No metric history recorded')
    period_end = date_range[1] or (end_date or 'No metric history recorded')
    requested_period = f"{start_date or 'Beginning'} to {end_date or 'Present'}" if start_date or end_date else f"{period_start} to {period_end}"
    # Prefer the complete per-poll monitoring stream whenever it exists in
    # the selected period. This matches /api/graph and prevents stale hourly
    # aggregates from contradicting current dashboard analytics. Hourly data is
    # a compatibility fallback only when no detailed logs exist.
    if detailed_log_count:
        avg_latency = detailed_summary['avg_latency']
        packet_loss = detailed_summary['packet_loss']
        availability = detailed_summary['availability']
        packets_sent = detailed_summary['packets_sent'] or 0
        packets_received = detailed_summary['packets_received'] or 0
    else:
        avg_latency = metric_summary['avg_latency']
        packet_loss = metric_summary['packet_loss']
        availability = metric_summary['availability']
        packets_sent = metric_summary['packets_sent'] or 0
        packets_received = metric_summary['packets_received'] or 0
    health = online/total*100 if total and last_checked else None
    type_labels = {'pc':'PC','router':'Router','core_switch':'Core Switch','server':'Server'}
    status_labels = {'UP':'Online','ONLINE':'Online','ON':'Online','DOWN':'Offline','FAULT':'Offline','OFF':'Offline','CONFIRMING':'Confirming','DEGRADED':'Degraded'}
    service_labels = {'TCP':'TCP Port','HTTP':'HTTP / HTTPS','DNS':'DNS','DHCP':'DHCP','SNMP':'SNMP','SNMP_CPU':'SNMP CPU'}
    fmt_metric = lambda value: f'{value:.1f}%' if value is not None else 'Not enough test data'
    lines = [
        'COLLEGE NETWORK MONITORING AND FAULT DIAGNOSIS SYSTEM',
        'NETWORK MONITORING REPORT',
        f'Generated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")} UTC',
        f'Report Period: {requested_period}',
        f'Metric History: {period_start} to {period_end}',
        '',
        'EXECUTIVE SUMMARY',
        f'Current Network Health: {online}/{total} devices online ({health:.1f}%)' if health is not None else 'Current Network Health: Awaiting first monitoring poll',
        f'Current Last Checked: {last_checked or "Not yet checked"}',
        f'Availability: {availability:.1f}%' if availability is not None else 'Availability: —',
        f'Average Latency: {avg_latency:.2f} ms' if avg_latency is not None else 'Average Latency: —',
        f'Packet Loss: {packet_loss:.1f}%' if packet_loss is not None else 'Packet Loss: —',
        f'ICMP Replies: {packets_received}/{packets_sent}',
        f'Active Faults: {active_faults} | Resolved Faults: {resolved_faults}',
        '',
        'SYSTEM EVALUATION',
        f'Precision: {fmt_metric(precision)} | Recall: {fmt_metric(recall)}',
        f'F1 Score: {fmt_metric(f1)} | Accuracy: {fmt_metric(accuracy)}',
        f'Completed Evaluation Tests: {eval_total}',
        'Confusion Matrix: TP {0} | FP {1} | TN {2} | FN {3}'.format(tp,fp,tn,fn),
        '',
        'CURRENT DEVICE INVENTORY',
    ]
    for row in devices:
        raw = str(row['status'] or '').upper()
        display_status = 'Inactive' if not row['is_active'] else status_labels.get(raw,'Unknown')
        lines.append(f"{row['device_name']} | {row['ip_address']} | {type_labels.get(row['device_type'],'Network Device')} | VLAN {row['vlan_id'] or '—'} | {display_status}")
    lines += ['', 'CURRENT VLAN SUMMARY']
    for row in vlan_rows:
        parts = []
        if row['pcs_total']:
            parts.append(f"PCs {row['pcs_online'] or 0}/{row['pcs_total']} online")
        if row['servers_total']:
            parts.append(f"Servers {row['servers_online'] or 0}/{row['servers_total']} online")
        if row['infrastructure_total']:
            parts.append(f"Infrastructure {row['infrastructure_online'] or 0}/{row['infrastructure_total']} online")
        lines.append(f"VLAN {row['vlan_id']}: " + ('; '.join(parts) if parts else 'No active inventory'))
    lines += ['', 'CONFIGURED SERVICE CHECKS']
    if service_rows:
        for row in service_rows:
            state = str(row['status'] or '').upper()
            label = 'Online' if state == 'UP' else ('Unavailable' if state == 'DOWN' else 'Check error')
            latency = f"{row['latency_ms']:.2f} ms" if row['latency_ms'] is not None else '—'
            lines.append(f"{service_labels.get(row['check_type'],'Other Service')} | {row['target']} | {label} | {latency} | {row['checked_at']}")
    else:
        lines.append('No service checks are configured yet.')
    lines += ['', 'FAULT HISTORY']
    for row in faults:
        duration = format_fault_duration(row['detected_at'], row['resolved_at'])
        lines.append(f"{row['device_name']} | {row['diagnosis']} | {row['severity']} | {row['status'].title()} | {duration}")
        if row['evidence']:
            lines.append(f"  Evidence: {row['evidence']}")
    if not faults:
        lines.append('No faults were recorded for this report period.')
    lines += ['', 'FAULT LIFECYCLE HISTORY']
    if event_history:
        for event in event_history:
            message = clean_fault_message(event['message'])
            event_label = event['event_type'] or 'Monitoring Event'
            lines.append(f"{event['created_at']} | {event['device_name']} | {event_label}")
            if message:
                lines.append(f"  {message}")
    else:
        lines.append('No lifecycle events were recorded for this report period.')

    def esc(value):
        return str(value).replace('\\','\\\\').replace('(','\\(').replace(')','\\)').encode('latin-1','replace').decode('latin-1')

    # Wrap every report row before pagination so long hostnames, targets and
    # diagnostic evidence remain readable instead of being silently truncated.
    printable_lines = []
    for line in lines:
        if not line:
            printable_lines.append('')
            continue
        printable_lines.extend(textwrap.wrap(
            str(line), width=86, break_long_words=True, break_on_hyphens=False
        ) or [''])

    page_size = 48
    chunks = [printable_lines[index:index+page_size]
              for index in range(0,len(printable_lines),page_size)] or [[]]
    chart_page = [
        'AVAILABILITY TREND',
        'Recorded device availability by minute, calculated from complete monitoring logs.',
        f'Available samples: {len(trend_rows)} (up to the latest 24 recorded minutes).'
    ]
    if not trend_rows:
        chart_page.append('No complete monitoring samples are available for the selected period.')
    chunks.append(chart_page)
    objects = [
        None, None,
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>'
    ]
    page_ids = []
    section_headings = {
        'COLLEGE NETWORK MONITORING AND FAULT DIAGNOSIS SYSTEM',
        'NETWORK MONITORING REPORT',
        'EXECUTIVE SUMMARY', 'SYSTEM EVALUATION', 'CURRENT DEVICE INVENTORY',
        'CURRENT VLAN SUMMARY', 'CONFIGURED SERVICE CHECKS', 'FAULT HISTORY',
        'FAULT LIFECYCLE HISTORY'
    }
    for page_number, chunk in enumerate(chunks,1):
        page_id = len(objects)+1
        content_id = page_id+1
        page_ids.append(page_id)
        content_parts = [
            f'BT /F2 10 Tf 42 812 Td (COLLEGE NETWORK MONITORING REPORT) Tj ET',
            f'BT /F1 8 Tf 42 798 Td (Page {page_number} of {len(chunks)}) Tj ET'
        ]
        y = 780
        for line in chunk:
            font = 'F2' if line in section_headings else 'F1'
            size = 10 if font == 'F2' else 9
            content_parts.append(f'BT /{font} {size} Tf 42 {y} Td ({esc(line)}) Tj ET')
            y -= 13
        if page_number == len(chunks) and trend_rows:
            # Draw a vector availability trend on its own report page. The
            # plotted values are the same complete per-minute device samples
            # used by the dashboard graph; no synthetic points are generated.
            plot_left, plot_bottom, plot_width, plot_height = 76, 160, 460, 250
            content_parts.extend([
                '0.65 G 0.6 w 76 160 m 536 160 l S 76 160 m 76 410 l S'
            ])
            for tick in range(5):
                y_tick = plot_bottom + tick * (plot_height / 4)
                value = tick * 25
                content_parts.append(
                    f'0.88 G 0.35 w 76 {y_tick:.1f} m 536 {y_tick:.1f} l S'
                )
                content_parts.append(
                    f'BT /F1 8 Tf 48 {y_tick-3:.1f} Td ({value}%) Tj ET'
                )
            points = []
            for index, row in enumerate(trend_rows):
                x = plot_left + (plot_width * index / max(len(trend_rows)-1, 1))
                y = plot_bottom + (plot_height * max(0.0, min(100.0, float(row['availability'] or 0))) / 100.0)
                points.append((x, y))
            if points:
                content_parts.append('0.02 0.55 0.82 RG 1.8 w')
                path_ops = [f'{points[0][0]:.1f} {points[0][1]:.1f} m']
                path_ops.extend(f'{x:.1f} {y:.1f} l' for x, y in points[1:])
                content_parts.append(' '.join(path_ops) + ' S')
                content_parts.append('0.02 0.55 0.82 rg')
                for x, y in points:
                    content_parts.append(f'{x-2:.1f} {y-2:.1f} 4 4 re f')
                first_time = esc(trend_rows[0]['time'])
                last_time = esc(trend_rows[-1]['time'])
                content_parts.append(f'BT /F1 8 Tf 76 140 Td ({first_time}) Tj ET')
                content_parts.append(f'BT /F1 8 Tf 440 140 Td ({last_time}) Tj ET')
                content_parts.append('BT /F1 9 Tf 76 115 Td (Availability (%) across recorded samples) Tj ET')
        content_parts.append(
            'BT /F1 7 Tf 42 28 Td '
            '(Server-Installed Explainable Rule-Based Fault Diagnosis System for College Networks) Tj ET'
        )
        stream = '\\n'.join(content_parts).encode('latin-1')
        objects.append(
            f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] '
            f'/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>'.encode('latin-1')
        )
        objects.append(f'<< /Length {len(stream)} >>\\nstream\\n'.encode('latin-1') + stream + b'\\nendstream')
    objects[0] = b'<< /Type /Catalog /Pages 2 0 R >>'
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(f'{page_id} 0 R' for page_id in page_ids)}] /Count {len(page_ids)} >>".encode('latin-1')
    info_id = len(objects) + 1
    objects.append(
        b'<< /Title (College Network Monitoring Report) '
        b'/Author (Server-Installed Explainable Rule-Based Fault Diagnosis System) '
        b'/Subject (College network health, monitoring and fault diagnosis) '
        b'/Creator (College Network Monitoring System) >>'
    )
    pdf = bytearray(b'%PDF-1.4\\n')
    offsets = [0]
    for object_id, obj in enumerate(objects,1):
        offsets.append(len(pdf))
        pdf.extend(f'{object_id} 0 obj\n'.encode('latin-1'))
        pdf.extend(obj)
        pdf.extend(b'\nendobj\n')
    xref = len(pdf)
    pdf.extend(f'xref\n0 {len(objects)+1}\n0000000000 65535 f \n'.encode('latin-1'))
    for offset in offsets[1:]:
        pdf.extend(f'{offset:010d} 00000 n \n'.encode('latin-1'))
    pdf.extend(f'trailer\\n<< /Size {len(objects)+1} /Root 1 0 R /Info {info_id} 0 R >>\\nstartxref\\n{xref}\\n%%EOF'.encode('latin-1'))
    response = make_response(bytes(pdf))
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = 'attachment; filename=college_network_report.pdf'
    return response

def safe_csv_cell(value):
    """Prevent spreadsheet formula execution when CSV text is opened in office apps."""
    if isinstance(value, str) and value.lstrip(' \\t\\r\\n').startswith(('=', '+', '-', '@')):
        return "'" + value
    return value


@app.route('/api/export.csv')
@login_required
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        'Device Name', 'IP Address', 'Type', 'VLAN', 'Status',
        'Latency (ms)', 'Packet Loss (%)', 'Last Checked'
    ])
    with get_db() as conn:
        rows = conn.execute('''
            WITH latest_poll AS (
                SELECT l.device_id,
                    MAX(strftime('%Y-%m-%d %H:%M:00',l.timestamp)) AS poll_minute
                FROM monitoring_logs l
                JOIN devices d ON d.device_id=l.device_id
                WHERE COALESCE(d.is_active,1)=1
                GROUP BY l.device_id
            ),
            poll_metrics AS (
                SELECT l.device_id,
                    COUNT(DISTINCT l.ip_address) AS target_count,
                    SUM(COALESCE(l.sent_count,0)) AS sent_count,
                    SUM(COALESCE(l.received_count,0)) AS received_count,
                    SUM(CASE WHEN l.latency_ms IS NOT NULL AND COALESCE(l.received_count,0)>0
                             THEN l.latency_ms*l.received_count ELSE 0 END) AS latency_total,
                    SUM(CASE WHEN l.latency_ms IS NOT NULL AND COALESCE(l.received_count,0)>0
                             THEN l.received_count ELSE 0 END) AS latency_samples,
                    MAX(l.timestamp) AS last_checked
                FROM monitoring_logs l
                JOIN latest_poll p ON p.device_id=l.device_id
                    AND strftime('%Y-%m-%d %H:%M:00',l.timestamp)=p.poll_minute
                GROUP BY l.device_id
            )
            SELECT d.device_name,d.ip_address,d.device_type,d.vlan_id,d.status,d.is_active,
                CASE WHEN p.target_count >= CASE
                          WHEN d.device_type IN ('router','core_switch') THEN 4 ELSE 1 END
                          AND p.latency_samples>0
                     THEN p.latency_total/p.latency_samples ELSE NULL END AS latency_ms,
                CASE WHEN p.target_count >= CASE
                          WHEN d.device_type IN ('router','core_switch') THEN 4 ELSE 1 END
                          AND p.sent_count>0
                     THEN (p.sent_count-p.received_count)*100.0/p.sent_count
                     ELSE NULL END AS packet_loss,
                COALESCE(p.last_checked,d.last_checked_at) AS last_checked
            FROM devices d
            LEFT JOIN poll_metrics p ON p.device_id=d.device_id
            ORDER BY d.device_id
        ''').fetchall()
        for row in rows:
            raw_status = str(row['status'] or '').upper()
            status = 'Inactive' if not row['is_active'] else (
                'Online' if raw_status in ('UP', 'ONLINE', 'ON') else
                ('Offline' if raw_status in ('DOWN', 'OFFLINE', 'FAULT', 'OFF') else
                 ('Confirming' if raw_status in ('CONFIRMING','PENDING') else
                  ('Degraded' if raw_status in ('DEGRADED','PARTIAL') else 'Unknown')))
            )
            device_type = {'pc':'PC','router':'Router','core_switch':'Core Switch','server':'Server'}.get(
                str(row['device_type'] or '').lower(), 'Network Device') 
            latency = round(float(row['latency_ms']), 2) if row['latency_ms'] is not None else ''
            packet_loss = round(float(row['packet_loss']), 1) if row['packet_loss'] is not None else ''
            writer.writerow([
                safe_csv_cell(value) for value in (
                    row['device_name'], row['ip_address'], device_type, row['vlan_id'],
                    status, latency, packet_loss, row['last_checked'] or ''
                )
            ])
    response = make_response('\ufeff' + output.getvalue())
    response.headers['Content-Type'] = 'text/csv; charset=utf-8'
    response.headers['Content-Disposition'] = 'attachment; filename=college_network_devices.csv'
    return response

@app.route('/evaluation')
@login_required
def evaluation_page():
    return render_template('section.html', page='evaluation',
                           page_title='System Evaluation', user=current_user())

@app.route('/api/evaluation/scenarios')
@login_required
def api_evaluation_scenarios():
    try:
        with get_db() as conn:
            rows = conn.execute('''SELECT s.scenario_id,s.scenario_name,s.fault_type,s.start_time,s.end_time,
                d.device_name,d.ip_address,
                tr.outcome,tr.detected_rule_id,tr.detection_time_seconds,tr.tested_at,
                CASE WHEN s.end_time IS NULL THEN 'In progress'
                     WHEN tr.result_id IS NULL THEN 'Cancelled'
                     ELSE 'Completed' END AS scenario_status
                FROM test_scenarios s
                LEFT JOIN devices d ON d.device_id=s.injected_device_id
                LEFT JOIN test_results tr ON tr.scenario_id=s.scenario_id
                    AND tr.result_id=(SELECT MAX(x.result_id) FROM test_results x WHERE x.scenario_id=s.scenario_id)
                ORDER BY s.scenario_id DESC LIMIT 50''').fetchall()
            return jsonify([dict(row) for row in rows])
    except Exception:
        logger.exception('evaluation scenarios unavailable')
        return jsonify({'error':'Evaluation history is currently unavailable.'}), 500

@app.route('/api/evaluation/start', methods=['POST'])
@admin_required
def api_evaluation_start():
    data = request.get_json(silent=True) or {}
    try:
        device_id = int(data.get('device_id'))
    except (TypeError, ValueError):
        return jsonify({'error':'Select a valid device.'}), 400
    expected_status = str(data.get('expected_status','')).strip().upper()
    if expected_status not in ('UP','DOWN'):
        return jsonify({'error':'Choose the expected device state.'}), 400
    with get_db() as conn:
        ensure_evaluation_schema(conn)
        device = conn.execute('''SELECT device_id,device_name,device_type,
                COALESCE(is_active,1) AS is_active,UPPER(COALESCE(status,'UNKNOWN')) AS status
            FROM devices WHERE device_id=?''', (device_id,)).fetchone()
        if not device:
            return jsonify({'error':'The selected device does not exist.'}), 404
        if not device['is_active']:
            return jsonify({'error':'Reactivate this device before starting an evaluation test.'}), 409
        if device['status'] not in ('UP','ONLINE','ON'):
            return jsonify({'error':'Wait until this device has a confirmed Online baseline before starting an evaluation test.'}), 409
        existing_fault = conn.execute(
            "SELECT 1 FROM faults WHERE device_id=? AND status IN ('open','acknowledged') LIMIT 1",
            (device_id,)
        ).fetchone()
        if existing_fault:
            return jsonify({'error':'Resolve the existing active fault and confirm the device is Online before starting a new evaluation test.'}), 409
        active = conn.execute('SELECT scenario_id FROM test_scenarios WHERE end_time IS NULL LIMIT 1').fetchone()
        if active:
            return jsonify({'error':'Complete the currently active evaluation test before starting another.'}), 409
        # Use SQLite's UTC timestamp so scenario starts compare consistently
        # with fault timestamps, which are also generated by SQLite.
        stamp = conn.execute('SELECT CURRENT_TIMESTAMP').fetchone()[0]
        baseline_fault_id = conn.execute('SELECT COALESCE(MAX(fault_id),0) FROM faults WHERE device_id=?',
                                         (device_id,)).fetchone()[0]
        scenario_name = f"{device['device_name']} {expected_status} test · {datetime.now().strftime('%Y%m%d-%H%M%S-%f')}"
        conn.execute('''INSERT INTO test_scenarios
            (scenario_name,fault_type,injected_device_id,expected_rule_id,start_time,baseline_fault_id)
            VALUES (?,?,?,?,?,?)''',
            (scenario_name, f'Expected {expected_status}', device_id,
             {'router':'R02','core_switch':'R07'}.get(device['device_type'],'R01')
             if expected_status == 'DOWN' else None,
             stamp, baseline_fault_id))
        scenario_id = conn.execute('SELECT last_insert_rowid()').fetchone()[0]
    return jsonify({'scenario_id':scenario_id,'device_name':device['device_name'],
                    'expected_status':expected_status,'started_at':stamp,
                    'message':'Test started. Apply the selected state in EVE-NG, wait for the monitoring poll, then complete the test.'}), 201

@app.route('/api/evaluation/<int:scenario_id>/cancel', methods=['POST'])
@admin_required
def api_evaluation_cancel(scenario_id):
    with get_db() as conn:
        scenario = conn.execute('SELECT scenario_id,end_time FROM test_scenarios WHERE scenario_id=?',
                                (scenario_id,)).fetchone()
        if not scenario:
            return jsonify({'error':'Evaluation test not found.'}), 404
        if scenario['end_time']:
            return jsonify({'error':'This evaluation test is already closed.'}), 409
        conn.execute('UPDATE test_scenarios SET end_time=CURRENT_TIMESTAMP WHERE scenario_id=?',
                     (scenario_id,))
    return jsonify({'scenario_id':scenario_id,'message':'Evaluation test cancelled. No score was added.'})

@app.route('/api/evaluation/<int:scenario_id>/complete', methods=['POST'])
@admin_required
def api_evaluation_complete(scenario_id):
    with get_db() as conn:
        ensure_evaluation_schema(conn)
        scenario = conn.execute('''SELECT s.*,d.device_name,d.device_type FROM test_scenarios s
            JOIN devices d ON d.device_id=s.injected_device_id
            WHERE s.scenario_id=?''',(scenario_id,)).fetchone()
        if not scenario:
            return jsonify({'error':'Evaluation test not found.'}), 404
        if scenario['end_time']:
            return jsonify({'error':'This evaluation test has already been completed.'}), 409
        expected_targets = 4 if scenario['device_type'] in ('router','core_switch') else 1
        observed_targets = conn.execute('''SELECT COUNT(DISTINCT ip_address)
            FROM monitoring_logs WHERE device_id=? AND timestamp>=?''',
            (scenario['injected_device_id'],scenario['start_time'])).fetchone()[0]
        if observed_targets < expected_targets:
            return jsonify({'error':'A complete monitoring sample has not been recorded after this test started. Wait for the next monitoring poll before completing the test.'}), 409
        detected = conn.execute('''SELECT fault_id,rule_id,evidence,detected_at FROM faults
            WHERE device_id=? AND fault_id>? AND detected_at>=?
              AND (? IS NULL OR rule_id=?)
            ORDER BY detected_at ASC LIMIT 1''',
            (scenario['injected_device_id'],scenario['baseline_fault_id'] or 0,
             scenario['start_time'],scenario['expected_rule_id'],scenario['expected_rule_id'])).fetchone()
        expected_fault = str(scenario['fault_type'] or '').upper().endswith('DOWN')
        found_fault = detected is not None
        outcome = ('TP' if found_fault else 'FN') if expected_fault else ('FP' if found_fault else 'TN')
        ground_truth = 'fault' if expected_fault else 'no_fault'
        detection_seconds = None
        if detected:
            try:
                started = datetime.fromisoformat(str(scenario['start_time']))
                detected_at = datetime.fromisoformat(str(detected['detected_at']))
                detection_seconds = max(0.0,(detected_at-started).total_seconds())
            except (TypeError,ValueError):
                detection_seconds = None
        observed = (str(detected['evidence'] or 'Fault detected') if detected
                    else 'No matching fault was detected during the test window.')
        conn.execute('UPDATE test_scenarios SET end_time=CURRENT_TIMESTAMP WHERE scenario_id=?',
                     (scenario_id,))
        run_number = conn.execute('SELECT COUNT(*)+1 FROM test_results WHERE scenario_id=?',
                                  (scenario_id,)).fetchone()[0]
        conn.execute('''INSERT INTO test_results
            (scenario_id,run_number,ground_truth,detected_rule_id,outcome,detection_time_seconds,observed_evidence)
            VALUES (?,?,?,?,?,?,?)''',
            (scenario_id,run_number,ground_truth,detected['rule_id'] if detected else None,
             outcome,detection_seconds,observed))
    labels = {'TP':'Correct detection','FP':'False alarm','TN':'Correctly clear','FN':'Missed fault'}
    return jsonify({'scenario_id':scenario_id,'device_name':scenario['device_name'],
                    'outcome':outcome,'outcome_label':labels[outcome],
                    'detected_rule_id':detected['rule_id'] if detected else None,
                    'detection_time_seconds':round(detection_seconds,2) if detection_seconds is not None else None,
                    'observed_evidence':observed})

@app.route('/api/stats')
@login_required
def api_stats():
    try:
        with get_db() as conn:
            outcomes = {r['outcome']: r['c'] for r in conn.execute('SELECT outcome,COUNT(*) AS c FROM test_results GROUP BY outcome').fetchall()}
            tp,fp,tn,fn = (outcomes.get(k,0) for k in ('TP','FP','TN','FN'))
            total = tp + fp + tn + fn
            precision = round(tp/(tp+fp)*100,2) if tp+fp else None
            recall = round(tp/(tp+fn)*100,2) if tp+fn else None
            f1 = (round(2*precision*recall/(precision+recall),2) if precision+recall else 0.0) if precision is not None and recall is not None else None
            accuracy = round((tp+tn)/total*100,2) if total else None
            firings = {r['result']:r['c'] for r in conn.execute('SELECT result,COUNT(*) AS c FROM rule_firings GROUP BY result').fetchall()}
            return jsonify({'TP':tp,'FP':fp,'TN':tn,'FN':fn,'total_tests':total,
                'precision':precision,'recall':recall,'f1':f1,'accuracy':accuracy,
                'metrics_status':'available' if total else 'not_enough_test_data',
                'rule_firings':firings})
    except Exception:
        logger.exception('evaluation metrics unavailable')
        return jsonify({'error':'Evaluation metrics are currently unavailable.'}), 500

@app.errorhandler(404)
def not_found(error):
    if request.path.startswith('/api/'):
        return jsonify({'error':'Endpoint not found'}), 404
    return 'Page not found', 404

if __name__ == '__main__':
    app.run(host=os.getenv('HOST', '0.0.0.0'), port=int(os.getenv('PORT',5002)), debug=False)

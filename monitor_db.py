"""Background hybrid network monitor for the approved EVE-NG topology.
Normal polling is every 120 seconds. Use --once for an immediate diagnostic.
"""
import json
import os
import re
import subprocess
import sys
import time
import sqlite3
import platform
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from devices import DEVICES, get_ping_targets, normalize_legacy_device_rows
from service_checks import run_configured_checks
from rule_engine import evaluate_rules
from telemetry_collector import refresh_configured_telemetry
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Load private server settings for the standalone monitor process. Existing
# service-manager environment variables take precedence over values in .env.
load_dotenv(os.path.join(BASE_DIR, '.env'))
_db_path = os.path.expanduser(os.getenv('DB_PATH', 'network_monitor.db'))
if not os.path.isabs(_db_path):
    _db_path = os.path.join(BASE_DIR, _db_path)
DB = os.path.abspath(_db_path)
PING_COUNT = 10
PING_TIMEOUT = 1
try:
    POLLING_INTERVAL = max(30, int(os.getenv('MONITOR_POLL_INTERVAL', '120')))
except (TypeError, ValueError):
    POLLING_INTERVAL = 120
CHECK_INTERVAL = POLLING_INTERVAL
GATEWAYS = {'10':'192.168.10.1','20':'192.168.20.1','30':'192.168.30.1','40':'192.168.40.1'}
STATE_FILE = os.path.join(BASE_DIR, 'monitor_state.json')

# 17 ping targets mapped onto 11 physical/logical device records.
LOCKED_TARGETS = [
    (1,'Main-Router-VLAN10','192.168.10.1','router','10'),
    (1,'Main-Router-VLAN20','192.168.20.1','router','20'),
    (1,'Main-Router-VLAN30','192.168.30.1','router','30'),
    (1,'Main-Router-VLAN40','192.168.40.1','router','40'),
    (2,'Core-Switch-VLAN10','192.168.10.2','core_switch','10'),
    (2,'Core-Switch-VLAN20','192.168.20.2','core_switch','20'),
    (2,'Core-Switch-VLAN30','192.168.30.2','core_switch','30'),
    (2,'Core-Switch-VLAN40','192.168.40.2','core_switch','40'),
    (3,'Admin-PC1','192.168.10.11','pc','10'),
    (4,'Admin-PC2','192.168.10.12','pc','10'),
    (11,'Server-PC','192.168.40.11','server','40'),
    (5,'Lab-PC1','192.168.20.15','pc','20'),
    (6,'Lab-PC2','192.168.20.12','pc','20'),
    (7,'Lab-PC3','192.168.20.13','pc','20'),
    (8,'Lab-PC4','192.168.20.14','pc','20'),
    (9,'Library-PC1','192.168.30.11','pc','30'),
    (10,'Library-PC2','192.168.30.12','pc','30'),
]

def ping_ip_details(ip, count=None):
    """Ping one address and return status, average latency, loss, sent and received."""
    count = max(1, int(count or PING_COUNT))
    try:
        is_windows = platform.system().lower() == 'windows'
        if is_windows:
            command = ['ping', '-n', str(count), '-w', str(PING_TIMEOUT * 1000), ip]
        else:
            command = ['ping', '-c', str(count), '-W', str(PING_TIMEOUT), ip]
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=max(5, count * PING_TIMEOUT + 3))
        output = (result.stdout or '') + '\n' + (result.stderr or '')

        # Prefer actual packet counters and calculate loss from sent/received.
        sent, received = count, 0
        unix_counts = re.search(
            r'(\d+)\s+packets transmitted,\s*(\d+)\s+(?:packets )?received',
            output, re.I)
        windows_counts = re.search(
            r'Packets:\s*Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+)',
            output, re.I)
        counts = unix_counts or windows_counts
        if counts:
            sent, received = int(counts.group(1)), int(counts.group(2))
        else:
            loss_match = re.search(r'(\d+(?:\.\d+)?)%\s*(?:packet loss|loss)', output, re.I)
            if loss_match:
                loss_value = float(loss_match.group(1))
                received = round(sent * (100.0 - loss_value) / 100.0)
            elif result.returncode == 0:
                received = sent

        loss = ((sent - received) * 100.0 / sent) if sent > 0 else 100.0
        latency = None
        # Linux/macOS summary reports min/average/max; Windows reports Average.
        unix_average = re.search(
            r'(?:rtt|round-trip).*?=\s*[\d.]+/([\d.]+)/[\d.]+', output, re.I)
        windows_average = re.search(r'Average\s*=\s*([\d.]+)\s*ms', output, re.I)
        average_match = unix_average or windows_average
        if average_match:
            latency = float(average_match.group(1))
        else:
            reply_times = re.findall(r'time[=<]\s*([\d.]+)\s*ms', output, re.I)
            if reply_times:
                latency = sum(float(value) for value in reply_times) / len(reply_times)
        return (1 if received > 0 else 0), latency, loss, sent, received
    except subprocess.TimeoutExpired:
        # A bounded ping process timeout is a failed network observation.
        return 0, None, 100.0, count, 0
    except OSError as exc:
        raise RuntimeError(
            'Unable to execute the system ping utility; install/enable ping and verify permissions.'
        ) from exc
    except subprocess.SubprocessError as exc:
        raise RuntimeError('System ping process failed before a network result was available.') from exc

def ping_ip(ip):
    """Backward-compatible three-value ping result for existing rule/test callers."""
    up, latency, loss, _, _ = ping_ip_details(ip, count=PING_COUNT)
    return up, latency, loss


def ping_many(ips, max_workers=8, include_counts=False):
    """Probe unique targets concurrently; packet counters are opt-in for compatibility."""
    unique_ips = list(dict.fromkeys(ips))
    if not unique_ips:
        return {}
    workers = min(max_workers, len(unique_ips))
    probe = ping_ip_details if include_counts else ping_ip
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(probe, unique_ips))
    return dict(zip(unique_ips, results))


def probe_cross_vlan(inter_vlan_probe, intra_vlan_probe):
    """Measure configured inter-/intra-VLAN probe targets using the 3-value ping API."""
    inter_up, inter_latency, _ = ping_ip(str(inter_vlan_probe).strip())
    intra_up, intra_latency, _ = ping_ip(str(intra_vlan_probe).strip())
    return {
        'reachable': bool(inter_up),
        'inter_latency': inter_latency,
        'intra_latency': intra_latency,
    }


def get_arp():
    found = {}
    try:
        result = subprocess.run(['arp','-a'],capture_output=True,text=True,timeout=5)
        for line in result.stdout.splitlines():
            linux_match = re.search(r'\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+)', line, re.I)
            windows_match = re.search(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+', line, re.I)
            match = linux_match or windows_match
            if match:
                found[match.group(1)] = match.group(2)
    except Exception: pass
    return found

def get_arp_entries():
    """Return IP -> MAC observations from the local ARP cache and optional network collector file.

    ARP_OBSERVATIONS_FILE is a JSON object mapping IPv4 addresses to one or
    more MAC addresses, for example:
      {"192.168.10.11":["00:11:22:33:44:55"],
       "192.168.10.12":["00:11:22:33:44:66"]}
    A trusted read-only switch/router collector may refresh this file each poll.
    Invalid entries are ignored; no missing data is treated as a healthy result.
    """
    found = {}
    try:
        result = subprocess.run(['arp','-a'],capture_output=True,text=True,timeout=5)
        for line in result.stdout.splitlines():
            match = re.search(r'\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+)', line, re.I)
            if not match:
                match = re.search(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+', line, re.I)
            if match:
                found.setdefault(match.group(1), []).append(match.group(2).lower().replace('-', ':'))
    except Exception:
        pass

    observations_file = os.getenv('ARP_OBSERVATIONS_FILE', '').strip()
    if observations_file:
        path = os.path.expanduser(observations_file)
        if not os.path.isabs(path):
            path = os.path.join(BASE_DIR, path)
        try:
            with open(path, encoding='utf-8') as handle:
                observations = json.load(handle)
            if not isinstance(observations, dict):
                raise ValueError('top-level JSON value must be an IP-to-MAC object')
            for raw_ip, raw_macs in observations.items():
                try:
                    ip = str(ipaddress.IPv4Address(raw_ip))
                except (ValueError, TypeError):
                    continue
                macs = raw_macs if isinstance(raw_macs, list) else [raw_macs]
                for raw_mac in macs:
                    mac = str(raw_mac).strip().lower().replace('-', ':')
                    if re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
                        found.setdefault(ip, []).append(mac)
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            print(f'ARP collector file unavailable or invalid: {exc}', flush=True)

    return {ip: sorted(set(macs)) for ip, macs in found.items() if macs}

def get_client_ip_observations():
    """Load current client-to-assigned-IPv4 observations from a trusted collector.

    DHCP_CLIENT_OBSERVATIONS_FILE contains JSON mapping monitored client IPs
    (the configured/expected endpoint identity) to their currently observed
    assigned IPv4 address. Example:
      {"192.168.10.11":"192.168.10.120",
       "192.168.10.12":"169.254.12.34"}
    The collector must refresh this file; absent data is unknown, not healthy.
    """
    configured = os.getenv('DHCP_CLIENT_OBSERVATIONS_FILE', '').strip()
    if not configured:
        return {}
    path = os.path.expanduser(configured)
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    try:
        with open(path, encoding='utf-8') as handle:
            observations = json.load(handle)
        if not isinstance(observations, dict):
            raise ValueError('top-level JSON value must be a client-IP mapping')
        valid = {}
        for client, assigned in observations.items():
            try:
                client_ip = str(ipaddress.IPv4Address(client))
                assigned_ip = str(ipaddress.IPv4Address(assigned))
            except (ValueError, TypeError):
                continue
            valid[client_ip] = assigned_ip
        return valid
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f'DHCP client observation file unavailable or invalid: {exc}', flush=True)
        return {}


def load_state():
    try:
        with open(STATE_FILE,encoding='utf-8') as handle: return json.load(handle)
    except Exception: return {}

def save_state(state):
    try:
        with open(STATE_FILE,'w',encoding='utf-8') as handle: json.dump(state,handle)
    except Exception: pass

def rule_for(device_type):
    return {'router':'R01','core_switch':'R06','switch':'R06','server':'R07','pc':'R08'}.get(device_type,'R01')

def details(cursor, rule_id):
    cursor.execute('SELECT rule_name,probable_cause,recommended_action,verification_step,severity FROM rules WHERE rule_id=?',(rule_id,))
    row = cursor.fetchone()
    return row if row else ('Unknown rule','Insufficient evidence','Inspect device and link','Repeat ping and inspect status','Critical')

def log(cursor, rule_id, device_id, result, detail):
    cursor.execute('INSERT INTO rule_firings(rule_id,device_id,result,details) VALUES (?,?,?,?)',
                   (rule_id,device_id,result,detail))

def mk_fault(cursor, device_id, rule_id, evidence, message, severity='Critical'):
    cursor.execute("SELECT fault_id FROM faults WHERE device_id=? AND rule_id=? AND status IN ('open','acknowledged')",
                   (device_id,rule_id))
    if cursor.fetchone():
        log(cursor,'R15',device_id,'fired',f'Duplicate {rule_id} suppressed')
        return False
    cursor.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (?,?,'open',?)",
                   (device_id,rule_id,evidence))
    cursor.execute('INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,?,?,?)',
                   (device_id,severity,message,'Fault Detected'))
    return True

def get_recent_login_failures(cursor):
    """Return login failures from the last ten minutes; None means telemetry unavailable."""
    try:
        rows=cursor.execute(
            "SELECT user_id,username,login_fail_count,last_fail_at FROM users "
            "WHERE last_fail_at IS NOT NULL "
            "AND (julianday('now')-julianday(last_fail_at))*86400 BETWEEN 0 AND 600"
        ).fetchall()
        return [(row[0],row[1],row[2]) for row in rows]
    except sqlite3.Error:
        return None


def resolve_all(cursor, device_id):
    """Resolve only faults whose evidence is cleared by successful ICMP recovery.

    Service, VLAN-gateway, telemetry, security and configuration faults have
    independent recovery conditions and must not be cleared merely because
    the device's ping targets respond again.
    """
    icmp_rules = ('R01',)
    placeholders = ','.join('?' for _ in icmp_rules)
    cursor.execute(
        f"SELECT fault_id,rule_id,detected_at FROM faults "
        f"WHERE device_id=? AND rule_id IN ({placeholders}) "
        "AND status IN ('open','acknowledged')",
        (device_id, *icmp_rules)
    )
    for fault_id, rule_id, detected_at in cursor.fetchall():
        cursor.execute(
            "UPDATE faults SET status='resolved',resolved_at=CURRENT_TIMESTAMP "
            "WHERE fault_id=? AND status IN ('open','acknowledged')",
            (fault_id,)
        )
        if cursor.rowcount != 1:
            continue
        try:
            started = datetime.fromisoformat(str(detected_at).replace('Z',''))
            elapsed = max(0, int((datetime.now() - started).total_seconds()))
        except Exception:
            elapsed = 0
        duration = f'{elapsed // 60} min {elapsed % 60} sec'
        cursor.execute(
            "INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?, 'Info', ?, 'Fault Resolved')",
            (device_id, f'Fault {rule_id} resolved in {duration}')
        )
        cursor.execute(
            "INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?, 'Info', ?, 'Device Recovered')",
            (device_id, f'Device recovered after fault {rule_id}')
        )

def resolve_one(cursor, device_id, rule_id):
    cursor.execute("SELECT fault_id,detected_at FROM faults WHERE device_id=? AND rule_id=? AND status IN ('open','acknowledged')",
                   (device_id,rule_id))
    row = cursor.fetchone()
    if row:
        cursor.execute("UPDATE faults SET status='resolved',resolved_at=CURRENT_TIMESTAMP WHERE fault_id=?",(row[0],))
        try:
            started = datetime.fromisoformat(str(row[1]).replace('Z',''))
            elapsed = max(0,int((datetime.now()-started).total_seconds()))
        except Exception:
            elapsed = 0
        duration = f'{elapsed // 60} min {elapsed % 60} sec'
        cursor.execute('INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,\'Info\',?,\'Fault Resolved\')',
                       (device_id,f'Condition OK - Resolved in {duration} - Fault {rule_id}'))
        cursor.execute("""INSERT INTO fault_history(device_id,severity,message,event_type)
                       VALUES (?, 'Info', ?, 'Device Recovered')""",
                       (device_id,f'Device recovered after fault {rule_id}'))

def hourly(cursor, device_id, up, latency, packet_loss, sent=None, received=None):
    """Accumulate weighted hourly telemetry without averaging averages."""
    if sent is None:
        sent = PING_COUNT
    if received is None:
        received = round(int(sent) * (100.0 - float(packet_loss or 0)) / 100.0)
    sent, received = int(sent), int(received)
    latency_value = float(latency) if latency is not None else 0.0
    latency_samples = 1 if up and latency is not None else 0
    cursor.execute('''INSERT INTO metrics_hourly(
            device_id,hour_start,avg_latency_ms,max_packet_loss,up_count,down_count,
            latency_total_ms,latency_samples,packet_loss_total,packet_loss_samples,
            sent_count,received_count,device_sample_count,device_up_count,device_down_count,
            device_latency_total_ms,device_latency_samples,device_packet_loss_total,
            device_packet_loss_samples,device_sent_count,device_received_count)
        VALUES (?,strftime('%Y-%m-%d %H:00:00','now'),?,?,?, ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(device_id,hour_start) DO UPDATE SET
        latency_total_ms=COALESCE(metrics_hourly.latency_total_ms,0)+excluded.latency_total_ms,
        latency_samples=COALESCE(metrics_hourly.latency_samples,0)+excluded.latency_samples,
        avg_latency_ms=CASE
          WHEN COALESCE(metrics_hourly.latency_samples,0)+excluded.latency_samples>0
          THEN (COALESCE(metrics_hourly.latency_total_ms,0)+excluded.latency_total_ms)/
               (COALESCE(metrics_hourly.latency_samples,0)+excluded.latency_samples)
          ELSE NULL END,
        packet_loss_total=COALESCE(metrics_hourly.packet_loss_total,0)+excluded.packet_loss_total,
        packet_loss_samples=COALESCE(metrics_hourly.packet_loss_samples,0)+excluded.packet_loss_samples,
        max_packet_loss=MAX(COALESCE(metrics_hourly.max_packet_loss,0),COALESCE(excluded.max_packet_loss,0)),
        sent_count=COALESCE(metrics_hourly.sent_count,0)+excluded.sent_count,
        received_count=COALESCE(metrics_hourly.received_count,0)+excluded.received_count,
        up_count=COALESCE(metrics_hourly.up_count,0)+excluded.up_count,
        down_count=COALESCE(metrics_hourly.down_count,0)+excluded.down_count,
        device_sample_count=COALESCE(metrics_hourly.device_sample_count,0)+1,
        device_up_count=COALESCE(metrics_hourly.device_up_count,0)+excluded.device_up_count,
        device_down_count=COALESCE(metrics_hourly.device_down_count,0)+excluded.device_down_count,
        device_latency_total_ms=COALESCE(metrics_hourly.device_latency_total_ms,0)+excluded.device_latency_total_ms,
        device_latency_samples=COALESCE(metrics_hourly.device_latency_samples,0)+excluded.device_latency_samples,
        device_packet_loss_total=COALESCE(metrics_hourly.device_packet_loss_total,0)+excluded.device_packet_loss_total,
        device_packet_loss_samples=COALESCE(metrics_hourly.device_packet_loss_samples,0)+excluded.device_packet_loss_samples,
        device_sent_count=COALESCE(metrics_hourly.device_sent_count,0)+excluded.device_sent_count,
        device_received_count=COALESCE(metrics_hourly.device_received_count,0)+excluded.device_received_count''',
        (device_id,latency,packet_loss,1 if up else 0,0 if up else 1,
         latency_value,latency_samples,float(packet_loss or 0),1,sent,received,
         1,1 if up else 0,0 if up else 1,latency_value,latency_samples,
         float(packet_loss or 0),1,sent,received))


def _ensure_proposal_r10_metadata(cursor):
    """Safely expand the legacy rules category CHECK and align existing R10 rows."""
    row=cursor.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='rules'"
    ).fetchone()
    if not row:
        return
    table_sql=str(row[0] or '')
    if 'Isolation' not in table_sql:
        connection=cursor.connection
        if connection.in_transaction:
            raise RuntimeError('R10 category migration must run before a database transaction starts')
        foreign_keys_enabled=bool(cursor.execute('PRAGMA foreign_keys').fetchone()[0])
        cursor.execute('PRAGMA foreign_keys=OFF')
        cursor.execute('''CREATE TABLE rules_proposal_migration (
            rule_id TEXT PRIMARY KEY,
            rule_name VARCHAR(100) NOT NULL,
            predicate TEXT NOT NULL,
            time_window_seconds INTEGER DEFAULT 60,
            persistence_count INTEGER DEFAULT 3,
            severity VARCHAR(10) CHECK(severity IN ('Critical','Major','Warning','Minor','Info')),
            category VARCHAR(30) CHECK(category IN ('Connectivity','Routing','Performance','Correlation','Switching','Service','VLAN status','Stability','Addressing','Configuration','Security','Isolation')),
            probable_cause TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            verification_step TEXT NOT NULL,
            enabled INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )''')
        columns=[row[1] for row in cursor.execute('PRAGMA table_info(rules)').fetchall()]
        expected=['rule_id','rule_name','predicate','time_window_seconds','persistence_count',
                  'severity','category','probable_cause','recommended_action','verification_step',
                  'enabled','created_at']
        if columns != expected:
            cursor.execute('DROP TABLE rules_proposal_migration')
            if foreign_keys_enabled:
                cursor.execute('PRAGMA foreign_keys=ON')
            raise RuntimeError('Unexpected legacy rules schema; refusing to rebuild it')
        names=','.join('"' + name + '"' for name in columns)
        cursor.execute('INSERT INTO rules_proposal_migration ('+names+') SELECT '+names+' FROM rules')
        cursor.execute('DROP TABLE rules')
        cursor.execute('ALTER TABLE rules_proposal_migration RENAME TO rules')
        # Finish the table rebuild before re-enabling SQLite foreign-key checks.
        connection.commit()
        if foreign_keys_enabled:
            cursor.execute('PRAGMA foreign_keys=ON')
    cursor.execute('''UPDATE rules SET
        rule_name='Admin VLAN Isolation',
        predicate='Only VLAN 10 is down for 3 consecutive polls while all other VLANs remain UP',
        time_window_seconds=360,
        persistence_count=3,
        severity='Minor',
        category='Isolation',
        probable_cause='VLAN 10 trunk or allowed-VLAN misconfiguration',
        recommended_action='Inspect the trunk and allowed VLAN list for VLAN 10.',
        verification_step='Confirm VLAN 10 targets recover while other VLANs remain reachable.'
        WHERE rule_id='R10' ''')



def _ensure_additional_service_rules(cursor):
    """Add R26-R28 to existing databases without replacing administrator edits."""
    if not cursor.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rules'").fetchone():
        return
    rows = [
        ('R26','HTTPS Service Down',
         'Configured HTTPS endpoint fails for 2 consecutive polls; local configuration errors are not faults',
         240,2,'Major','Service','Secure web service stopped or unavailable',
         'Check the HTTPS service and TLS listener on port 443.',
         'Verify the configured HTTPS URL responds successfully.',1),
        ('R27','TCP Application Service Down',
         'Configured non-HTTP/non-HTTPS TCP application port fails for 2 consecutive polls',
         240,2,'Major','Service','A configured TCP application service is unavailable',
         'Check the configured application service and listening port.',
         'Verify the configured TCP port accepts a connection.',1),
        ('R28','SNMP Agent Unavailable',
         'Configured SNMP agent/query returns a network failure for 2 consecutive polls; configuration/tool errors are excluded',
         240,2,'Warning','Service','Configured device SNMP agent or read-only query is unavailable',
         'Check SNMP agent state, access controls and read-only credentials.',
         'Verify the configured SNMP query returns a valid response.',1),
    ]
    cursor.executemany('''INSERT OR IGNORE INTO rules
        (rule_id,rule_name,predicate,time_window_seconds,persistence_count,severity,
         category,probable_cause,recommended_action,verification_step,enabled)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)''', rows)

def init_db(cursor):
    _ensure_proposal_r10_metadata(cursor)
    _ensure_additional_service_rules(cursor)
    # Consolidate previous interface-per-row databases into the canonical 11-device model.
    normalize_legacy_device_rows(cursor)
    # Additive migrations keep existing monitoring history and never reset the DB.
    migrations = {
        'devices': {
            'last_checked_at': 'TIMESTAMP',
            'is_active': 'INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0,1))',
        },
        'faults': {
            'severity': 'TEXT',
            'resolved_by': 'TEXT',
            'resolution_verification': 'TEXT',
        },
        'fault_history': {
            'event_type': 'TEXT',
        },
        'metrics': {
            'sent_count': 'INTEGER',
            'received_count': 'INTEGER',
        },
        'metrics_hourly': {
            'latency_total_ms': 'REAL DEFAULT 0',
            'latency_samples': 'INTEGER DEFAULT 0',
            'packet_loss_total': 'REAL DEFAULT 0',
            'packet_loss_samples': 'INTEGER DEFAULT 0',
            'sent_count': 'INTEGER DEFAULT 0',
            'received_count': 'INTEGER DEFAULT 0',
            'device_sample_count': 'INTEGER DEFAULT 0',
            'device_up_count': 'INTEGER DEFAULT 0',
            'device_down_count': 'INTEGER DEFAULT 0',
            'device_latency_total_ms': 'REAL DEFAULT 0',
            'device_latency_samples': 'INTEGER DEFAULT 0',
            'device_packet_loss_total': 'REAL DEFAULT 0',
            'device_packet_loss_samples': 'INTEGER DEFAULT 0',
            'device_sent_count': 'INTEGER DEFAULT 0',
            'device_received_count': 'INTEGER DEFAULT 0',
        },
    }
    for table, columns in migrations.items():
        exists = cursor.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        if not exists:
            continue
        existing = {row[1] for row in cursor.execute(f'PRAGMA table_info({table})')}
        for column, declaration in columns.items():
            if column not in existing:
                cursor.execute(f'ALTER TABLE {table} ADD COLUMN {column} {declaration}')
    # The legacy monitoring server is retained for history but excluded from
    # active network-device totals and polling after the additive migration.
    cursor.execute("UPDATE devices SET is_active=0 WHERE device_name='Monitoring-Node'")
    # Preserve the old latency average as a weighted starting point when possible.
    cursor.execute('''UPDATE metrics_hourly
        SET latency_total_ms=avg_latency_ms*COALESCE(up_count,0),
            latency_samples=COALESCE(up_count,0)
        WHERE COALESCE(latency_samples,0)=0 AND avg_latency_ms IS NOT NULL
          AND COALESCE(up_count,0)>0''')

def fails3(cursor, device_id, ip):
    cursor.execute('SELECT packet_loss_percent FROM metrics WHERE device_id=? AND ip_address_assigned=? ORDER BY metric_id DESC LIMIT 3',
                   (device_id,ip))
    rows = cursor.fetchall()
    return len(rows) >= 3 and all(row[0] == 100.0 for row in rows)

def warn(cursor, device_id, rule_id, evidence, message):
    if mk_fault(cursor,device_id,rule_id,evidence,message,'Warning'):
        log(cursor,rule_id,device_id,'fired',evidence)

def merge_snmp_telemetry(service_results, samples, interface_states=None,
                        switch_port_vlans=None, broadcast=None):
    """Merge fresh, successful SNMP observations with optional supplied telemetry."""
    interface_states=dict(interface_states or {})
    switch_port_vlans=dict(switch_port_vlans or {})
    broadcast=dict(broadcast or {})
    vlan_observations={}
    for sample in samples:
        vlan_observations.setdefault(str(sample['vlan']),[]).append(sample)
    for check_type,target,check_status,check_latency,check_details in service_results:
        if check_status != 'UP':
            continue
        if check_type == 'SNMP_INTERFACE':
            match=re.search(r'INTERFACE_STATE=(UP|DOWN)',check_details or '')
            if match:
                interface_states[str(target)]=match.group(1)
        elif check_type == 'SNMP_PORT_VLAN':
            match=re.search(r'PORT_VLAN=(\d+)',check_details or '')
            if match:
                switch_port_vlans[str(target)]=int(match.group(1))
        elif check_type == 'SNMP_BROADCAST':
            match=re.search(r'BROADCAST_PERCENT=(\d+(?:\.\d+)?)',check_details or '')
            observations=vlan_observations.get(str(target),[])
            if match and observations and all(
                    item.get('up') and item.get('latency') is not None
                    for item in observations):
                # Minimum RTT proves every observed device in the VLAN exceeded
                # the proposal's 200 ms threshold; an average could hide healthy hosts.
                latency_values=[float(item['latency']) for item in observations]
                broadcast[str(target)]={'percent':float(match.group(1)),
                                        'latency_ms':min(latency_values)}
    return interface_states, switch_port_vlans, broadcast


def derive_device_status(device_samples, state):
    """Return a logical-device state that matches three-poll outage confirmation.

    A single failed endpoint is Confirming until the same target has failed for
    three consecutive polls. For multi-interface infrastructure, a confirmed
    failure on only part of the target set is Degraded; all targets failing for
    three consecutive polls is Offline.
    """
    if not device_samples:
        return 'UNKNOWN'
    if all(sample.get('up') for sample in device_samples):
        return 'UP'
    down_samples = [sample for sample in device_samples if not sample.get('up')]
    streaks = [
        int(state.get(f"{sample['device_id']}:{sample['ip']}", {}).get('down_count', 0))
        for sample in down_samples
    ]
    all_targets_down = len(down_samples) == len(device_samples)
    if all_targets_down and streaks and all(streak >= 3 for streak in streaks):
        return 'DOWN'
    if any(streak >= 3 for streak in streaks) and len(device_samples) > 1:
        return 'DEGRADED'
    return 'CONFIRMING'


def main():
    connection = sqlite3.connect(DB, timeout=20)
    connection.execute('PRAGMA foreign_keys=ON')
    cursor = connection.cursor()
    init_db(cursor)
    cursor.execute('''CREATE TABLE IF NOT EXISTS service_checks (check_id INTEGER PRIMARY KEY AUTOINCREMENT, check_type TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL, latency_ms REAL, details TEXT, checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS monitoring_logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        ip_address TEXT NOT NULL,
        vlan_id INTEGER,
        status TEXT NOT NULL CHECK(status IN ('UP','DOWN')),
        sent_count INTEGER NOT NULL DEFAULT 0,
        received_count INTEGER NOT NULL DEFAULT 0,
        packet_loss_percent REAL,
        latency_ms REAL,
        message TEXT NOT NULL,
        FOREIGN KEY(device_id) REFERENCES devices(device_id) ON DELETE CASCADE
    )''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_monitoring_logs_time ON monitoring_logs(timestamp DESC)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_monitoring_logs_device_time ON monitoring_logs(device_id,timestamp DESC)')
    connection.commit()
    state = load_state()
    # Build probes from the database inventory. Router/core-switch interface
    # targets remain proposal-defined; ordinary devices use their saved IP.
    canonical_interfaces = {device.name: device.interfaces for device in DEVICES}
    active_devices = cursor.execute(
        "SELECT device_id,device_name,ip_address,device_type,vlan_id "
        "FROM devices WHERE COALESCE(is_active,1)=1 ORDER BY device_id"
    ).fetchall()
    monitor_targets = []
    for row in active_devices:
        device_id, name, ip, device_type, vlan = row
        device_type = str(device_type or '').lower()
        interfaces = canonical_interfaces.get(name, []) if device_type in ('router','core_switch') else []
        if interfaces:
            monitor_targets.extend((device_id, name + '-' + item.service.split('-')[-1],
                                    item.ip, device_type, str(item.vlan)) for item in interfaces)
        else:
            monitor_targets.append((device_id, name, ip, device_type, str(vlan)))
    probe_ips = list(dict.fromkeys([item[2] for item in monitor_targets] + list(GATEWAYS.values())))
    probe_results = ping_many(probe_ips, include_counts=True)
    gateway_status = {vlan: probe_results[ip][0] for vlan, ip in GATEWAYS.items()}

    print(f'\n--- Monitoring {len(monitor_targets)} ping targets across {len(active_devices)} active devices (10-packet ICMP plus configured service checks) ---',flush=True)
    aggregate = {int(row[0]): [] for row in active_devices}
    samples = []
    for device_id, name, ip, device_type, vlan in monitor_targets:
        gateway_up = gateway_status.get(vlan,1)
        if device_type == 'router':
            # A router interface can only be diagnosed as unreachable when at least
            # one of its other VLAN gateway interfaces remains reachable.
            gateway_up = any(state_up for other_vlan,state_up in gateway_status.items() if other_vlan != vlan)
        up, latency, loss, sent, received = probe_results[ip]
        status = 'UP' if up else 'DOWN'
        print(f'{status} {name} [{ip}] latency={latency} loss={loss}%',flush=True)
        aggregate[device_id].append(up)
        key = f'{device_id}:{ip}'
        previous = state.get(key,{'last':status,'flaps':0,'down_count':0})
        previous['flaps'] = previous.get('flaps',0)+1 if previous.get('last') != status else 0
        previous['down_count'] = previous.get('down_count',0)+1 if up == 0 else 0
        was_down = previous.get('last') == 'DOWN'
        previous['last'] = status; state[key] = previous
        samples.append({'device_id':device_id,'name':name,'ip':ip,'device_type':device_type,'vlan':int(vlan),'up':bool(up),'status':status,'latency':latency,'loss':loss,'sent':sent,'received':received,'gateway_up':bool(gateway_up),'was_down':was_down,'assigned_ip':None})
        log_message = (
            f'ICMP reachable; {loss:.2f}% packet loss'
            if up else 'No ICMP replies received'
        )
        cursor.execute('''INSERT INTO monitoring_logs(
            device_id,ip_address,vlan_id,status,sent_count,received_count,
            packet_loss_percent,latency_ms,message
        ) VALUES (?,?,?,?,?,?,?,?,?)''',
        (device_id,ip,int(vlan),status,sent,received,loss,latency,log_message))
        is_fault_sample = (up == 0) or (loss > 5) or (latency is not None and latency > 200)
        if is_fault_sample:
            cursor.execute('''INSERT INTO metrics(device_id,icmp_status,latency_ms,packet_loss_percent,
                sent_count,received_count,http_status,snmp_cpu_percent,interface_status,port_status,
                dns_status,ip_address_assigned)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                (device_id,up,latency,loss,sent,received,None,None,status,status,None,ip))
    
    # Store one availability sample per logical device, not one per interface/target.
    # Packet loss is calculated from all sent/received probes; latency weights only replies.
    for device_id, results in aggregate.items():
        if not results:
            continue
        device_samples = [sample for sample in samples if sample['device_id'] == device_id]
        sent_total = sum(sample['sent'] for sample in device_samples)
        received_total = sum(sample['received'] for sample in device_samples)
        device_loss = ((sent_total - received_total) * 100.0 / sent_total) if sent_total else 100.0
        latency_samples = [sample for sample in device_samples
                           if sample['latency'] is not None and sample['received'] > 0]
        received_for_latency = sum(sample['received'] for sample in latency_samples)
        device_latency = (
            sum(sample['latency'] * sample['received'] for sample in latency_samples) /
            received_for_latency
        ) if received_for_latency else None
        device_up = all(results)
        device_status = derive_device_status(device_samples, state)
        hourly(cursor,device_id,device_up,device_latency,device_loss,sent_total,received_total)
        cursor.execute('UPDATE devices SET status=?,last_checked_at=CURRENT_TIMESTAMP WHERE device_id=?',
                       (device_status,device_id))
        if device_up:
            resolve_all(cursor,device_id)
    # Optional TCP/HTTP/DNS/DHCP/SNMP checks run only for targets explicitly configured in .env.
    service_results = run_configured_checks()
    for check_type, target, check_status, check_latency, check_details in service_results:
        # SNMP telemetry subtypes share the schema-safe SNMP storage category.
        stored_type = 'SNMP' if check_type.startswith('SNMP') else check_type
        cursor.execute('INSERT INTO service_checks(check_type,target,status,latency_ms,details) VALUES (?,?,?,?,?)',
                       (stored_type, target, check_status, check_latency, check_details))
        print(f'{check_type} {target}: {check_status} ({check_details})', flush=True)
        if check_type == 'SNMP_CPU' and check_status == 'UP':
            cpu_match = re.search(r'CPU_PERCENT=(\d+(?:\.\d+)?)', check_details or '')
            if cpu_match:
                for sample in samples:
                    if sample['ip'] == target: sample['snmp_cpu'] = float(cpu_match.group(1))
    # Attach only current, validated client lease observations to matching monitored endpoints.
    try:
        telemetry_summary=refresh_configured_telemetry()
        for warning in telemetry_summary.get('errors',[]):
            print('SNMP telemetry collector warning: '+str(warning),flush=True)
    except Exception as exc:
        # Optional telemetry must never stop the core ICMP monitoring cycle.
        print('SNMP telemetry collector unavailable: '+str(exc)[:240],flush=True)
    client_ip_observations=get_client_ip_observations()
    for sample in samples:
        sample['assigned_ip']=client_ip_observations.get(sample['ip'])

    # Feed current observations into the proposal-aligned R01-R25 engine.
    def json_setting(name):
        raw=os.getenv(name,'').strip()
        if not raw: return {}
        try:
            value=json.loads(raw)
            return value if isinstance(value,dict) else {}
        except Exception:
            print(f'Ignoring invalid {name} JSON configuration',flush=True); return {}
    interface_states,switch_port_vlans,broadcast=merge_snmp_telemetry(
        service_results,samples,json_setting('INTERFACE_STATES'),
        json_setting('SWITCH_PORT_VLANS'),json_setting('BROADCAST_TELEMETRY')
    )
    # Missing authentication telemetry must not be interpreted as recovery.
    login_failures=get_recent_login_failures(cursor)
    cross_vlan=json_setting('CROSS_VLAN_TELEMETRY')
    if not cross_vlan and os.getenv('INTER_VLAN_PROBE') and os.getenv('INTRA_VLAN_PROBE'):
        cross_vlan=probe_cross_vlan(
            os.getenv('INTER_VLAN_PROBE'),os.getenv('INTRA_VLAN_PROBE')
        )
    evaluate_rules(connection, samples, gateway_status, state, service_results,
                   arp_map=get_arp_entries(), cross_vlan=cross_vlan,
                   interface_states=interface_states,
                   switch_port_vlans=switch_port_vlans,
                   broadcast=broadcast, login_failures=login_failures)
    # Keep only the latest 5000 service-check records.
    cursor.execute('DELETE FROM service_checks WHERE check_id NOT IN (SELECT check_id FROM service_checks ORDER BY check_id DESC LIMIT 5000)')
    save_state(state); connection.commit(); connection.close()
    print('Saved monitoring cycle.',flush=True)

if __name__ == '__main__':
    if '--once' in sys.argv:
        main()
    else:
        while True:
            try: main()
            except Exception as exc: print(f'Monitor loop error: {exc}',flush=True)
            time.sleep(POLLING_INTERVAL)

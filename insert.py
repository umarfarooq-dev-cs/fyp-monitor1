# Seed the canonical 11-device, 17-target network topology. Run after schema and rule seed SQL.
import os
import sqlite3
from devices import DEVICES, normalize_legacy_device_rows, get_ping_targets

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv('DB_PATH', os.path.join(BASE_DIR, 'network_monitor.db'))

with sqlite3.connect(DB_PATH) as conn:
    conn.execute('PRAGMA foreign_keys=ON')
    normalize_legacy_device_rows(conn.cursor())
    # Do not erase monitoring history when this script is re-run.
    for device_id, device in enumerate(DEVICES, start=1):
        conn.execute('''INSERT INTO devices
            (device_id,device_name,ip_address,device_type,vlan_id,location,status)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(device_id) DO UPDATE SET
            device_name=excluded.device_name,ip_address=excluded.ip_address,
            device_type=excluded.device_type,vlan_id=excluded.vlan_id,
            location=excluded.location''',
            (device_id, device.name, device.ip, device.type,
             device.vlan, device.name, 'UNKNOWN'))

with sqlite3.connect(DB_PATH) as conn:
    count = conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
    target_count = len(get_ping_targets())
    print(f'Devices in database: {count} (expected {len(DEVICES)})')
    print(f'Ping targets in topology: {target_count} (expected 17)')
    for row in conn.execute('SELECT device_name,ip_address,device_type,vlan_id FROM devices ORDER BY device_id'):
        print(' | '.join(str(value) for value in row))
    if count != len(DEVICES):
        raise SystemExit(f'ERROR: topology must contain exactly {len(DEVICES)} device records')
    if target_count != 17:
        raise SystemExit('ERROR: topology must contain exactly 17 ICMP ping targets')

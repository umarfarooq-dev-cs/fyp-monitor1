# Seed the proposal-locked 12-device topology. Run after schema and rule seed SQL.
import os
import sqlite3
from devices import DEVICES, normalize_legacy_device_rows

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv('DB_PATH', os.path.join(BASE_DIR, 'network_monitor.db'))

with sqlite3.connect(DB_PATH) as conn:
    conn.execute('PRAGMA foreign_keys=ON')
    normalize_legacy_device_rows(conn.cursor())
    # Do not erase monitoring history when this script is re-run.
    for device in DEVICES:
        conn.execute('''INSERT INTO devices
            (device_id,device_name,ip_address,device_type,vlan_id,location,status)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(device_id) DO UPDATE SET
            device_name=excluded.device_name,ip_address=excluded.ip_address,
            device_type=excluded.device_type,vlan_id=excluded.vlan_id,
            location=excluded.location''',
            (DEVICES.index(device)+1, device.name, device.ip, device.type,
             device.vlan, device.name, 'UP' if device.type == 'monitor' else 'UNKNOWN'))

with sqlite3.connect(DB_PATH) as conn:
    count = conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
    targets = 17
    print(f'Devices in database: {count} (expected 12)')
    print(f'Ping targets in topology: {targets} (expected 17)')
    for row in conn.execute('SELECT device_name,ip_address,device_type,vlan_id FROM devices ORDER BY device_id'):
        print(' | '.join(str(value) for value in row))
    if count != 12:
        raise SystemExit('ERROR: topology must contain exactly 12 device records')

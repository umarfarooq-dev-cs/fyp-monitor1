# Seed the canonical 11-device, 17-target network topology. Run after schema and rule seed SQL.
import os
import sqlite3
from dotenv import load_dotenv
from devices import DEVICES, normalize_legacy_device_rows, get_ping_targets

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))


def resolve_db_path(base_dir, configured_path):
    path = os.path.expanduser(str(configured_path or 'network_monitor.db'))
    if not os.path.isabs(path):
        path = os.path.join(base_dir, path)
    return os.path.abspath(path)


DB_PATH = resolve_db_path(BASE_DIR, os.getenv('DB_PATH', 'network_monitor.db'))


def main():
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
        total_count = conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
        canonical_count = conn.execute(
            'SELECT COUNT(*) FROM devices WHERE device_id BETWEEN 1 AND ?',
            (len(DEVICES),),
        ).fetchone()[0]
        target_count = len(get_ping_targets())
        print(f'Canonical devices in database: {canonical_count} (expected {len(DEVICES)})')
        print(f'Total devices including custom inventory: {total_count}')
        print(f'Ping targets in topology: {target_count} (expected 17)')
        for row in conn.execute('SELECT device_name,ip_address,device_type,vlan_id FROM devices ORDER BY device_id'):
            print(' | '.join(str(value) for value in row))
        if canonical_count != len(DEVICES):
            raise SystemExit(f'ERROR: canonical topology must contain {len(DEVICES)} device records')
        if target_count != 17:
            raise SystemExit('ERROR: topology must contain exactly 17 ICMP ping targets')


if __name__ == '__main__':
    main()

# Canonical project topology: 11 devices and 17 ICMP targets.
from dataclasses import dataclass, field

@dataclass
class Interface:
    ip: str
    vlan: int
    service: str

@dataclass
class Device:
    name: str
    type: str
    ip: str
    vlan: int
    interfaces: list = field(default_factory=list)

    def get(self, key, default=None):
        values = {
            'device': self.name, 'name': self.name, 'device_name': self.name,
            'host': self.name, 'ip': self.ip, 'ip_address': self.ip,
            'type': self.type, 'device_type': self.type, 'vlan': self.vlan,
            'vlan_id': self.vlan, 'location': self.name, 'interface': ''
        }
        return values.get(key, default)

    def __getitem__(self, key):
        return self.get(key)

DEVICES = [
    Device('Main-Router', 'router', '192.168.10.1', 10, [
        Interface('192.168.10.1', 10, 'Main-GW-VLAN10'),
        Interface('192.168.20.1', 20, 'Main-GW-VLAN20'),
        Interface('192.168.30.1', 30, 'Main-GW-VLAN30'),
        Interface('192.168.40.1', 40, 'Main-GW-VLAN40'),
    ]),
    Device('Core-Switch-SW1', 'core_switch', '192.168.10.2', 10, [
        Interface('192.168.10.2', 10, 'Core-SW-VLAN10'),
        Interface('192.168.20.2', 20, 'Core-SW-VLAN20'),
        Interface('192.168.30.2', 30, 'Core-SW-VLAN30'),
        Interface('192.168.40.2', 40, 'Core-SW-VLAN40'),
    ]),
    Device('Admin-PC1', 'pc', '192.168.10.11', 10, []),
    Device('Admin-PC2', 'pc', '192.168.10.12', 10, []),
    Device('Lab-PC1', 'pc', '192.168.20.15', 20, []),
    Device('Lab-PC2', 'pc', '192.168.20.12', 20, []),
    Device('Lab-PC3', 'pc', '192.168.20.13', 20, []),
    Device('Lab-PC4', 'pc', '192.168.20.14', 20, []),
    Device('Library-PC1', 'pc', '192.168.30.11', 30, []),
    Device('Library-PC2', 'pc', '192.168.30.12', 30, []),
    Device('Server-PC', 'server', '192.168.40.11', 40, []),
]

FLAT_TARGETS = [
    {'device': d.name, 'name': d.name, 'device_name': d.name, 'host': d.name,
     'ip': d.ip, 'ip_address': d.ip, 'type': d.type, 'device_type': d.type,
     'vlan': d.vlan, 'vlan_id': d.vlan, 'location': d.name, 'interface': ''}
    for d in DEVICES
]

def get_ping_targets():
    targets = []
    for device in DEVICES:
        if device.interfaces:
            for interface in device.interfaces:
                targets.append({'device': device.name, 'ip': interface.ip,
                                'vlan': interface.vlan, 'service': interface.service,
                                'device_type': device.type})
        else:
            targets.append({'device': device.name, 'ip': device.ip,
                            'vlan': device.vlan, 'service': '',
                            'device_type': device.type})
    return targets

# Expected: len(DEVICES) == 11 and len(get_ping_targets()) == 17.

def normalize_legacy_device_rows(cursor):
    """Consolidate older interface-based DBs into the canonical 11-device topology.

    Existing metrics, faults, alerts and rule logs are re-linked to the canonical
    device IDs. The interface-specific IP remains stored in metrics.ip_address_assigned.
    """
    connection = cursor.connection
    connection.commit()
    connection.execute('PRAGMA foreign_keys=OFF')
    # Preserve the legacy Monitoring-Node and its history as an inactive
    # archived inventory row. Move it temporarily so its old ID cannot collide
    # with a canonical network-device ID during re-numbering.
    monitor_row = cursor.execute("SELECT device_id FROM devices WHERE device_name='Monitoring-Node'").fetchone()
    monitor_temp_id = None
    if monitor_row:
        monitor_id = int(monitor_row[0])
        monitor_temp_id = -200000 - monitor_id
        for table, column in [('metrics','device_id'),('faults','device_id'),
                              ('fault_history','device_id'),('rule_firings','device_id'),
                              ('metrics_hourly','device_id'),('test_scenarios','injected_device_id')]:
            exists = cursor.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            if exists:
                cursor.execute(f'UPDATE {table} SET {column}=? WHERE {column}=?',
                               (monitor_temp_id, monitor_id))
        device_columns = {row[1] for row in cursor.execute('PRAGMA table_info(devices)')}
        if 'is_active' in device_columns:
            cursor.execute('UPDATE devices SET device_id=?,is_active=0 WHERE device_id=?',
                           (monitor_temp_id, monitor_id))
        else:
            # Older databases receive the is_active column in init_db after this migration.
            cursor.execute('UPDATE devices SET device_id=? WHERE device_id=?',
                           (monitor_temp_id, monitor_id))

    canonical_ids = {device.name: index for index, device in enumerate(DEVICES, start=1)}
    rows = cursor.execute('SELECT device_id,device_name FROM devices').fetchall()
    migrations = []
    for old_id, old_name in rows:
        name = str(old_name or '')
        if name.startswith('Main-Router-VLAN'):
            new_id = canonical_ids['Main-Router']
        elif name.startswith('Core-Switch-VLAN'):
            new_id = canonical_ids['Core-Switch-SW1']
        else:
            new_id = canonical_ids.get(name)
        if new_id and int(old_id) != int(new_id):
            temp_id = -100000 - int(old_id)
            migrations.append((int(old_id), int(new_id), temp_id))

    child_columns = [('metrics','device_id'),('faults','device_id'),
                     ('fault_history','device_id'),('rule_firings','device_id'),
                     ('test_scenarios','injected_device_id')]
    # Move all old IDs to temporary IDs first, avoiding collisions when IDs are reordered.
    for old_id, new_id, temp_id in migrations:
        for table, column in child_columns:
            cursor.execute(f'UPDATE {table} SET {column}=? WHERE {column}=?',(temp_id,old_id))
        cursor.execute('UPDATE metrics_hourly SET device_id=? WHERE device_id=?',(temp_id,old_id))
        cursor.execute('UPDATE devices SET device_id=? WHERE device_id=?',(temp_id,old_id))

    # Re-link temporary references and merge same-device/same-hour summaries.
    for old_id, new_id, temp_id in migrations:
        for table, column in child_columns:
            cursor.execute(f'UPDATE {table} SET {column}=? WHERE {column}=?',(new_id,temp_id))
        source_rows = cursor.execute('''SELECT hourly_id,hour_start,avg_latency_ms,max_packet_loss,up_count,down_count
            FROM metrics_hourly WHERE device_id=?''',(temp_id,)).fetchall()
        for hourly_id, hour_start, avg_latency, max_loss, up_count, down_count in source_rows:
            existing = cursor.execute('''SELECT hourly_id,avg_latency_ms,max_packet_loss,up_count,down_count
                FROM metrics_hourly WHERE device_id=? AND hour_start=?''',(new_id,hour_start)).fetchone()
            if existing:
                dest_id, dest_avg, dest_loss, dest_up, dest_down = existing
                source_count = (up_count or 0) + (down_count or 0)
                dest_count = (dest_up or 0) + (dest_down or 0)
                if avg_latency is None: merged_avg = dest_avg
                elif dest_avg is None: merged_avg = avg_latency
                elif source_count + dest_count:
                    merged_avg = (avg_latency*source_count + dest_avg*dest_count)/(source_count+dest_count)
                else: merged_avg = avg_latency
                merged_loss = max(x for x in (max_loss,dest_loss,0) if x is not None)
                cursor.execute('''UPDATE metrics_hourly SET avg_latency_ms=?,max_packet_loss=?,
                    up_count=?,down_count=? WHERE hourly_id=?''',
                    (merged_avg,merged_loss,(up_count or 0)+(dest_up or 0),
                     (down_count or 0)+(dest_down or 0),dest_id))
                cursor.execute('DELETE FROM metrics_hourly WHERE hourly_id=?',(hourly_id,))
            else:
                cursor.execute('UPDATE metrics_hourly SET device_id=? WHERE hourly_id=?',(new_id,hourly_id))
        cursor.execute('DELETE FROM devices WHERE device_id=?',(temp_id,))

    # Restore the archived monitor row at a non-conflicting ID and keep
    # all linked metrics, faults, alerts, rule logs and evaluation references.
    if monitor_temp_id is not None:
        new_monitor_id = int(cursor.execute(
            'SELECT COALESCE(MAX(device_id),0)+1 FROM devices'
        ).fetchone()[0])
        for table, column in [('metrics','device_id'),('faults','device_id'),
                              ('fault_history','device_id'),('rule_firings','device_id'),
                              ('test_scenarios','injected_device_id')]:
            exists = cursor.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            if exists:
                cursor.execute(f'UPDATE {table} SET {column}=? WHERE {column}=?',
                               (new_monitor_id, monitor_temp_id))
        # Merge any same-hour rows if the archived ID overlaps a historical
        # device ID in an older database; the UNIQUE(device_id,hour_start)
        # constraint must never cause migration to discard either sample.
        monitor_hourly = cursor.execute('''SELECT hourly_id,hour_start,avg_latency_ms,max_packet_loss,
            up_count,down_count FROM metrics_hourly WHERE device_id=?''',
            (monitor_temp_id,)).fetchall()
        for hourly_id, hour_start, avg_latency, max_loss, up_count, down_count in monitor_hourly:
            existing = cursor.execute('''SELECT hourly_id,avg_latency_ms,max_packet_loss,up_count,down_count
                FROM metrics_hourly WHERE device_id=? AND hour_start=?''',
                (new_monitor_id, hour_start)).fetchone()
            if existing:
                dest_id, dest_avg, dest_loss, dest_up, dest_down = existing
                source_count = (up_count or 0) + (down_count or 0)
                dest_count = (dest_up or 0) + (dest_down or 0)
                if avg_latency is None:
                    merged_avg = dest_avg
                elif dest_avg is None:
                    merged_avg = avg_latency
                elif source_count + dest_count:
                    merged_avg = (avg_latency * source_count + dest_avg * dest_count) / (source_count + dest_count)
                else:
                    merged_avg = avg_latency
                merged_loss = max(x for x in (max_loss, dest_loss, 0) if x is not None)
                cursor.execute('''UPDATE metrics_hourly SET avg_latency_ms=?,max_packet_loss=?,
                    up_count=?,down_count=? WHERE hourly_id=?''',
                    (merged_avg, merged_loss, (up_count or 0) + (dest_up or 0),
                     (down_count or 0) + (dest_down or 0), dest_id))
                cursor.execute('DELETE FROM metrics_hourly WHERE hourly_id=?', (hourly_id,))
            else:
                cursor.execute('UPDATE metrics_hourly SET device_id=? WHERE hourly_id=?',
                               (new_monitor_id, hourly_id))
        device_columns = {row[1] for row in cursor.execute('PRAGMA table_info(devices)')}
        if 'is_active' in device_columns:
            cursor.execute('UPDATE devices SET device_id=?,is_active=0 WHERE device_id=?',
                           (new_monitor_id, monitor_temp_id))
        else:
            cursor.execute('UPDATE devices SET device_id=? WHERE device_id=?',
                           (new_monitor_id, monitor_temp_id))

    # Insert/update canonical device rows, preserving their existing history.
    for device_id, device in enumerate(DEVICES, start=1):
        status = 'UNKNOWN'
        cursor.execute('''INSERT INTO devices(device_id,device_name,ip_address,device_type,vlan_id,location,status)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET
            device_name=excluded.device_name,ip_address=excluded.ip_address,
            device_type=excluded.device_type,vlan_id=excluded.vlan_id,location=excluded.location
            WHERE devices.device_name IN ('Core-Switch')''',
            (device_id,device.name,device.ip,device.type,device.vlan,device.name,status))
    connection.commit()
    connection.execute('PRAGMA foreign_keys=ON')

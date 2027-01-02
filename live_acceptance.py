"""Read-only live acceptance checks for the deployed EVE-NG monitoring host.

Run from the project directory:
    python live_acceptance.py

The script does not change the database, .env file, service configuration or
network devices. It performs the same bounded 10-packet ICMP observations as
the monitor unless --skip-ping is supplied. It never prints secret values.
"""
import argparse
import os
import sqlite3
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

import monitor_db


def _check(label, passed, detail):
    state = "PASS" if passed else "FAIL"
    print(f"[{state}] {label}: {detail}")
    return passed


def _warn(label, detail):
    print(f"[WARN] {label}: {detail}")


def _read_only_connection(database_path):
    absolute = str(Path(database_path).expanduser().resolve())
    uri = "file:" + quote(absolute, safe="/") + "?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=5)


def _check_service_manager():
    if os.name != "posix":
        _warn("systemd", "Not applicable on this operating system.")
        return None
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "fyp-monitor.service"],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        _warn("systemd", f"Could not query service state: {exc}")
        return None
    active = result.returncode == 0 and result.stdout.strip() == "active"
    return _check("Background monitor service", active,
                  result.stdout.strip() or result.stderr.strip() or "no state returned")


def _check_dashboard():
    try:
        port = int(os.getenv("PORT", "5002"))
        if not 1 <= port <= 65535:
            raise ValueError("PORT must be between 1 and 65535")
    except (TypeError, ValueError) as exc:
        return _check("Dashboard HTTP", False, f"Invalid dashboard port configuration: {exc}")
    url = f"http://127.0.0.1:{port}/login"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return _check("Dashboard HTTP", response.status == 200,
                          f"GET /login returned HTTP {response.status} on port {port}")
    except (OSError, urllib.error.URLError, urllib.error.HTTPError) as exc:
        return _check("Dashboard HTTP", False, f"{url}: {exc}")


def _check_database():
    path = monitor_db.DB
    if not os.path.isfile(path):
        _check("Database file", False, f"Not found at {path}")
        return False
    _check("Database file", True, f"Found at {path}")
    required = {"devices", "monitoring_logs", "service_checks", "faults", "rules"}
    try:
        connection = _read_only_connection(path)
        try:
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            missing = sorted(required - tables)
            if missing:
                _check("Database schema", False, "Missing tables: " + ", ".join(missing))
                return False
            _check("Database schema", True, f"Required tables present ({len(required)})")

            names = [device.name for device in monitor_db.DEVICES]
            placeholders = ",".join("?" for _ in names)
            rows = connection.execute(
                f"SELECT device_name, ip_address FROM devices "
                f"WHERE device_name IN ({placeholders}) ORDER BY device_id",
                names,
            ).fetchall()
            found = {row[0]: row for row in rows}
            missing_devices = [name for name in names if name not in found]
            _check("Canonical inventory", not missing_devices,
                   f"{len(found)}/11 expected devices present" +
                   (("; missing " + ", ".join(missing_devices)) if missing_devices else ""))

            targets = monitor_db.get_ping_targets()
            latest = {}
            for target in targets:
                row = connection.execute(
                    """SELECT timestamp,status,sent_count,received_count,packet_loss_percent
                       FROM monitoring_logs WHERE ip_address=?
                       ORDER BY timestamp DESC, log_id DESC LIMIT 1""",
                    (target["ip"],),
                ).fetchone()
                if row:
                    latest[target["ip"]] = row
            _check("Monitoring history", len(latest) == len(targets),
                   f"{len(latest)}/17 ping targets have at least one stored observation")
            if latest:
                newest = max(str(row[0]) for row in latest.values())
                print(f"       Latest stored target observation: {newest}")
            violations = connection.execute("PRAGMA foreign_key_check").fetchall()
            _check("Database foreign keys", not violations,
                   "No violations" if not violations else f"{len(violations)} violation(s)")
            return not missing_devices and len(latest) == len(targets) and not violations
        finally:
            connection.close()
    except (OSError, sqlite3.Error) as exc:
        _check("Database read", False, str(exc))
        return False


def _check_ping_targets():
    targets = monitor_db.get_ping_targets()
    _check("Topology definition", len(monitor_db.DEVICES) == 11 and len(targets) == 17,
           f"{len(monitor_db.DEVICES)} devices, {len(targets)} ICMP targets")
    try:
        results = monitor_db.ping_many(
            [target["ip"] for target in targets], max_workers=8, include_counts=True
        )
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        _check("Live ICMP baseline", False, f"Probe could not run: {exc}")
        return False
    up_count = 0
    for target in targets:
        up, latency, loss, sent, received = results[target["ip"]]
        if up:
            up_count += 1
        latency_text = f"{latency:.2f} ms" if latency is not None else "—"
        print(
            f"       {target['device']:<20} {target['ip']:<15} "
            f"{'UP' if up else 'DOWN':<4} sent={sent} received={received} "
            f"loss={loss:.1f}% latency={latency_text}"
        )
    if up_count == len(targets):
        _check("Live ICMP baseline", True, f"All {up_count}/17 targets replied")
    else:
        _warn("Live ICMP baseline",
              f"{up_count}/17 targets replied. Check the topology and any intentionally injected faults.")
    return up_count == len(targets)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-ping", action="store_true",
                        help="skip active ICMP probes; keep all other read-only checks")
    args = parser.parse_args(argv)

    print("EVE-NG monitoring live acceptance report")
    print(f"Database path: {monitor_db.DB}")
    print(f"Configured poll interval: {monitor_db.POLLING_INTERVAL} seconds")
    print(f"Expected ICMP probes: {monitor_db.PING_COUNT} per target")
    failures = 0
    if _check_service_manager() is False:
        failures += 1
    if not _check_dashboard():
        failures += 1
    if not _check_database():
        failures += 1
    if not args.skip_ping:
        _check_ping_targets()
    else:
        _warn("Live ICMP baseline", "Skipped by request.")
    print("\nAcceptance checks complete. No database or configuration changes were made.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

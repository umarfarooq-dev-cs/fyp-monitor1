"""Read-only, configurable SNMP table collector for R16 and R18.

The collector never changes network devices or DHCP leases. Vendor-specific OIDs
must be supplied by the lab administrator. Output files are replaced atomically;
failed/empty collection produces empty observations rather than stale healthy data.
"""
import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))


def _normalise_oid(value):
    oid = str(value or "").strip().lstrip(".")
    if not oid or not re.fullmatch(r"\d+(?:\.\d+)+", oid):
        raise ValueError("OID must be a numeric dotted identifier")
    return oid


def _parse_walk_output(output, base_oid):
    """Parse numeric-OID snmpwalk output into {row-index: (type, value)}."""
    base = _normalise_oid(base_oid)
    rows = {}
    for line in str(output or "").splitlines():
        match = re.match(r"^\s*\.?(\d+(?:\.\d+)*)\s*=\s*([^:]+):\s*(.*?)\s*$", line)
        if not match:
            continue
        returned_oid, value_type, value = match.groups()
        if returned_oid == base or not returned_oid.startswith(base + "."):
            continue
        index = returned_oid[len(base) + 1:]
        if index:
            rows[index] = (value_type.strip(), value.strip().strip('"'))
    return rows


def _extract_ipv4(value):
    match = re.search(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)", str(value))
    if not match:
        raise ValueError("SNMP table value did not contain an IPv4 address")
    address = ipaddress.IPv4Address(match.group(0))
    if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("SNMP table returned a non-unicast IPv4 address")
    return str(address)


def _extract_mac(value):
    text = str(value).strip()
    pairs = re.findall(r"(?i)(?:^|[^0-9a-f])([0-9a-f]{2})(?=$|[^0-9a-f])", text)
    if len(pairs) < 6:
        compact = re.sub(r"[^0-9a-f]", "", text.lower())
        if len(compact) == 12:
            pairs = [compact[i:i + 2] for i in range(0, 12, 2)]
    if len(pairs) != 6:
        raise ValueError("SNMP table value did not contain a six-octet MAC address")
    mac = ":".join(pair.lower() for pair in pairs)
    if mac == "00:00:00:00:00:00" or (int(mac.split(":")[0], 16) & 1):
        raise ValueError("SNMP table returned a non-unicast/empty MAC address")
    return mac


def _snmpwalk(host, oid, community, timeout, executable, runner=subprocess.run):
    command = [
        executable, "-v2c", "-c", community, "-t", str(timeout), "-r", "0",
        "-On", host, _normalise_oid(oid),
    ]
    completed = runner(command, capture_output=True, text=True, timeout=timeout + 2, check=False)
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "SNMP walk failed").strip()
        raise RuntimeError(message[:240])
    return completed.stdout or ""


def _parse_specs(variable, fields, allowed_hosts=None):
    specs = []
    for raw in filter(None, str(variable or "").split(";")):
        parts = raw.split("@")
        if len(parts) != fields:
            raise ValueError("Invalid SNMP collector entry; expected " + str(fields) + " @-separated fields")
        label, host, *oids = [part.strip() for part in parts]
        if not label or not host:
            raise ValueError("SNMP collector label and host are required")
        host_address = ipaddress.ip_address(host)
        if host_address.version != 4 or not host_address.is_private:
            raise ValueError("SNMP collector hosts must be private IPv4 lab addresses")
        if allowed_hosts is not None and host not in allowed_hosts:
            raise ValueError("SNMP collector host is not in the configured allow-list")
        specs.append((label, host, *[_normalise_oid(oid) for oid in oids]))
    return specs


def collect_from_environment(env=None, runner=subprocess.run, which=shutil.which):
    """Return (ARP observations, DHCP client observations, errors)."""
    env = os.environ if env is None else env
    community = str(env.get("SNMP_COMMUNITY", "")).strip()
    arp_path = str(env.get("ARP_OBSERVATIONS_FILE", "")).strip()
    dhcp_path = str(env.get("DHCP_CLIENT_OBSERVATIONS_FILE", "")).strip()
    arp_specs = _parse_specs(env.get("SNMP_ARP_TABLE_CHECKS", ""), 4)
    dhcp_specs = _parse_specs(env.get("SNMP_DHCP_LEASE_CHECKS", ""), 4)
    if not arp_specs and not dhcp_specs:
        return {}, {}, []
    if not community or community.lower() == "public":
        raise ValueError("Set a non-default read-only SNMP_COMMUNITY in the private .env file")
    executable = which("snmpwalk")
    if not executable:
        raise ValueError("Net-SNMP snmpwalk is not installed")
    try:
        timeout = float(env.get("SNMP_COLLECTOR_TIMEOUT", "3"))
    except (TypeError, ValueError):
        timeout = 3.0
    timeout = min(15.0, max(0.5, timeout))
    errors = []
    arp = defaultdict(set)
    dhcp_candidates = defaultdict(set)

    for label, host, ip_oid, mac_oid in arp_specs:
        try:
            ip_rows = _parse_walk_output(_snmpwalk(host, ip_oid, community, timeout, executable, runner), ip_oid)
            mac_rows = _parse_walk_output(_snmpwalk(host, mac_oid, community, timeout, executable, runner), mac_oid)
            for index in sorted(set(ip_rows) & set(mac_rows)):
                try:
                    ip = _extract_ipv4(ip_rows[index][1])
                    mac = _extract_mac(mac_rows[index][1])
                    arp[ip].add(mac)
                except ValueError:
                    continue
            if not (set(ip_rows) & set(mac_rows)):
                errors.append(label + ": no matching ARP table rows")
        except Exception as exc:
            errors.append(label + ": " + str(exc)[:240])

    for label, host, client_oid, assigned_oid in dhcp_specs:
        try:
            client_rows = _parse_walk_output(_snmpwalk(host, client_oid, community, timeout, executable, runner), client_oid)
            assigned_rows = _parse_walk_output(_snmpwalk(host, assigned_oid, community, timeout, executable, runner), assigned_oid)
            matched = 0
            for index in sorted(set(client_rows) & set(assigned_rows)):
                try:
                    client_ip = _extract_ipv4(client_rows[index][1])
                    assigned_ip = _extract_ipv4(assigned_rows[index][1])
                    dhcp_candidates[client_ip].add(assigned_ip)
                    matched += 1
                except ValueError:
                    continue
            if not matched:
                errors.append(label + ": no matching DHCP lease table rows")
        except Exception as exc:
            errors.append(label + ": " + str(exc)[:240])

    # Conflicting rows are ambiguous; omit them instead of guessing a lease.
    dhcp = {client: next(iter(addresses)) for client, addresses in dhcp_candidates.items()
            if len(addresses) == 1}
    return {ip: sorted(macs) for ip, macs in arp.items()}, dhcp, errors


def write_json_atomic(path, value):
    if not path:
        return
    target = os.path.abspath(os.path.expanduser(path))
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=parent,
                                         prefix=".telemetry-", suffix=".tmp",
                                         delete=False) as handle:
            temp_path = handle.name
            json.dump(value, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        os.replace(temp_path, target)
        temp_path = None
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


def _resolve_output_path(path):
    if not os.path.isabs(os.path.expanduser(path)):
        return os.path.join(BASE_DIR, path)
    return os.path.expanduser(path)


def refresh_configured_telemetry(env=None, runner=subprocess.run, which=shutil.which):
    """Refresh configured JSON observations; safe to call once per monitor poll."""
    env = os.environ if env is None else env
    arp_configured = str(env.get("SNMP_ARP_TABLE_CHECKS", "")).strip()
    dhcp_configured = str(env.get("SNMP_DHCP_LEASE_CHECKS", "")).strip()
    if not arp_configured and not dhcp_configured:
        return {"arp_ips": 0, "dhcp_leases": 0, "errors": []}
    arp_path = str(env.get("ARP_OBSERVATIONS_FILE", "")).strip()
    dhcp_path = str(env.get("DHCP_CLIENT_OBSERVATIONS_FILE", "")).strip()
    if arp_configured and not arp_path:
        raise ValueError("Set ARP_OBSERVATIONS_FILE for configured SNMP_ARP_TABLE_CHECKS")
    if dhcp_configured and not dhcp_path:
        raise ValueError("Set DHCP_CLIENT_OBSERVATIONS_FILE for configured SNMP_DHCP_LEASE_CHECKS")
    try:
        arp, dhcp, errors = collect_from_environment(env, runner=runner, which=which)
    except Exception:
        # Never leave old telemetry looking current after a failed configured poll.
        try:
            if arp_configured:
                write_json_atomic(_resolve_output_path(arp_path), {})
            if dhcp_configured:
                write_json_atomic(_resolve_output_path(dhcp_path), {})
        except OSError:
            pass
        raise
    if arp_configured:
        write_json_atomic(_resolve_output_path(arp_path), arp)
    if dhcp_configured:
        write_json_atomic(_resolve_output_path(dhcp_path), dhcp)
    return {"arp_ips": len(arp), "dhcp_leases": len(dhcp), "errors": errors}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Collect configured read-only SNMP ARP and DHCP table observations.")
    parser.add_argument("--once", action="store_true", help="perform one collection cycle (default)")
    parser.parse_args(argv)
    try:
        summary = refresh_configured_telemetry()
    except Exception as exc:
        print("Telemetry collection configuration error: " + str(exc), file=sys.stderr)
        return 2
    print("SNMP telemetry collection: " + str(summary["arp_ips"]) + " ARP IP(s), " +
          str(summary["dhcp_leases"]) + " DHCP lease(s), " +
          str(len(summary["errors"])) + " collector warning(s).")
    for error in summary["errors"]:
        print("WARNING: " + error, file=sys.stderr)
    return 1 if summary["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

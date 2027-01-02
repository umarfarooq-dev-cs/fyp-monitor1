"""Optional service-level checks for explicitly configured, authorized lab targets.

ICMP remains in monitor_db.py. This module adds TCP, HTTP(S), DNS, DHCP (via
optional dhcping executable), and SNMP (via optional Net-SNMP snmpget).
No subnet discovery or broadcast scanning is performed.
"""
import os, re, socket, struct, subprocess, time, urllib.request, urllib.error, shutil, ipaddress
from urllib.parse import urlsplit
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# This module is imported before monitor_db initializes its own settings.
# Load the same private .env here so SERVICE_CHECK_TIMEOUT is effective too.
load_dotenv(os.path.join(BASE_DIR, '.env'))
try:
    TIMEOUT = min(30.0, max(0.5, float(os.getenv('SERVICE_CHECK_TIMEOUT', '3'))))
except (TypeError, ValueError):
    TIMEOUT = 3.0


class CheckConfigurationError(ValueError):
    """A check cannot run because its local configuration/tooling is incomplete."""


def _validate_snmp_target(host, oid):
    try:
        ipaddress.IPv4Address(str(host).strip())
    except ipaddress.AddressValueError as exc:
        raise CheckConfigurationError('SNMP target must be a valid IPv4 address') from exc
    if not re.fullmatch(r'\.?[0-9]+(?:\.[0-9]+)+', str(oid).strip()):
        raise CheckConfigurationError('SNMP OID must use numeric dotted notation')


def _dns_query(server, name):
    """Send one bounded DNS A query directly to the configured DNS server."""
    try:
        server = str(ipaddress.IPv4Address(str(server).strip()))
    except ipaddress.AddressValueError as exc:
        raise CheckConfigurationError('DNS_SERVER must be a valid IPv4 address') from exc
    name = str(name or '').strip()
    labels = name.rstrip('.').split('.')
    if not name or any(not label for label in labels):
        raise CheckConfigurationError('DNS_QUERY_NAME must be a valid DNS hostname')
    try:
        encoded_labels = [label.encode('idna') for label in labels]
    except UnicodeError as exc:
        raise CheckConfigurationError('DNS_QUERY_NAME contains an invalid hostname label') from exc
    if any(len(label) > 63 for label in encoded_labels) or sum(len(label) + 1 for label in encoded_labels) > 254:
        raise CheckConfigurationError('DNS_QUERY_NAME exceeds DNS hostname length limits')
    qname = b''.join(bytes([len(label)]) + label for label in encoded_labels) + b'\0'
    txid = int.from_bytes(os.urandom(2), 'big')
    packet = struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(4096)
    if len(data) < 12:
        raise RuntimeError('DNS response too short')
    rid, flags, questions, answers, _, _ = struct.unpack('!HHHHHH', data[:12])
    if rid != txid or not (flags & 0x8000):
        raise RuntimeError('Invalid DNS response')
    rcode = flags & 0x000F
    if rcode:
        raise RuntimeError(f'DNS returned response code {rcode}')
    if answers < 1:
        raise RuntimeError('DNS returned no A records')
    return f'DNS response received ({answers} answer record(s))'


def _run_external(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT + 2)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or 'check command failed').strip()[:300])
    return (result.stdout or 'Command completed').strip()[:300]


def _run_snmp_command(command):
    try:
        return _run_external(command)
    except RuntimeError as exc:
        message = str(exc)
        lowered = message.lower()
        configuration_markers = (
            'no such object', 'no such instance', 'unknown object identifier',
            'not in view', 'authorizationerror', 'authentication failure',
            'incorrect password', 'unknown user name', 'unsupported security level',
        )
        if any(marker in lowered for marker in configuration_markers):
            raise CheckConfigurationError(
                'SNMP agent responded with an unsupported OID or access-configuration error: '
                + message[:180]
            ) from exc
        raise


def _snmp_numeric_value(host, oid, community):
    """Read one numeric scalar through an explicitly configured read-only SNMP OID."""
    exe = shutil.which('snmpget')
    if not exe:
        raise CheckConfigurationError('Net-SNMP snmpget is not installed')
    if not community:
        raise CheckConfigurationError('Set a read-only SNMP_COMMUNITY in .env')
    if community.strip().lower() == 'public':
        raise CheckConfigurationError('Do not use the default public SNMP community; configure a unique read-only community')
    _validate_snmp_target(host, oid)
    output = _run_snmp_command([
        exe, '-v2c', '-c', community, '-t', str(TIMEOUT), '-r', '0',
        host, oid,
    ])
    match = re.search(r'(?:\((\d+(?:\.\d+)?)\)|:\s*(\d+(?:\.\d+)?)\s*$)', output)
    if not match:
        raise CheckConfigurationError('Configured SNMP OID did not return a numeric value')
    return float(match.group(1) or match.group(2))


def _snmp_read_for_host(host, oid, community):
    try:
        return _snmp_numeric_value(host, oid, community)
    except CheckConfigurationError:
        raise
    except Exception as exc:
        raise RuntimeError(f'SNMP_HOST={host}; {exc}') from exc


def run_configured_checks():
    """Return checks; unconfigured checks are intentionally omitted."""
    results = []
    def record(kind, target, fn):
        start = time.perf_counter()
        try:
            message = fn()
            results.append((kind, target, 'UP', round((time.perf_counter()-start)*1000, 2), message))
        except CheckConfigurationError as exc:
            results.append((kind, target, 'ERROR', round((time.perf_counter()-start)*1000, 2), str(exc)[:300]))
        except Exception as exc:
            results.append((kind, target, 'DOWN', round((time.perf_counter()-start)*1000, 2), str(exc)[:300]))

    # TCP format: label@host:port;label@host:port
    for item in filter(None, os.getenv('TCP_CHECKS', '').split(';')):
        try:
            label, endpoint = item.split('@', 1); host, port = endpoint.rsplit(':', 1)
            label, host = label.strip(), host.strip()
            if not label or not host:
                raise CheckConfigurationError('TCP check requires a label and host')
            port = int(port)
            if not 1 <= port <= 65535:
                raise CheckConfigurationError('TCP port must be between 1 and 65535')
            def tcp(h=host, p=port):
                with socket.create_connection((h, p), timeout=TIMEOUT): return f'TCP {h}:{p} accepted connection'
            record('TCP', f'{host}:{port}', tcp)
        except Exception as exc: results.append(('TCP', item, 'ERROR', 0, str(exc)[:300]))

    for url in filter(None, os.getenv('HTTP_CHECKS', '').split(';')):
        def http(u=url):
            parsed = urlsplit(u)
            try:
                parsed.port
            except ValueError as exc:
                raise CheckConfigurationError('HTTP/HTTPS URL contains an invalid port') from exc
            if (parsed.scheme not in ('http', 'https') or not parsed.hostname
                    or parsed.username is not None or parsed.password is not None):
                raise CheckConfigurationError('Only valid HTTP/HTTPS URLs without embedded credentials are allowed')
            req = urllib.request.Request(u, method='GET', headers={'User-Agent':'FYP-Network-Monitor/1.0'})
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
                    code = response.status
            except urllib.error.HTTPError as exc: code = exc.code
            if code >= 500: raise RuntimeError(f'HTTP server returned {code}')
            return f'HTTP response {code}'
        record('HTTP', url, http)

    dns_server = os.getenv('DNS_SERVER', '').strip()
    dns_name = os.getenv('DNS_QUERY_NAME', '').strip()
    if dns_server and dns_name:
        record('DNS', f'{dns_server} -> {dns_name}', lambda: _dns_query(dns_server, dns_name))

    dhcp_server = os.getenv('DHCP_SERVER', '').strip()
    dhcp_client_ip = os.getenv('DHCP_CLIENT_IP', '').strip()
    dhcp_client_mac = os.getenv('DHCP_CLIENT_MAC', '').strip()
    if dhcp_server:
        def dhcp():
            exe = shutil.which('dhcping')
            if not exe: raise CheckConfigurationError('DHCP check configured but dhcping utility is not installed')
            try:
                ipaddress.IPv4Address(dhcp_server)
                ipaddress.IPv4Address(dhcp_client_ip)
            except ipaddress.AddressValueError:
                raise CheckConfigurationError('DHCPINFORM requires valid DHCP_SERVER and DHCP_CLIENT_IP IPv4 addresses')
            if not re.fullmatch(r'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', dhcp_client_mac):
                raise CheckConfigurationError('DHCPINFORM requires DHCP_CLIENT_MAC in six-octet MAC address format')
            # -i sends DHCPINFORM; without it dhcping defaults to DHCPREQUEST
            # and sends a DHCPRELEASE after a response.
            return _run_external([exe, '-i', '-s', dhcp_server,
                                  '-c', dhcp_client_ip, '-h', dhcp_client_mac])
        record('DHCP', dhcp_server, dhcp)

    # CPU telemetry: label@host@numeric_cpu_oid. OID is vendor-specific.
    community = os.getenv('SNMP_COMMUNITY', '')
    for item in filter(None, os.getenv('SNMP_CPU_CHECKS', '').split(';')):
        try:
            label, host, oid = item.split('@', 2)
            def snmp_cpu(h=host, o=oid):
                exe = shutil.which('snmpget')
                if not exe: raise CheckConfigurationError('Net-SNMP snmpget is not installed')
                if not community: raise CheckConfigurationError('Set SNMP_COMMUNITY in .env')
                if community.strip().lower() == 'public': raise CheckConfigurationError('Do not use the default public SNMP community')
                _validate_snmp_target(h, o)
                output = _run_snmp_command([exe, '-v2c', '-c', community, '-t', str(TIMEOUT), '-r', '0', h, o])
                match = re.search(r':\s*(\d+(?:\.\d+)?)\s*$', output)
                if not match: raise CheckConfigurationError('SNMP CPU OID did not return a numeric value')
                value = float(match.group(1))
                if not 0 <= value <= 100: raise CheckConfigurationError(f'CPU OID returned out-of-range value: {value}')
                return f'CPU_PERCENT={value}'
            record('SNMP_CPU', host, snmp_cpu)
        except Exception as exc:
            results.append(('SNMP_CPU', item, 'ERROR', 0, str(exc)[:300]))

    # Format: label@host;label@host. Uses Net-SNMP snmpget if installed.
    for item in filter(None, os.getenv('SNMP_TARGETS', '').split(';')):
        try:
            label, host = item.split('@', 1)
            def snmp(h=host):
                exe = shutil.which('snmpget')
                if not exe: raise CheckConfigurationError('SNMP configured but Net-SNMP snmpget is not installed')
                if not community: raise CheckConfigurationError('Set SNMP_COMMUNITY in .env; do not use the public community')
                if community.strip().lower() == 'public': raise CheckConfigurationError('Do not use the default public SNMP community')
                _validate_snmp_target(h, '1.3.6.1.2.1.1.1.0')
                try:
                    output = _run_snmp_command([exe, '-v2c', '-c', community, '-t', str(TIMEOUT), '-r', '0', h, '1.3.6.1.2.1.1.1.0'])
                except CheckConfigurationError:
                    raise
                except Exception as exc:
                    # Keep the checked host available even when the network
                    # query fails, so R28 can associate the DOWN result.
                    raise RuntimeError(f'SNMP_HOST={h}; {exc}')
                # Preserve the display label and expose the checked host IP
                # so the rule engine can associate this query with inventory.
                return f'SNMP_HOST={h}; {output}'
            record('SNMP', label, snmp)
        except Exception as exc: results.append(('SNMP', item, 'ERROR', 0, str(exc)[:300]))
    # Optional SNMP interface state checks.
    # Format: interface-label@host@ifOperStatus-OID;...
    for item in filter(None, os.getenv('SNMP_INTERFACE_CHECKS', '').split(';')):
        try:
            label, host, oid = item.split('@', 2)
            def interface_state(h=host, o=oid):
                value = _snmp_read_for_host(h, o, community)
                if value != int(value) or not 1 <= value <= 7:
                    raise CheckConfigurationError('SNMP interface-state OID returned an unsupported ifOperStatus value')
                return f'SNMP_HOST={h}; INTERFACE_STATE={"UP" if int(value) == 1 else "DOWN"}'
            record('SNMP_INTERFACE', label, interface_state)
        except Exception as exc:
            results.append(('SNMP_INTERFACE', item, 'ERROR', 0, str(exc)[:300]))

    # Format: endpoint-IP@switch-host@access-port-VLAN-OID;...
    for item in filter(None, os.getenv('SNMP_PORT_VLAN_CHECKS', '').split(';')):
        try:
            endpoint_ip, host, oid = item.split('@', 2)
            ipaddress.IPv4Address(endpoint_ip)
            def port_vlan(h=host, o=oid):
                value = _snmp_read_for_host(h, o, community)
                if value != int(value) or not 1 <= value <= 4094:
                    raise CheckConfigurationError('SNMP port-VLAN OID returned an invalid VLAN ID')
                return f'SNMP_HOST={h}; PORT_VLAN={int(value)}'
            record('SNMP_PORT_VLAN', endpoint_ip, port_vlan)
        except Exception as exc:
            results.append(('SNMP_PORT_VLAN', item, 'ERROR', 0, str(exc)[:300]))

    # Format: vlan-ID@switch-host@vendor-broadcast-percent-OID;...
    for item in filter(None, os.getenv('SNMP_BROADCAST_CHECKS', '').split(';')):
        try:
            vlan, host, oid = item.split('@', 2)
            vlan_id = int(vlan)
            if vlan_id not in (10, 20, 30, 40):
                raise ValueError('Broadcast telemetry VLAN must be 10, 20, 30 or 40')
            def broadcast_percent(h=host, o=oid):
                value = _snmp_read_for_host(h, o, community)
                if not 0 <= value <= 100:
                    raise CheckConfigurationError('SNMP broadcast-percentage OID must return a value from 0 to 100')
                return f'SNMP_HOST={h}; BROADCAST_PERCENT={value}'
            record('SNMP_BROADCAST', str(vlan_id), broadcast_percent)
        except Exception as exc:
            results.append(('SNMP_BROADCAST', item, 'ERROR', 0, str(exc)[:300]))

    return results

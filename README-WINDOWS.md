# FYP Network Fault Diagnosis System — Windows setup

## 1. Important scope note
The current prototype monitors 17 fixed ICMP targets across 11 logical network devices; the separate monitoring server makes 12 overall system nodes (the router and core switch each contribute four VLAN-interface targets). Each ICMP probe sends 10 echo requests per target per 120-second poll so partial packet loss can be measured; probes run concurrently to keep a one-off diagnostic bounded. The proposal-aligned R01–R25 rule predicates and separate service extensions R26–R28 are implemented in `rule_engine.py` and have synthetic code-path tests; this does not prove live detection in EVE-NG. TCP, HTTP(S), DNS and DHCP checks run only when explicitly configured in `.env`. SNMP probes are optional service checks and require Net-SNMP plus suitable read-only lab configuration. Rules requiring switch/router telemetry or client-side lease observations remain unavailable until those inputs are supplied. Do not describe every rule or service check as live-validated until it has been configured and tested in your EVE-NG lab.

## 2. Install and prepare
1. Install Python 3.10 or newer.
2. Extract this folder to a normal writable location, for example `C:\FYP\fyp_audit_project`.
3. Open PowerShell in that folder.
4. Create and activate a virtual environment:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
5. Install packages:
   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```
6. Create your environment file:
   ```powershell
   Copy-Item .env.example .env
   ```
7. Edit `.env`; replace `SECRET_KEY` with a long random value. Keep `.env` private and do not upload it to GitHub.
8. Initialize database and seed rules/devices (from the project folder):
   ```powershell
   Get-Content schema-1.sql | python -c "import sys,sqlite3; c=sqlite3.connect('network_monitor.db'); c.executescript(sys.stdin.read()); c.commit(); c.close()"
   Get-Content seed-rules.sql | python -c "import sys,sqlite3; c=sqlite3.connect('network_monitor.db'); c.executescript(sys.stdin.read()); c.commit(); c.close()"
   python insert.py
   ```
9. Start the web app in one PowerShell window:
   ```powershell
   python app.py
   ```
10. Start the monitor in a second PowerShell window:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   python monitor_db.py --once
   ```
   If the one-time check works, use `python monitor_db.py` for continuous polling.

## 3. Runtime and dashboard timing
- The background monitor polls on the server every 120 seconds by default. Set `MONITOR_POLL_INTERVAL=120` in the private server `.env` file to choose another interval (minimum 30 seconds); restart `fyp-monitor.service` after changing it.
- The authenticated `/api/settings` endpoint reports the effective server polling interval without exposing secrets.
- The dashboard Settings panel lets each browser choose a display refresh of 15, 30, 60 or 120 seconds. That preference is saved in that browser only. It refreshes displayed data; it does not start a new network scan.
- Service-check history is refreshed in the browser every 120 seconds, independently of the dashboard display refresh.
- The Flask app defaults to `HOST=0.0.0.0` and `PORT=5002` so it can be reached from another machine on the authorized lab network. Restrict access with your VM/network firewall; do not expose this prototype directly to the public internet.

## 4. Optional service checks
Configure only IPs, ports, URLs and servers that belong to your own authorized EVE-NG/lab network.
- `TCP_CHECKS=SSH@192.0.2.10:22;WebPort@192.0.2.20:8080`
- `HTTP_CHECKS=http://192.0.2.20:8080/health;https://lab.example.test/`
- `DNS_SERVER=192.0.2.53` and `DNS_QUERY_NAME=lab.example.test`
- `DHCP_SERVER=192.0.2.54`, `DHCP_CLIENT_IP=<monitor-host-IP>` and `DHCP_CLIENT_MAC=<monitor-host-MAC>` require the `dhcping` utility. The check explicitly sends DHCPINFORM (`-i`), not DHCPREQUEST, so it does not request or release a lease.
- `SNMP_TARGETS=Router@192.0.2.1` requires Net-SNMP `snmpget` and a read-only community in `SNMP_COMMUNITY`. The current application implements SNMPv2c only, so use it only in an isolated lab. SNMPv3 is not implemented; this prototype must not be treated as production-ready.

After editing `.env`, restart the monitor. Results are stored in `service_checks` and can be read through the authenticated `/api/service-checks` endpoint.

## 5. Important testing limits
- ICMP may require Windows Firewall/network device rules to permit echo requests.
- TCP and HTTP checks prove reachability/response, not full application correctness.
- DNS checks query the configured DNS server directly.
- DHCP check is unavailable unless `dhcping` is installed, the server supports DHCPINFORM, and the monitoring host IP/MAC are configured.
- SNMP check requires Net-SNMP and correctly configured read-only SNMP access.
- The dashboard should be tested in a browser after the database is initialized.
- The app is a lab prototype, not a hardened production deployment. Use HTTPS, secure cookies, a strong secret and restricted network access before any real deployment. SNMPv3 is not implemented; do not use the current SNMPv2c feature outside an isolated lab.

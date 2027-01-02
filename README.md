# Server-Installed Explainable Rule-Based Fault Diagnosis System

A Flask-based network monitoring and fault-diagnosis application for an authorized college-network lab simulated in EVE-NG. The system monitors approved devices, stores network observations, evaluates explainable rules, tracks incidents, and provides operational reports.

## Project status

- Current monitored topology in code: **11 logical network devices and 17 fixed ICMP targets**. The monitoring server is a separate system node, not one of those 17 targets; counting it gives 12 overall system nodes.
- Rule engine: proposal-aligned R01–R25 and separate service extensions R26–R28 are implemented and covered by synthetic regression tests. Synthetic tests do not replace live EVE-NG validation.
- Server polling: 120 seconds by default.
- Browser data refresh: 30 seconds by default; this is separate from server polling.
- Optional service checks: TCP, HTTP/HTTPS, DNS and DHCP. SNMP probes are optional; the current implementation uses SNMPv2c read-only queries and is limited to an isolated lab (SNMPv3 is not implemented).
- Evaluation: controlled, administrator-run test scenarios with TP, FP, TN and FN results.
- Database: SQLite. The current schema defines 12 tables: devices, rules, metrics, monitoring_logs, metrics_hourly, faults, test_scenarios, test_results, users, rule_firings, fault_history and service_checks. The original proposal's 10-table design is therefore superseded by this implemented schema; existing database files must be backed up before deployment or schema changes.

## Main features

1. **Live dashboard** — network health, device status, topology, active incidents, recent events and performance history.
2. **Device inventory** — administrator-managed add/edit/deactivate/reactivate workflows, plus safe permanent deletion for unused custom devices. Devices with monitoring, fault or evaluation history must be deactivated so the audit trail is preserved. Router and core-switch infrastructure remains protected.
3. **Explainable fault management** — human-readable fault titles, severity, evidence, probable cause, recommended action, acknowledgement and verified resolution. Device states distinguish Online, Confirming, Degraded and Offline.
4. **Service monitoring** — results for explicitly configured TCP, HTTP/HTTPS, DNS, DHCP and optional SNMP checks.
5. **Analytics and reports** — dashboard and Reports show ground-truth Precision, Recall, F1 and confusion counts when evaluation data exists; availability, packet loss and latency come from monitoring observations; PDF includes a real availability trend chart; CSV uses each device's latest poll.
6. **System evaluation** — controlled EVE-NG tests and confusion-matrix metrics.
7. **Authentication** — password hashing, role-based access, CSRF protection and session controls.

## Architecture

```text
Approved EVE-NG devices and services
          |
          | ICMP + explicitly configured service probes
          v
Background monitor (monitor_db.py)
          |
          +----> SQLite observations and hourly aggregates
          |
          v
Rule engine (proposal R01–R25 + service extensions R26–R28)
          |
          +----> Faults and lifecycle history
          |
          v
Flask application (app.py)
          |
          +----> Dashboard / Devices / Faults / Services
          +----> Analytics / Evaluation / Reports
```

The monitoring process is installed on a separate server. The web dashboard reads stored monitoring data; browser refresh does not itself perform a network scan. The system provides diagnosis and recommended actions; it does not automatically repair network devices. Manual Resolve is limited to R01 endpoint reachability and R02 shared-gateway recovery; other rules are cleared only by their own monitoring evidence.

## Requirements

- Python 3.8+ (the deployed lab server has used Python 3.8.10).
- Linux or Windows host with network reachability to the approved lab targets.
- ICMP tools available to the host (ping). On Ubuntu/Debian, install `iputils-ping` (`sudo apt-get install iputils-ping`); a missing local ping utility is reported as a monitoring configuration error, not as a network outage.
- Optional tools: dhcping for DHCPINFORM and Net-SNMP snmpget for SNMP checks.
- A private .env file. Never commit it or share its contents.

## Proposal-aligned ICMP profile

- Poll interval: 120 seconds.
- ICMP requests: 10 per target per 120-second poll, providing 10% loss resolution for R05.
- The baseline inventory contains 17 ping targets across 11 logical devices. In the current lab, the Linux monitoring host also represents Server-PC (192.168.40.11), so that target is self-ping and its very low latency is not representative of a remote server. Server-PC is planned to move to a separate small machine later; update the target only during that planned topology change. Mobile/bridged connectivity is outside the current code scope.
- Seeded R01–R25 severity metadata follows Appendix C; confirmed R01 endpoint incidents use impact tiers (one PC Minor, multiple PCs Major, server Critical), and R07 core-switch incidents are Critical at runtime. R26 onward is a separate extension set. R06 additionally requires explicit DOWN telemetry for a router e0/0.x subinterface, not gateway reachability alone.
- Ten ICMP requests per target provide 10% packet-loss resolution per poll. R05 fires when measured loss is >5% and <100% for two consecutive polls; 100% loss remains eligible for R01's three-poll outage rule, not R05. The final proposal should be updated to document this measurement profile.

## Ubuntu installation

Run commands from the project directory:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Generate a strong application secret and place it in the private .env file:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

For a new database only, initialize schema, seed rules, and insert the canonical devices:

```bash
python - <<'PY'
import sqlite3
conn = sqlite3.connect('network_monitor.db')
for filename in ('schema-1.sql', 'seed-rules.sql'):
    with open(filename, encoding='utf-8') as source:
        conn.executescript(source.read())
conn.commit()
conn.close()
PY
python insert.py
```

**Do not run the database initialization commands against an existing database without a verified backup and an explicit migration plan.** The application includes additive migrations for selected new fields, but it does not replace a full deployment backup. For the detailed stop → backup → update → verify → rollback procedure, see [Safe database and deployment changes](docs/TESTING-GUIDE.md#safe-database-and-deployment-change-procedure).

Start the web application and monitor in separate terminals during local development:

```bash
python app.py
```

```bash
python monitor_db.py --once
# After verifying the one-off scan:
python monitor_db.py
```

For the installed Ubuntu service, use the existing systemd unit and its configured virtual environment. Do not create a second competing monitor process.

## Windows installation

See [README-WINDOWS.md](README-WINDOWS.md) for PowerShell-specific installation and database initialization commands.

## Configuration

Copy .env.example to .env and configure only targets that belong to the authorized lab. Important settings:

| Setting | Purpose |
|---|---|
| SECRET_KEY | Private Flask session and CSRF signing key |
| DB_PATH | SQLite database path |
| HOST / PORT | Web server bind address and port |
| MONITOR_POLL_INTERVAL | Server-side polling interval; default 120 seconds |
| SERVICE_CHECK_TIMEOUT | Timeout for optional service probes |
| TCP_CHECKS | Explicit TCP host/port checks |
| HTTP_CHECKS | Explicit HTTP/HTTPS URL checks |
| DNS_SERVER / DNS_QUERY_NAME | DNS query target and name |
| DHCP_SERVER / DHCP_CLIENT_IP / DHCP_CLIENT_MAC | Optional DHCPINFORM server and monitoring-host identity |
| SNMP_TARGETS / SNMP_CPU_CHECKS | Optional SNMP read-only reachability and router CPU probes |
| SNMP_INTERFACE_CHECKS | Optional interface operational-state OIDs for R20 |
| SNMP_PORT_VLAN_CHECKS | Optional actual switch-port VLAN OIDs for R24 |
| SNMP_BROADCAST_CHECKS | Optional broadcast-percentage OIDs for R23; combined with measured VLAN latency |
| ARP_OBSERVATIONS_FILE | Optional JSON file refreshed by a trusted lab-side collector with network-wide IP-to-MAC observations for R16 |
| DHCP_CLIENT_OBSERVATIONS_FILE | Optional JSON file refreshed by a trusted collector with monitored client IP-to-assigned-IP observations for R18 |

Do not use placeholder IP addresses from examples as real targets. The current code supports SNMPv2c only; SNMPv3 is not implemented. Keep the SNMP feature restricted to an isolated lab and do not use it on a production network.

## Evaluation workflow

1. Sign in with an administrator account and open **Evaluation**.
2. Select a device that is currently Online and has no open or acknowledged fault.
3. Start the controlled test, then apply the selected state in EVE-NG.
4. Wait for a complete monitoring sample recorded after the test started.
5. For an Offline test, also wait for the relevant rule's persistence window and its matching fault to appear.
6. Complete the evaluation test and review the result and confusion matrix.
7. If a device has a pre-existing active fault or no fresh monitoring sample, the system rejects the test rather than recording a misleading score.

Metrics are calculated only from recorded controlled tests. If a denominator is zero or there are no completed tests, the interface reports that there is not enough test data rather than inventing a score.

- TP: a fault was expected and detected.
- FP: no fault was expected, but a fault was detected.
- TN: no fault was expected and none was detected.
- FN: a fault was expected but none was detected.

## Test commands

Run the offline automated suite from the project root:

```bash
python -m py_compile app.py monitor_db.py rule_engine.py service_checks.py devices.py
python -m unittest discover -s tests -v
```

The automated suite validates code paths and database/API behavior without requiring a live EVE-NG network. Follow [docs/TESTING-GUIDE.md](docs/TESTING-GUIDE.md) for controlled lab scenarios.

## Security and operational notes

- Keep .env, database files, logs and backups private.
- Use a strong unique SECRET_KEY.
- Restrict access to the lab network with firewall rules; do not expose the prototype directly to the public internet.
- Use HTTPS and secure cookies for any non-local deployment.
- Keep SNMP read-only. SNMPv3 is not implemented in this prototype; add secure SNMPv3 support before any production use.
- Back up the SQLite database before deployment changes.
- Keep pull request #2 in Draft until the full live EVE-NG acceptance checklist has passed.

## Known limitations

- The current code monitors 11 logical network devices through 17 fixed ICMP targets. The separate monitoring server is an additional system node and is not included in the ping-target count.
- The baseline topology starts with 11 logical devices and 17 ICMP targets. Administrators can add, edit, deactivate and reactivate supported workstation/server inventory records; router and core-switch infrastructure remains protected. The monitor and rule engine use the active inventory for endpoint polling, health totals and VLAN coverage. Changes to the physical EVE-NG topology still require matching lab-side configuration and validation.
- Some advanced rules need router/switch telemetry or client-side lease observations. They cannot be treated as live-validated until those data sources are configured. R16 accepts a validated JSON observation file from a separate trusted collector; the monitor does not collect switch MAC tables by itself. R18 can also consume validated client lease/APIPA observations from `DHCP_CLIENT_OBSERVATIONS_FILE`; DHCPINFORM alone verifies server response, not client lease assignment.
- DHCP checks depend on DHCPINFORM support and the optional dhcping utility.
- SNMP is optional and not required for normal ICMP monitoring.
- ICMP/TCP/HTTP reachability does not prove that an application is fully healthy.
- The system is an academic lab prototype, not a hardened enterprise monitoring appliance.

## Project documents

- [Architecture](docs/ARCHITECTURE.md)
- [EVE-NG testing guide](docs/TESTING-GUIDE.md)
- [Viva preparation](docs/VIVA-QA.md)

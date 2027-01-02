# System Architecture

## 1. Purpose

The application is a server-installed monitoring and explainable fault-diagnosis system for an authorized college network simulated in EVE-NG. The monitoring server is separate from the monitored network devices.

## 2. Logical components

| Component | Responsibility |
|---|---|
| EVE-NG topology | Provides the approved router, core switch, server and workstation targets |
| monitor_db.py | Runs scheduled ICMP and configured service checks |
| service_checks.py | Implements optional TCP, HTTP/HTTPS, DNS, DHCP, SNMP CPU, interface-state, switch-port VLAN and broadcast telemetry probes |
| rule_engine.py | Evaluates proposal-aligned R01–R25 and separate service extensions R26–R28; records fault transitions |
| SQLite database | Current schema has 12 tables: devices, rules, metrics, monitoring_logs, metrics_hourly, faults, test_scenarios, test_results, users, rule_firings, fault_history and service_checks |
| app.py | Provides authenticated pages, APIs, exports and report generation |
| HTML templates | Present dashboard, inventory, faults, services, reports, evaluation and settings |

## 3. Data flow

1. The background monitor reads the canonical target inventory.
2. ICMP probes collect reachability, sent/received counts, packet loss and latency.
3. Optional service probes run only for explicitly configured targets. SNMP collectors require read-only access and vendor/model-specific OIDs. The current implementation uses SNMPv2c only; SNMPv3 is not implemented, so SNMP must remain limited to an isolated lab.
4. ICMP and service observations are written to SQLite; current SNMP interface, VLAN and broadcast values are passed to the diagnosis engine.
5. The rule engine evaluates the latest observations and gateway/telemetry context.
6. Fault records are created or updated, with lifecycle events stored in fault history.
7. Flask APIs expose the stored data to authenticated browser pages.
8. The report endpoint builds PDF summaries and the CSV endpoint exports the current inventory.

## 4. Timing model

- Server monitoring poll: 120 seconds by default.
- Browser refresh: 30 seconds by default.
- These are separate schedules. Browser refresh does not trigger a ping scan.
- A workstation/server moves to Confirming after an initial failed poll and remains Confirming after the second consecutive failure; it becomes Offline only after the third consecutive failed poll. A successful poll immediately restores Online. Multi-interface router/core-switch devices show Degraded when only part of their target set is persistently unavailable and Offline only when all configured targets fail the three-poll confirmation.
- Manual diagnostic scan is a separate administrator action.

## 5. Key calculations

Network health = currently online active devices / total active devices × 100.

Availability history = successful device observations / all device observations × 100 over the selected period.

Packet loss = (packets sent − packets received) / packets sent × 100.

Average latency uses successful replies only. If there are no successful replies, latency is unavailable rather than zero.

The seeded R01–R25 rule catalogue preserves the severity metadata in proposal Appendix C. Runtime incident severity applies an impact overlay: confirmed R01 endpoint incidents are Minor for one PC, Major for multiple PCs and Critical for a server; an actual R07 core-switch outage is raised to Critical at runtime while its catalogue metadata remains Major. R06 requires an explicit DOWN observation for a router e0/0.x subinterface in addition to all VLAN gateways and monitored endpoints being unavailable; gateway reachability alone is insufficient evidence. Additional rules R26 onward are documented separately. A shared R02 gateway diagnosis is unique across device associations so a manual Resolve relabel cannot create a duplicate on the next polling cycle.

Evaluation metrics are calculated from controlled ground-truth test results:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 × Precision × Recall / (Precision + Recall)
- Accuracy = (TP + TN) / (TP + TN + FP + FN)

When a denominator is zero or no tests have been completed, the interface reports that there is not enough test data.

### Analytics history source

The dashboard graph uses minute-level aggregates from `monitoring_logs` when poll records exist in the selected range. Each logical device contributes one observation per minute; router and core-switch devices count as online only when all four configured interface targets are present and UP. Latency is weighted by successful replies, and packet loss is calculated from recorded sent/received packet totals. The fault-detail `metrics` table is intentionally excluded from normal analytics because it stores only fault-related samples and would bias the graph toward unhealthy periods. If the selected range has no detailed poll logs, the graph can fall back to retained `metrics_hourly` aggregates for legacy/history visibility. The dashboard overview latency and CSV telemetry use each device's latest recorded poll minute; incomplete router/core-switch target groups are not exported as complete device metrics. PDF availability, latency and packet loss prefer the detailed `monitoring_logs` stream whenever it exists in the requested period, and use hourly aggregates only as a compatibility fallback when no detailed logs exist. The PDF also draws a vector availability trend from up to 24 real recorded minutes. Fault-only `metrics` rows are never used as a fallback for network-wide KPIs.

## 6. Security boundaries

- Authentication is required for operational pages and APIs.
- Administrator-only actions include manual scans, fault resolution and controlled evaluation actions.
- CSRF protection is enabled for state-changing requests.
- Passwords are stored as password hashes.
- Environment variables and secrets are not returned by the settings API.
- The monitoring system should remain on a restricted lab network.

## 7. Scope and limitations

The approved baseline inventory contains 11 logical network devices and 17 ICMP targets. Each target uses 10 ICMP requests per 120-second poll. This provides 10% packet-loss resolution, allowing R05 to detect measured partial loss (>5% and <100%) for two consecutive polls. Complete loss (100%) remains governed by R01's three-poll outage rule. In the current lab, the Linux monitoring host also represents the Server-PC inventory target at 192.168.40.11; its near-zero latency is therefore a self-ping and must not be interpreted as remote-server performance. Server-PC is planned to move to a separate small machine later, at which point the target and topology documentation must be updated. Mobile/bridged connectivity is explicitly outside the current code scope. Administrators can add, edit, deactivate and reactivate workstation/server inventory records through the Device Management page. Router and core-switch infrastructure is protected because its four interface targets and proposal rule mappings are fixed. Active database inventory drives endpoint polling, health totals, VLAN coverage and partial-reachability checks. Deactivation preserves historical metrics and faults; reactivation clears stale current status until the next monitoring cycle. Optional service checks are not automatically discovered. Advanced SNMP collectors require correct vendor/model-specific OIDs, interface indexes and endpoint-to-switch-port mappings. Broadcast percentages require a device OID that returns a normalized 0–100 percentage; raw counters are not treated as percentages. Client-side DHCP lease/APIPA observations still require a client collector. SNMP is optional and is not required for normal ICMP monitoring.

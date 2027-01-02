# EVE-NG Testing and Acceptance Guide

## Before testing

1. Confirm the Ubuntu monitoring service is running and the dashboard is reachable.
2. Confirm the expected EVE-NG devices and IP addresses match the project inventory.
3. Confirm the current database has been backed up before any deployment change.
4. Record the current dashboard state and time.
5. Do not reset the database between test scenarios; evaluation results and history are evidence.

The current code contains 11 logical devices and 17 ICMP targets. Live network behavior must be validated in EVE-NG; automated synthetic tests alone are not proof of live behavior.

## One-command live acceptance report

From the deployed project directory, with the project's virtual environment activated, run:

```bash
python live_acceptance.py
```

This read-only diagnostic checks the `fyp-monitor.service` state, dashboard HTTP login page, database schema and foreign keys, canonical 11-device inventory, stored observations for all 17 ping targets, and current ICMP reachability (10 requests per target, concurrently). It prints a text report and does not modify the database, private `.env`, systemd configuration or network devices. Run `python live_acceptance.py --skip-ping` to check the server and database without sending ICMP probes.

A DOWN ping is reported as a live observation/warning, not automatically treated as a software defect; investigate it against the intended EVE-NG fault scenario. Keep the complete terminal output for review. Do not paste passwords, SNMP communities, secret keys or the contents of `.env`.

## Verified lab addressing and monitoring-server routes

The supplied router, core-switch and Ubuntu CLI outputs confirm the following addressing:

| VLAN | Network | Router gateway | Core-switch SVI | Known monitored endpoints |
|---|---|---|---|---|
| 10 — Management | 192.168.10.0/24 | 192.168.10.1 | 192.168.10.2 | 192.168.10.11, 192.168.10.12 |
| 20 — Lab | 192.168.20.0/24 | 192.168.20.1 | 192.168.20.2 | 192.168.20.12, .13, .14, .15 |
| 30 — Library | 192.168.30.0/24 | 192.168.30.1 | 192.168.30.2 | 192.168.30.11, 192.168.30.12 |
| 40 — Servers | 192.168.40.0/24 | 192.168.40.1 | 192.168.40.2 | Ubuntu monitoring server: 192.168.40.11 |

The Ubuntu monitoring server uses `ens3` with source address `192.168.40.11/24`. Route lookups confirm that VLAN 10, 20 and 30 gateway traffic leaves via `ens3` through `192.168.40.1`; the VLAN 40 gateway is directly connected through `ens3`. The separate `ens4` interface is attached to the EVE-NG NAT network and is not the selected route for these four gateway lookups.

For R03/R21, use the core-switch SVIs as infrastructure probe targets: `192.168.10.2` (cross-VLAN from the monitoring server) and `192.168.40.2` (same-VLAN reference). The supplied lab evidence confirms these SVI addresses and VLAN assignments, while live ICMP reachability still needs a controlled test. The `.env.example` shows these topology-based values; copy them into the private `.env` only after confirming both SVIs respond to ICMP. Do not treat a successful route lookup as proof that the R03/R21 diagnosis has been live-tested.


## Monitoring Logs pagination and filters

The Logs API uses 64 records per page. For an 8,726-record history, the expected page count is 137 (136 full pages plus 22 records on the final page).

1. Open Monitoring Logs and confirm the page summary reports the correct total and page count.
2. Navigate to the final page and confirm it contains the remaining records.
3. Filter by device name, date, VLAN and Online/Offline status; combine VLAN and status filters.
4. Clear filters and confirm the complete record set returns.
5. Request a page number beyond the last page and confirm the API clamps it to the final page.

Expected:
- The 8,726-record fixture reports 137 pages at 64 records per page.
- VLAN and status filters are applied by the server, including when combined.
- Invalid VLAN or status filters return a clear HTTP 400 response.
- Packet loss is displayed to one decimal place and latency to two decimal places.
- The automated acceptance test uses synthetic SQLite rows only; it does not replace live log verification.

## Test 1 — Normal operation

1. Ensure the expected lab devices are reachable.
2. Wait for a monitoring cycle.
3. Open Dashboard and Device Inventory.
4. Check online/offline counts, last checked values and network health.

Expected:
- Reachable devices show Online.
- Network health equals online devices divided by total devices × 100.
- No false active fault should be created for a stable reachable device.

## Test 2 — Device inventory management (administrator)

1. Sign in with an administrator account and open Devices.
2. Add a test workstation using an unused IPv4 address from the selected VLAN subnet.
3. Confirm the new record appears in the inventory and is included after the next server polling cycle.
4. Edit its name or IP address and confirm the saved values remain after a monitoring cycle.
5. Deactivate the test device. Confirm it is labelled Inactive and excluded from active health totals.
6. Check CSV and PDF exports: the device should be labelled Inactive, while its previous history remains available.
7. Reactivate it. Its current state should show Unknown until the next successful monitoring cycle.

Expected:
- Duplicate IPs, IPv6 addresses, wrong-VLAN subnet addresses and reserved infrastructure IPs are rejected on both create and edit operations.
- Router and core-switch management actions are protected.
- Viewer accounts cannot add, edit or deactivate devices.
- Deactivation preserves history; no database reset or manual record deletion is needed.
- After an IP/VLAN inventory edit, current status and exported latency/loss remain Unknown/blank until a fresh monitoring poll; historical records remain stored.

## Test 3 — Single workstation unavailable

1. Choose one workstation in the lab.
2. Change its simulated state using the existing EVE-NG lab procedure.
3. Wait for the configured fault-confirmation cycles.
4. Open Faults and the fault detail page.

Expected:
- After the first failed server poll, the workstation is shown as Confirming, not Offline.
- It remains Confirming after the second consecutive failed poll.
- It becomes Offline on the third consecutive failed poll, matching R01 confirmation.
- A successful poll before the third failure resets the streak and returns the workstation to Online.
- R01 is Critical, matching the locked Appendix C severity.
- The diagnosis contains the affected device and evidence.
- The fault remains open until recovery is verified.

## Test 4 — Multiple workstations in one VLAN

1. Select two workstations in the same VLAN.
2. Make both unavailable using the existing lab procedure.
3. Wait for monitoring and rule evaluation.
4. Review the fault list.

Expected:
- Both affected devices are represented.
- R01 remains Critical regardless of the number of affected workstations.
- Unrelated VLANs remain correctly represented.

## Test 5 — Gateway or VLAN connectivity issue

1. Use the existing EVE-NG topology controls to simulate the planned gateway/VLAN failure.
2. Wait for the monitor to collect enough observations.
3. Review the diagnosis, evidence and severity.

Expected:
- A gateway-level condition is identified when supported by the observations.
- R09's proposal-defined VLAN-wide failure and R13's Server Room Failure use their immediate proposal conditions; R10 and the applicable persistence-based rules require their documented consecutive polls.
- The diagnosis is not presented as an ordinary single-PC issue.
- Original R01–R25 severities must match Appendix C exactly.

## Test 6 — Server or core infrastructure issue

1. Simulate the planned server or core-switch availability change.
2. Allow the monitor to collect the required evidence; R13 uses its proposal-defined immediate condition, while other rules retain their own documented persistence thresholds.
3. Review the active fault and dashboard banner.

Expected:
- The affected infrastructure device is named.
- Severity is Critical.
- Evidence and recommended action describe the observed condition.

## Test 7 — Verified recovery and Resolve

1. Restore the affected device in EVE-NG.
2. Wait for monitoring to detect recovery.
3. Open the active fault and use Resolve with Verification if it is still open.
4. Review the resolution response and fault history.

Expected:
- The affected device is checked three times.
- Its VLAN gateway is checked once where applicable.
- A device that is still unreachable cannot be resolved.
- R01 manual resolution verifies the endpoint and its VLAN gateway; if both remain unreachable, the fault stays open and is not relabelled as R02.
- R02 manual resolution verifies all four VLAN gateways; one failed gateway keeps the shared fault open.
- Service, VLAN, telemetry, security and other rule-specific faults are resolved automatically only when their own monitoring evidence clears.
- If the applicable verification succeeds, resolution time, resolver and verification result are recorded.
- Fault Resolved and Device Recovered events are distinct and not duplicated.

## Test 8 — Service checks

Only perform this test when a service check has been deliberately configured for an authorized lab service. For DHCP, configure the server plus the monitoring host's own IPv4 address and MAC address (DHCP_SERVER, DHCP_CLIENT_IP, DHCP_CLIENT_MAC). The monitor sends DHCPINFORM rather than DHCPREQUEST.

1. Open Service Checks.
2. Review service type, configured target, parsed IP/host, port, status, response time, last checked time and diagnostic details.
3. Use Refresh Checks as an administrator when an immediate scan is required.

Expected:
- TCP rows expose the configured host and port; HTTP/HTTPS rows expose the URL host and explicit/default port.
- DNS, DHCP and SNMP rows show their configured host and conventional service port label (53/UDP, 67/UDP and 161/UDP respectively). These labels describe the service port; they do not prove that the service is enabled.
- Configured checks produce readable Online, Unavailable or Check error results.
- Unconfigured checks do not create fabricated results; the empty state explicitly explains that ICMP monitoring continues independently.
- Response times use two decimal places, and missing measurements display a dash.
- Synthetic API tests verify host/port extraction and formatting. Actual service availability still requires a live lab test.

## Test 9 — Evaluation mode

1. Open Evaluation as an administrator.
2. Select a device that is currently Online and has no open or acknowledged fault.
3. Start the controlled test, then apply the selected state in EVE-NG.
4. Wait for a complete monitoring sample recorded after the test started.
5. For an Offline test, allow the applicable rule's persistence window to elapse and wait for the matching expected-rule fault to appear.
6. Complete the test and review the outcome.
7. A pre-existing fault, unrelated rule firing, or missing post-start monitoring sample must not be counted as a valid detection.

Expected outcomes:
- TP: fault expected and detected.
- FP: no fault expected but detected.
- TN: no fault expected and none detected.
- FN: fault expected but not detected.

Repeat controlled cases to populate the confusion matrix. Precision, Recall, F1 and Accuracy should be based only on recorded tests.

## Test 10 — Reports and exports

1. Open Reports.
2. Generate a PDF for the required period.
3. Export the current device inventory to CSV.
4. Compare device status and performance values with the dashboard and history.

Expected:
- PDF contains executive summary, metrics, evaluation results, confusion matrix, devices, VLANs, configured services, fault history and a vector availability trend when detailed monitoring logs exist.
- When detailed monitoring logs exist in the selected period, PDF availability, packet loss and latency use those logs (the same source used by the dashboard graph); hourly aggregates are a compatibility fallback only when detailed logs are absent.
- CSV contains readable device names, IP addresses, types, VLANs, statuses and available telemetry.
- Missing measurements are shown as unavailable, not fabricated as zero.

## Test 11 — Authentication and permissions

1. Test login with valid and invalid credentials.
2. Test viewer and administrator accounts.
3. Confirm that protected pages redirect unauthenticated users to login.
4. Confirm that administrator-only actions are blocked for viewers.
5. Log out and verify that protected data is not accessible through browser back navigation.

Expected:
- Invalid login message remains user-friendly.
- Viewer users can inspect permitted information but cannot perform administrator actions.
- Logout ends the session.

## Test 12 — Optional network-wide ARP observations (R16)

The monitor can merge local ARP cache entries with a JSON file refreshed by a trusted, read-only collector that can observe the relevant VLANs/switches. Set `ARP_OBSERVATIONS_FILE` in the private `.env` file to an absolute path or a path relative to the project directory. The file format is an object mapping each IPv4 address to one MAC address or a list of MAC addresses:

```json
{
  "192.168.10.11": ["00:11:22:33:44:55"],
  "192.168.10.12": ["00:11:22:33:44:66", "00:11:22:33:44:77"]
}
```

Only valid IPv4/MAC entries are accepted. The collector must refresh the file with current observations; stale or incomplete files must not be treated as proof that the network is healthy. The application does not execute switch commands or discover vendor OIDs automatically.

Expected:
- One IP observed with multiple MAC addresses produces R16 evidence.
- Invalid IP/MAC entries are ignored.
- Missing or unreadable collector files do not fabricate a healthy result.
- Live R16 validation requires a working collector with coverage of the intended VLANs.

## Test 13 — Optional DHCP client lease observations (R18)

R18 can use an optional JSON file refreshed by a trusted DHCP/server-side collector. Set `DHCP_CLIENT_OBSERVATIONS_FILE` in the private `.env` file. The JSON object maps each monitored endpoint's expected IP to its currently observed assigned IPv4 address:

```json
{
  "192.168.10.11": "192.168.10.120",
  "192.168.10.12": "169.254.10.20"
}
```

An assigned address in `169.254.0.0/16` is APIPA evidence. Invalid IPv4 values are ignored. Missing or unreadable files mean lease telemetry is unavailable, not that clients are healthy. The collector must be refreshed with current client observations and must cover the monitored endpoints. DHCPINFORM checks server response only and does not prove that client leases are valid.

Expected:
- Valid client-to-assigned-IP entries are attached only to matching monitored endpoints.
- APIPA observations can contribute to R18 confirmation.
- Invalid addresses and absent collector data do not fabricate recovery.
- Live R18 validation requires a working collector with client coverage.

## Verified EVE-NG IOS image compatibility note

The supplied running-node CLI outputs identify the current lab images as:

- **Main-Router (Layer 3):** Cisco IOS Software 15.4(2)T, I86BI Linux L3 advanced enterprise image.
- **Core Switch (Layer 2):** Cisco IOS Software 15.1, I86BI_LINUXL2-IPBASEK9-M (IOL L2 image).

These image identities are now confirmed from the device outputs and replace the earlier provisional IOSv/IOSvL2 labels. This does not by itself confirm SNMP support, enabled read-only access, available MIB objects or interface indexes.

- Keep SNMP collection read-only and optional. Enable/configure SNMP on each lab node using its supported IOS feature set; restrict access to the monitoring host and use a dedicated read-only community.
- Prefer standard IF-MIB objects only after confirming each image exposes them and verifying the returned interface indexes. The collector configuration accepts numeric OIDs, so use the exact numeric OID and index confirmed on the running node.
- Do not assume that the Layer 3 and Layer 2 IOL images expose identical MIBs. CPU, VLAN membership, ARP and broadcast-related objects may differ by image/version or may not be implemented.
- Do not enter guessed Cisco enterprise OIDs. If an object is unavailable, leave that telemetry unconfigured; the application must report it as unavailable/check error and must not infer a healthy state or create a network fault from a configuration error.
- SNMP compatibility is not live-validated until read-only queries succeed on the actual EVE-NG nodes and controlled rule scenarios have been tested.

### Verify standard interface indexes first on each IOL image

For a lab node where SNMP is already enabled for the monitoring host, use read-only walks to discover the interface descriptions and operational states. Replace the placeholders with the node's private lab IP and its dedicated read-only community:

```bash
snmpwalk -v2c -c '<read-only-community>' -On <node-ip> 1.3.6.1.2.1.2.2.1.2
snmpwalk -v2c -c '<read-only-community>' -On <node-ip> 1.3.6.1.2.1.2.2.1.8
```

The first query is IF-MIB `ifDescr`; the second is IF-MIB `ifOperStatus`. Match the returned numeric suffix (ifIndex) to the interface description from the first query. Then configure the exact numeric scalar OID for that verified index, for example:

```dotenv
# Example structure only: replace NODE-IP and IFINDEX with verified values.
SNMP_INTERFACE_CHECKS=GigabitEthernet0/0@NODE-IP@1.3.6.1.2.1.2.2.1.8.IFINDEX
```

Do not copy the example literally: `NODE-IP` and `IFINDEX` are placeholders, not valid configuration values. Repeat the read-only walk on each IOSv/IOSvL2 node because interface indexes can differ. An `ifOperStatus` value of 1 means operationally UP; other valid values are not-UP states. A successful SNMP query returning a not-UP state is telemetry evidence, not an SNMP-agent outage.

These standard IF-MIB walks do not establish support for CPU, switchport VLAN membership, or broadcast percentage OIDs. Keep those checks unconfigured until the exact image exposes a documented and verified object. Do not treat a successful SNMP response to `sysDescr` as proof that every optional MIB is supported.

## Test 14 — Optional SNMP telemetry collectors

Only run these checks on devices in the authorized lab with SNMP read-only access enabled. Obtain the correct OIDs and interface indexes from the device model documentation; do not assume that vendor-specific VLAN or broadcast OIDs are interchangeable.

1. Configure a read-only SNMP community in the private .env file.
2. Configure SNMP_CPU_CHECKS for a supported numeric CPU OID (R19).
3. Configure SNMP_INTERFACE_CHECKS with IF-MIB ifOperStatus OIDs (R20).
4. Configure SNMP_PORT_VLAN_CHECKS with endpoint-IP to switch-host and actual access-port VLAN OID mappings (R24).
5. Configure SNMP_BROADCAST_CHECKS only when the selected vendor OID returns a normalized percentage from 0 to 100 (R23).
6. Run one monitoring cycle and inspect the Service Checks page and fault evidence.

Expected:
- SNMP retrieval failures or invalid OIDs appear as Check error, not as a device outage.
- Interface state, VLAN and broadcast telemetry are fed into their corresponding rule predicates.
- R23 uses the measured average successful ICMP latency for that VLAN alongside the SNMP broadcast percentage.
- Missing telemetry never counts as a healthy reading.
- Do not mark R19/R20/R23/R24 live-validated until actual device OIDs and controlled fault/recovery scenarios have been tested.

## Test 15 — Built-in read-only SNMP ARP and DHCP table collector

The repository includes `telemetry_collector.py`. It can collect network-wide ARP/MAC observations for R16 and DHCP client-to-assigned-IP observations for R18 from SNMP tables. It does not guess vendor OIDs: obtain the correct table-column OIDs from the actual router/switch/DHCP platform documentation first.

Configure the following in the private `.env` file:

- `SNMP_COMMUNITY`: a dedicated read-only community (never use the default `public`).
- `SNMP_ARP_TABLE_CHECKS`: semicolon-separated `label@host@ip-column-OID@mac-column-OID` entries. Both columns must use the same row index.
- `ARP_OBSERVATIONS_FILE`: output JSON path consumed by R16.
- `SNMP_DHCP_LEASE_CHECKS`: semicolon-separated `label@host@client-ip-column-OID@assigned-ip-column-OID` entries. Both columns must use the same row index.
- `DHCP_CLIENT_OBSERVATIONS_FILE`: output JSON path consumed by R18.
- `SNMP_COLLECTOR_TIMEOUT`: optional timeout, bounded to 0.5–15 seconds.

Install the Net-SNMP `snmpwalk` utility on the monitoring host. Once these settings are configured, the background monitor automatically refreshes the SNMP ARP/DHCP observations during each normal monitoring poll; no separate timer is required. To run a one-off diagnostic collection manually from the project directory, use:

```bash
python3 telemetry_collector.py --once
```

Run the manual command with the same OS account that can read the private `.env` file and write the configured JSON paths. The collector uses read-only SNMP GET/WALK operations only; it does not configure switches, alter interfaces, or request/release DHCP leases. Output files are atomically replaced and restricted to owner read/write permissions. Conflicting DHCP lease rows are omitted rather than guessed; missing/failed data remains unavailable and must not be interpreted as healthy. If optional SNMP collection is unavailable or fails, the core ICMP monitoring cycle continues.

Expected:
- ARP IP and MAC columns are joined by matching SNMP row index; duplicate IPs with multiple MACs are passed to R16.
- DHCP client and assigned-IP columns are joined by matching row index; APIPA assignments can be passed to R18.
- Invalid values, unmatched rows and conflicting DHCP assignments are ignored or reported as collector warnings.
- A missing Net-SNMP utility, default community, malformed configuration or missing output path produces a clear configuration error.
- Synthetic parser/collector tests run in CI; actual OID correctness and network coverage still require lab validation.

## Acceptance checklist

- [ ] Dashboard health matches current online/total device counts.
- [ ] Availability, packet loss and latency are calculated from stored observations.
- [ ] Dashboard, analytics and PDF summaries use consistent measurements.
- [ ] Original R01–R25 severity metadata matches proposal Appendix C exactly.
- [ ] Fault durations use compact readable units (for example, 45m, 16h 9m, 2d 3h).
- [ ] Resolve verifies the device and gateway before closing a fault.
- [ ] Fault lifecycle events are readable and not duplicated.
- [ ] Evaluation metrics use recorded controlled ground truth.
- [ ] Service checks are explicit and optional.
- [ ] Service Checks history refreshes every 120 seconds without starting a new network scan.
- [ ] Settings distinguish server polling from browser refresh.
- [ ] PDF and CSV contain readable values.
- [ ] Existing login, dashboard, faults, logs, scan and export features continue to work.


R05 measurement profile: each target is probed 10 times per 120-second poll. This gives 10% loss increments, so values from 10% through 90% satisfy the >5% and <100% range. R05 requires that range for two consecutive polls; a 0% or 100% poll resets its streak. A 100% outage is handled separately by R01 after three consecutive polls when its gateway prerequisite is satisfied. The proposal should be updated to specify 10 ICMP requests per target per poll.

## Automated fault severity and duration regression

The offline rule-engine suite verifies that R01 remains Critical for unreachable endpoints. Rule severities are checked against proposal Appendix C. These are synthetic rule-engine tests; they do not prove the same conditions on the live EVE-NG topology.

The Flask smoke suite verifies compact duration formatting: 45m, 16h 9m, 2d 3h 9m, seconds-only values, and invalid timestamp fallback. SQLite timestamps are interpreted as UTC.

 
## Safe device removal regression

The inventory smoke test verifies that an unused custom device can be permanently deleted, while canonical topology devices and devices with monitoring/fault/evaluation history cannot be hard-deleted. Historical devices remain available for audit and should be deactivated instead. The API returns an explicit conflict message and the UI explains why deletion is unavailable. The inventory API also returns the VLAN-derived gateway (`192.168.<VLAN>.1`); the device form displays this as a read-only value and updates it when the VLAN selection changes. The Enabled state is controlled through Deactivate/Reactivate actions, and paused devices retain their history.

## PDF availability trend regression

The offline PDF chart test inserts two minutes of synthetic per-device monitoring logs and a deliberately conflicting hourly aggregate. It expects a vector availability chart with two plotted samples and verifies that the PDF summary uses the detailed-log values (75.00% availability, 2.10 ms average latency and 25.00% packet loss), not the conflicting hourly values. This is a deterministic regression test, not live EVE-NG evidence.


## Fault severity acceptance

Seeded R01–R25 rule metadata remains proposal-aligned. Runtime incident severity applies an impact overlay to confirmed R01 endpoint outages: one unreachable PC is Minor, multiple concurrently unreachable PCs are Major, and a server or core-switch outage is Critical. R02 gateway, R06 root-uplink, R09 whole-VLAN and R13 server-room correlations remain Critical. R07 core-switch VLAN outage is raised as Critical at runtime.

Run `python tests/test_rule_engine.py` to verify seeded rule metadata and runtime incident severity. The test checks that the fault record and its Fault Detected history event retain the same effective severity. Legacy databases with an older, narrower fault-history severity constraint retain the compatibility mapping until their schema is safely migrated.


## Recent automated regression coverage

- `python tests/test_rule_engine.py`: R01 incident-impact severity tiers, Critical core-switch runtime severity, exact fault-history severity, shared R02 gateway duplicate prevention/recovery, and separate recovery lifecycle events.
- `python tests/test_dashboard_js.py`: dashboard/standalone JavaScript syntax, health-banner severity policy, and last-checked display.
- `python tests/test_app_smoke.py`: resolve verification (including gateway-still-down refusal), real PDF availability trend, and cross-surface consistency for 6/11 online synthetic devices. The consistency test expects 54.5% current health/availability, 2.35 ms successful-reply latency and 29.4% aggregate packet loss across the same 17-target poll sample in overview, graph, CSV and PDF.

These are deterministic local/CI-style synthetic tests. They do not replace EVE-NG live testing or confirm that optional services exist in the deployed lab.


## Safe database and deployment change procedure

The monitor's `init_db()` applies additive column migrations and the legacy inventory normalization; it does not reset the SQLite database. Use this controlled procedure only when preparing a deployment change (not during the current deferred live-test phase):

1. Identify the actual SQLite file from the private `.env` `DB_PATH` setting. Do not print or share the full `.env` file.
2. Stop the existing monitor service and web process before copying the database, so the backup is consistent. For the Ubuntu deployment, use the existing `fyp-monitor.service` unit.
3. Make a timestamped backup of the actual database file and verify the backup exists and is non-empty.
4. Keep the private `.env` file and database outside Git. Do not run `schema-1.sql`, `seed-rules.sql` or `insert.py` against an existing database as a reset/reinitialization step.
5. Apply the code update without merging/deploying until approved. On the next planned monitor startup, the existing additive migration logic runs as part of `init_db()`.
6. After the planned startup, verify application logs, expected device/fault/history row counts and `PRAGMA foreign_key_check;`. Confirm the existing history remains present.
7. If migration or startup fails, stop the service, restore the verified database backup and previous known-good code, then inspect logs before retrying.

Never delete or recreate the database to work around a migration error. Preserve the existing fault/evaluation history.


## Optional service target examples for this lab

The examples below are not enabled defaults. Add only the entries whose service is actually installed, listening and reachable in your EVE-NG topology, then restart the monitor during your planned configuration window:

- Server-PC HTTP: `HTTP_CHECKS=http://192.168.40.11/` (only if an HTTP server is running).
- Server-PC HTTPS: `HTTP_CHECKS=https://192.168.40.11/` (only if a TLS-enabled HTTPS server is running; HTTPS uses R26).
- Router/core-switch SSH: `TCP_CHECKS=Main-Router-SSH@192.168.10.1:22;Core-Switch-SSH@192.168.10.2:22` (only if SSH is enabled and reachable on both devices).
- DNS: keep `DNS_SERVER=` blank until you confirm the actual DNS server IP; then set `DNS_QUERY_NAME` to a hostname served by that DNS service.
- DHCP: keep `DHCP_SERVER=` blank until a real DHCP server is present. DHCPINFORM also needs the monitoring host's own lab IP and MAC in `DHCP_CLIENT_IP` and `DHCP_CLIENT_MAC`.
- SNMP: keep all SNMP settings blank until the exact EVE-NG image, supported OIDs, interface indexes and read-only community have been verified.

The private deployment `.env` is not available in this repository review, so no claim is made that any of these checks are currently enabled on your Ubuntu server.


## Current monitoring-host and Server-PC arrangement

The baseline contains 11 logical monitored devices and 17 ping targets. At present, the Linux machine running the monitor also represents the Server-PC target at 192.168.40.11. The Server-PC probe is therefore a self-ping; a very low result such as 0.016 ms is expected and is not evidence of remote host latency. The planned separate Server-PC machine is a future topology change and must be validated after the target is moved. Mobile/bridged network behavior is outside this code acceptance scope and is to be handled separately.

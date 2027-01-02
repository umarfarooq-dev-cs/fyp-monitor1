# Proposal-aligned R01-R25 plus executable service extensions R26-R28

`rule_engine.py` contains the executable conditions for the 25 locked rules R01-R25 from Appendix C of `FYP_Proposal_Final.docx`. R26-R28 are clearly separated additional service-monitoring extensions; they are not represented as proposal rules. `seed-rules.sql` now uses the proposal's rule names, thresholds, severities, causes, actions and verification wording. The rule engine records evidence in `faults`, `fault_history` and `rule_firings`.

## Inputs that are collected by the monitor now

- ICMP reachability, latency and packet loss for the fixed 17 targets.
- Gateway reachability for VLANs 10, 20, 30 and 40.
- Local ARP table observations plus a validated JSON input (`ARP_OBSERVATIONS_FILE`). The repository now includes `telemetry_collector.py`, a configurable read-only SNMP table collector that can populate this file from matched IP/MAC table columns. Vendor OIDs and target hosts still require lab configuration; configured observations are refreshed automatically during each monitoring poll.
- Explicitly configured TCP, HTTP/HTTPS and DNS checks.
- Optional read-only SNMP CPU, interface operational-state, switch-port VLAN and broadcast-percentage collectors using vendor/model-specific OIDs; fresh values are passed into R19, R20, R23 and R24.
- DHCPINFORM check when `dhcping`, `DHCP_SERVER`, `DHCP_CLIENT_IP` and `DHCP_CLIENT_MAC` are configured; the monitor uses its own explicitly configured lab identity. The new SNMP table collector can also populate `DHCP_CLIENT_OBSERVATIONS_FILE` from matched client/assigned-IP columns when supported by the DHCP platform.
- Login failure counters from the dashboard users table.
- Cross-VLAN and same-VLAN probes when `INTER_VLAN_PROBE` and `INTRA_VLAN_PROBE` are configured.

## Additional telemetry needed for complete live detection

The rule conditions are implemented, but these rules cannot be validated live without the listed network-side inputs:

- R19: router CPU percentage from a supported SNMP CPU OID/collector.
- R20: configure `SNMP_INTERFACE_CHECKS` with the relevant IF-MIB `ifOperStatus` OIDs; vendor/model support and interface index mapping still need lab verification.
- R23: configure `SNMP_BROADCAST_CHECKS` with a vendor-specific OID that returns broadcast percentage; the monitor requires complete, current same-VLAN target samples and checks that every monitored device exceeds 200 ms before the two-poll rule can fire.
- R24: configure `SNMP_PORT_VLAN_CHECKS` with the switch's actual access-port VLAN OID and endpoint-IP mapping.
- R03/R21: cross-VLAN and intra-VLAN probe targets must be configured. R03 also requires the configured VLAN gateways to be healthy before attributing a failed cross-VLAN probe to routing.
- R18: the built-in SNMP table collector supports client/assigned-IP column mappings, but the actual DHCP platform's OIDs, row-index semantics and client coverage must be configured and verified. DHCPINFORM alone does not prove client lease validity.
- R16: configure `SNMP_ARP_TABLE_CHECKS` with the relevant router/switch ARP table IP and MAC column OIDs. The background monitor refreshes the collector automatically on each poll; `telemetry_collector.py --once` is available for manual diagnostics. The built-in local ARP cache remains a fallback. Correct vendor OIDs and complete VLAN coverage still need lab verification.

Optional collector inputs are documented in `.env.example`. Empty/missing telemetry is treated as unavailable, never as a successful measurement. The system remains advise-only and does not execute network repairs.


## Proposal-alignment corrections

- R09 uses the proposal's immediate VLAN-wide failure condition; it does not wait three polls.
- R06 and R09 have priority over child R01 diagnoses: new child alerts are suppressed, and any already-open R01 child fault is closed with an explicit `Fault Suppressed` history event and a schema-compatible `not_fired` rule-firing record whose details identify the higher-priority suppression.
- R01 requires exactly 100% packet loss for three consecutive polls and a reachable same-VLAN gateway; a generic DOWN status alone is insufficient.
- R10 is Admin VLAN Isolation: only VLAN 10 is down for three consecutive polls while the other VLANs remain UP. Device-recovery timeline entries are lifecycle events, not R10 rule firings.
- R14 is restricted to end-device link-state flapping; router/switch interface flapping is handled separately by R20.
- R22 is a specific case: two failed TCP/80 connection checks while the monitored host has a successful ping with 0% packet loss. An HTTP 5xx response alone is not treated as a failed TCP connection.
- R13 uses the proposal's immediate Server Room Failure condition for the VLAN 40 gateway, core-switch SVI and Server-PC.
- R17 requires the configured DNS server IP to remain reachable by ICMP while the DNS lookup fails for two polls.
- R21 requires a reachable cross-VLAN path plus the proposal's inter-/intra-VLAN latency thresholds.
- R23 requires broadcast traffic above 50% and latency above 200 ms on every monitored device in that VLAN for two consecutive polls.

## Synthetic rule tests

Run from the project folder:

```powershell
python tests/test_rule_engine.py
python -m unittest discover -s tests -p "test_telemetry_collector.py" -v
```

The test harness creates an in-memory SQLite database and supplies synthetic telemetry for each rule. This proves each rule's code path can fire with qualifying evidence; it does not replace live EVE-NG validation.


## Additional executable service rules (not part of the original proposal)

- **R26 — HTTPS Service Down:** a configured HTTPS URL associated with a monitored device fails for two consecutive polls. A successful HTTPS check resolves the fault. A local configuration/tool error is not a network fault.
- **R27 — TCP Application Service Down:** a configured non-HTTP/non-HTTPS TCP port associated with a monitored device fails for two consecutive polls. Port 80 and 443 are excluded because R08/R22 and R26 cover those services. A successful check resolves the fault; configuration errors do not fire it.
- **R28 — SNMP Agent Unavailable:** a configured SNMP or SNMP CPU query mapped to a monitored device returns a network failure for two consecutive polls. A successful query resolves the fault; missing Net-SNMP, invalid credentials, and other configuration errors are not treated as network outages. For generic `SNMP_TARGETS`, use the monitored device IP or exact device name as the label so the result can be mapped to inventory.

R26-R28 use the same fault, history, and rule-firing lifecycle as the proposal rules. They are not dummy catalogue entries. The synthetic tests cover trigger thresholds, recovery, and ERROR exclusion. Live verification still depends on valid HTTPS/TCP/SNMP endpoints being configured in the lab.

## Rule-set boundary

The original proposal remains R01-R25. The current implementation adds only R26-R28 because those three additional service diagnoses are independently actionable and can be verified from existing configured collectors. R29-R35 have intentionally not been padded with duplicate or speculative conditions.

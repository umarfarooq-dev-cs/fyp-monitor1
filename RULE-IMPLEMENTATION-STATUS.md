# Proposal-aligned R01-R25 implementation

`rule_engine.py` contains the executable conditions for all 25 rules from Appendix C of `FYP_Proposal_Final.docx`. `seed-rules.sql` now uses the proposal's rule names, thresholds, severities, causes, actions and verification wording. The rule engine records evidence in `faults`, `fault_history` and `rule_firings`.

## Inputs that are collected by the monitor now

- ICMP reachability, latency and packet loss for the fixed 17 targets.
- Gateway reachability for VLANs 10, 20, 30 and 40.
- Local ARP table observations plus an optional validated JSON input (`ARP_OBSERVATIONS_FILE`) for trusted network-wide ARP/MAC observations from a lab-side collector. Live network-wide coverage still depends on configuring and running that collector.
- Explicitly configured TCP, HTTP/HTTPS and DNS checks.
- Optional read-only SNMP CPU, interface operational-state, switch-port VLAN and broadcast-percentage collectors using vendor/model-specific OIDs; fresh values are passed into R19, R20, R23 and R24.
- DHCPINFORM check when `dhcping`, `DHCP_SERVER`, `DHCP_CLIENT_IP` and `DHCP_CLIENT_MAC` are configured; the monitor uses its own explicitly configured lab identity.
- Login failure counters from the dashboard users table.
- Cross-VLAN and same-VLAN probes when `INTER_VLAN_PROBE` and `INTRA_VLAN_PROBE` are configured.

## Additional telemetry needed for complete live detection

The rule conditions are implemented, but these rules cannot be validated live without the listed network-side inputs:

- R19: router CPU percentage from a supported SNMP CPU OID/collector.
- R20: configure `SNMP_INTERFACE_CHECKS` with the relevant IF-MIB `ifOperStatus` OIDs; vendor/model support and interface index mapping still need lab verification.
- R23: configure `SNMP_BROADCAST_CHECKS` with a vendor-specific OID that returns broadcast percentage; the monitor requires complete, current same-VLAN target samples and checks that every monitored device exceeds 200 ms before the two-poll rule can fire.
- R24: configure `SNMP_PORT_VLAN_CHECKS` with the switch's actual access-port VLAN OID and endpoint-IP mapping.
- R03/R21: cross-VLAN and intra-VLAN probe targets must be configured. R03 also requires the configured VLAN gateways to be healthy before attributing a failed cross-VLAN probe to routing.
- R18: a real DHCP client/lease observation is stronger than a DHCPINFORM service probe; APIPA observations must be supplied by a client-side collector.
- R16: configure `ARP_OBSERVATIONS_FILE` with fresh observations collected from the relevant VLANs/switches. The built-in local ARP cache is only a fallback and cannot see every VLAN. The JSON input is validated but does not itself collect switch data.

Optional collector inputs are documented in `.env.example`. Empty/missing telemetry is treated as unavailable, never as a successful measurement. The system remains advise-only and does not execute network repairs.


## Proposal-alignment corrections

- R09 uses the proposal's immediate VLAN-wide failure condition; it does not wait three polls.
- R10 is Admin VLAN Isolation: only VLAN 10 is down for three consecutive polls while the other VLANs remain UP. Device-recovery timeline entries are lifecycle events, not R10 rule firings.
- R13 uses the proposal's immediate Server Room Failure condition for the VLAN 40 gateway, core-switch SVI and Server-PC.
- R17 requires the configured DNS server IP to remain reachable by ICMP while the DNS lookup fails for two polls.
- R21 requires a reachable cross-VLAN path plus the proposal's inter-/intra-VLAN latency thresholds.
- R23 requires broadcast traffic above 50% and latency above 200 ms on every monitored device in that VLAN for two consecutive polls.

## Synthetic rule tests

Run from the project folder:

```powershell
python tests/test_rule_engine.py
```

The test harness creates an in-memory SQLite database and supplies synthetic telemetry for each rule. This proves each rule's code path can fire with qualifying evidence; it does not replace live EVE-NG validation.

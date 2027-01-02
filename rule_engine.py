"""Proposal-aligned R01-R25 explainable rule engine.

Rules only fire when required telemetry is present. Missing SNMP/switch/DHCP data is
reported as unavailable by the caller and is never interpreted as a healthy result.
"""
from collections import defaultdict
from datetime import datetime, timedelta
import ipaddress
import re
from urllib.parse import urlsplit
from devices import DEVICES

EXPECTED_VLAN_TARGETS = {10: 4, 20: 6, 30: 4, 40: 3}

RULES = {
'R01':('Device Unreachable','Critical','Connectivity','Power or uplink failure','Check device power and cabling.','Ping the target again.'),
'R02':('VLAN Gateway Down','Critical','Connectivity','Router sub-interface down','Check the router sub-interface status.','Run show ip interface brief.'),
'R03':('Inter-VLAN Routing Fail','Major','Routing','Inter-VLAN routing disabled','Verify inter-VLAN routing configuration.','Ping across VLANs from the router.'),
'R04':('High Latency Detected','Warning','Performance','Network congestion','Inspect link utilisation and traffic.','Run continuous ping.'),
'R05':('Packet Loss Alert','Warning','Performance','Link errors or poor link quality','Check interface errors and duplex.','Run a multi-packet ping.'),
'R06':('Uplink Correlation','Critical','Correlation','Root uplink failure','Investigate the router uplink; suppress child alerts.','Check primary interface status.'),
'R07':('Core Switch VLAN Down','Major','Switching','Switch VLAN interface down','Check the affected core-switch VLAN interface.','Ping the local switch interface.'),
'R08':('HTTP Service Down','Major','Service','Web service stopped','Check the web service and port 80.','Run curl against the service.'),
'R09':('VLAN-Wide Failure','Critical','Correlation','VLAN broadcast-domain issue','Investigate VLAN configuration and gateway.','Check all hosts in the VLAN.'),
'R10':('Admin VLAN Isolation','Minor','Isolation','VLAN 10 trunk or allowed-VLAN misconfiguration','Inspect the trunk and allowed VLAN list for VLAN 10.','Confirm VLAN 10 targets recover while other VLANs remain reachable.'),
'R11':('Lab VLAN Failure','Major','VLAN status','Lab network segment cut','Check Lab switch and VLAN 20 segment.','Ping the Lab gateway.'),
'R12':('Library VLAN Failure','Major','VLAN status','Library network segment cut','Check Library switch and VLAN 30 segment.','Ping the Library gateway.'),
'R13':('Server Room Failure','Critical','VLAN status','Critical server-room infrastructure down','Inspect server-room power and network.','Check the core routing table.'),
'R14':('Link Flapping','Warning','Stability','Unstable physical link or bad cable','Inspect and replace suspect cabling.','Observe interface state over five polls.'),
'R15':('Partial Reachability','Major','Routing','Asymmetric or incomplete routing','Analyse routing paths between VLANs.','Run traceroute from endpoints.'),
'R16':('Duplicate IP','Critical','Addressing','Two devices configured with the same IP','Inspect ARP and switch MAC tables; correct the duplicate.','Confirm one MAC per IP in ARP.'),
'R17':('DNS Failure','Major','Service','DNS server down or incorrect client DNS setting','Check DNS server and client DNS configuration.','Run nslookup for the configured hostname.'),
'R18':('DHCP Failure','Major','Service','DHCP unavailable or address pool exhausted','Check DHCP service and free address pool.','Renew a test client lease.'),
'R19':('High CPU on Router','Warning','Performance','Excessive traffic or routing loop','Inspect router processes and traffic.','Confirm CPU remains below 80%.'),
'R20':('Router Interface Flapping','Warning','Stability','Loose cable or faulty router/switch interface','Inspect interface, cable and port.','Confirm interface stays UP for five polls.'),
'R21':('Inter-VLAN Slow','Warning','Performance','Router overload or inter-VLAN routing bottleneck','Inspect router CPU and routing.','Confirm cross-VLAN latency returns to normal.'),
'R22':('Service Down but Ping UP','Major','Service','Web service stopped while host remains reachable','Check web service and port 80.','Confirm HTTP service opens with curl/browser.'),
'R23':('Broadcast Storm','Critical','Performance','Switching loop or faulty NIC flooding','Investigate loop/trunk and isolate faulty port.','Confirm broadcast rate and latency return to normal.'),
'R24':('Wrong VLAN Assignment','Major','Configuration','Switch port assigned to the wrong VLAN','Correct the switch-port VLAN assignment.','Compare port VLAN and client subnet.'),
'R25':('Repeated Login Failure','Warning','Security','Repeated invalid login attempts','Review authentication logs and temporarily lock the account.','Confirm only valid logins succeed.'),
'R26':('HTTPS Service Down','Major','Service','Secure web service stopped or unavailable','Check the HTTPS service and TLS listener on port 443.','Verify the configured HTTPS URL responds successfully.'),
'R27':('TCP Application Service Down','Major','Service','A configured non-HTTP TCP application service is unavailable','Check the configured application service and listening port.','Verify the configured TCP port accepts a connection.'),
'R28':('SNMP Agent Unavailable','Warning','Service','Configured device SNMP agent or read-only query is unavailable','Check SNMP agent state, access controls and read-only credentials.','Verify the configured SNMP query returns a valid response.'),

}


def _record(conn, rule_id, device_id, evidence, state, severity=None):
    cur=conn.cursor()
    # R02 is a shared gateway diagnosis. A verified Resolve may relabel an
    # endpoint fault as R02 while retaining its original device association.
    # Search by rule identity so the next monitor poll cannot create a duplicate.
    if rule_id == 'R02':
        cur.execute("SELECT fault_id FROM faults WHERE rule_id=? AND status IN ('open','acknowledged')",(rule_id,))
    else:
        cur.execute("SELECT fault_id FROM faults WHERE device_id=? AND rule_id=? AND status IN ('open','acknowledged')",(device_id,rule_id))
    if cur.fetchone():
        return False
    name, default_sev, category, cause, action, verify=RULES[rule_id]
    sev=severity or default_sev
    # Preserve exact severity in current schemas. Older deployed databases may
    # have a narrower CHECK constraint, so retain a compatibility fallback only
    # when their actual table definition does not support Major/Minor.
    history_schema = cur.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='fault_history'"
    ).fetchone()
    history_sql = (history_schema[0] or '') if history_schema else ''
    supports_tiered_severity = "'Major'" in history_sql and "'Minor'" in history_sql
    db_sev = sev if supports_tiered_severity else (
        sev if sev in ('Critical','Warning','Info') else
        ('Critical' if sev == 'Major' else 'Warning')
    )
    cur.execute("INSERT INTO faults(device_id,rule_id,severity,status,evidence) VALUES (?,?,?,'open',?)",
                (device_id,rule_id,sev,evidence))
    cur.execute('INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?,?,?,?)',
                (device_id,db_sev,f'[{rule_id}] {name}: {evidence}. Cause: {cause}. Action: {action}. Verify: {verify}','Fault Detected'))
    cur.execute('INSERT INTO rule_firings(rule_id,device_id,result,details) VALUES (?,?,?,?)',(rule_id,device_id,'fired',evidence))
    return True


def _resolve(conn, rule_id, device_id, evidence='Condition returned to normal'):
    cur=conn.cursor()
    # R02 is a shared gateway diagnosis and may retain an affected endpoint's
    # device_id after verified Resolve. Resolve it by rule identity.
    if rule_id == 'R02':
        existing = cur.execute(
            "SELECT device_id FROM faults WHERE rule_id=? AND status IN ('open','acknowledged') ORDER BY detected_at LIMIT 1",
            (rule_id,)
        ).fetchone()
        history_device_id = int(existing[0]) if existing else device_id
        cur.execute("UPDATE faults SET status='resolved',resolved_at=CURRENT_TIMESTAMP WHERE rule_id=? AND status IN ('open','acknowledged')",(rule_id,))
    else:
        history_device_id = device_id
        cur.execute("UPDATE faults SET status='resolved',resolved_at=CURRENT_TIMESTAMP WHERE device_id=? AND rule_id=? AND status IN ('open','acknowledged')",(device_id,rule_id))
    if cur.rowcount:
        cur.execute('INSERT INTO rule_firings(rule_id,device_id,result,details) VALUES (?,?,?,?)',(rule_id,history_device_id,'not_fired',evidence))
        cur.execute("INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?, 'Info', ?, 'Fault Resolved')",
                    (history_device_id, f'Fault {rule_id} resolved - {evidence}'))
        if rule_id == 'R01':
            cur.execute("""INSERT INTO fault_history(device_id,severity,message,event_type)
                           VALUES (?, 'Info', ?, 'Device Recovered')""",
                        (history_device_id, f'Device recovered after R01: {evidence}'))
        else:
            cur.execute("""INSERT INTO fault_history(device_id,severity,message,event_type)
                           VALUES (?, 'Info', ?, 'Condition Recovered')""",
                        (history_device_id, f'Condition for {rule_id} returned to normal: {evidence}'))

def _suppress(conn, rule_id, device_id, evidence):
    """Close a lower-priority diagnosis when a confirmed parent correlation supersedes it."""
    cur=conn.cursor()
    cur.execute(
        "UPDATE faults SET status='resolved',resolved_at=CURRENT_TIMESTAMP "
        "WHERE device_id=? AND rule_id=? AND status IN ('open','acknowledged')",
        (device_id,rule_id)
    )
    if cur.rowcount:
        cur.execute(
            'INSERT INTO rule_firings(rule_id,device_id,result,details) VALUES (?,?,?,?)',
            (rule_id,device_id,'not_fired','Suppressed by higher-priority correlation: '+evidence)
        )
        cur.execute(
            "INSERT INTO fault_history(device_id,severity,message,event_type) VALUES (?, 'Info', ?, 'Fault Suppressed')",
            (device_id,f'[{rule_id}] suppressed by higher-priority correlation: {evidence}')
        )


def evaluate_rules(conn, samples, gateways, state, service_results=(), arp_map=None,
                   cross_vlan=None, interface_states=None, switch_port_vlans=None,
                   broadcast=None, login_failures=None):
    """Evaluate every proposal rule. `samples` is a list of current target observations.

    Optional advanced telemetry formats:
      cross_vlan: {'inter_latency': ms, 'intra_latency': ms, 'reachable': bool}
      interface_states: {'router-or-switch-interface': 'UP'|'DOWN'}
      switch_port_vlans: {device_ip: configured_vlan}
      broadcast: {vlan: {'percent': float, 'latency_ms': float}}
      login_failures: iterable of (user_id, username, fail_count_10m)
    """
    cur=conn.cursor(); by_vlan=defaultdict(list); by_ip=defaultdict(list); by_device=defaultdict(list)
    # Drop per-target confirmation history for inventory targets that are no
    # longer active. A later reactivation must begin a fresh fault streak.
    active_target_ips={str(sample['ip']) for sample in samples}
    for key in list(state):
        if key.startswith('target:') and key[7:] not in active_target_ips:
            state.pop(key,None)
    # Pre-compute the proposal's higher-priority correlation conditions before
    # evaluating R01. R06 and R09 suppress child unreachable alerts.
    canonical_interfaces={device.name:device.interfaces for device in DEVICES}
    active_inventory=cur.execute(
        "SELECT device_name,device_type,vlan_id FROM devices WHERE COALESCE(is_active,1)=1"
    ).fetchall()
    expected_vlan_counts=defaultdict(int)
    for inventory_row in active_inventory:
        device_name,device_type,device_vlan=inventory_row
        interfaces=canonical_interfaces.get(device_name,[]) if device_type in ('router','core_switch') else []
        if interfaces:
            for interface in interfaces:
                expected_vlan_counts[int(interface.vlan)]+=1
        else:
            expected_vlan_counts[int(device_vlan)]+=1
    preliminary_vlan_samples=defaultdict(list)
    for sample in samples:
        preliminary_vlan_samples[int(sample['vlan'])].append(sample)
    vlan_wide_down={
        vlan for vlan, targets in preliminary_vlan_samples.items()
        if expected_vlan_counts.get(vlan,0)>0
        and len({target['ip'] for target in targets})==expected_vlan_counts[vlan]
        and all(not target['up'] for target in targets)
    }
    preliminary_endpoint_samples=[
        sample for sample in samples
        if sample['device_type'] not in ('router','core_switch')
    ]
    expected_endpoint_count=cur.execute(
        "SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND device_type NOT IN ('router','core_switch')"
    ).fetchone()[0]
    endpoint_coverage=int(expected_endpoint_count or 0)>0 and len(
        {sample['ip'] for sample in preliminary_endpoint_samples}
    )==int(expected_endpoint_count or 0)
    gateway_data_complete=all(str(vlan) in gateways for vlan in (10,20,30,40))
    # R06 requires direct evidence that at least one router VLAN subinterface
    # is DOWN. Gateway reachability alone cannot prove an interface-state fault.
    router_subinterfaces={
        str(name): str(status).upper()
        for name,status in (interface_states or {}).items()
        if re.fullmatch(r'(?:e|ethernet)0/0\.\d+', str(name).strip(), re.IGNORECASE)
    }
    router_uplink_down=any(status == 'DOWN' for status in router_subinterfaces.values())
    root_uplink_down=(
        gateway_data_complete
        and router_uplink_down
        and all(not gateways.get(str(vlan),False) for vlan in (10,20,30,40))
        and endpoint_coverage
        and all(not sample['up'] for sample in preliminary_endpoint_samples)
    )
    for s in samples:
        by_vlan[int(s['vlan'])].append(s); by_ip[s['ip']].append(s); by_device[int(s['device_id'])].append(s)
        key=f"target:{s['ip']}"; prev=state.setdefault(key,{'last':None,'flaps':0,'down_streak':0,'latency_streak':0,'loss_streak':0})
        old=prev.get('last'); prev['history']=(prev.get('history',[])+[s['status']])[-5:]
        prev['flaps']=sum(a!=b for a,b in zip(prev['history'],prev['history'][1:]))
        full_loss = not s['up'] and float(s.get('loss') or 0) >= 100
        prev['down_streak']=prev.get('down_streak',0)+1 if full_loss and s.get('gateway_up') else 0
        prev['latency_streak']=prev.get('latency_streak',0)+1 if s.get('latency') is not None and s['latency']>200 else 0
        prev['loss_streak']=prev.get('loss_streak',0)+1 if 5 < (s.get('loss') or 0) < 100 else 0
        prev['last']=s['status']
        if (not s['up'] and float(s.get('loss') or 0) >= 100
                and s.get('gateway_up') and prev['down_streak']>=3
                and s['device_type'] not in ('router', 'core_switch')
                and not root_uplink_down and int(s['vlan']) not in vlan_wide_down):
            # Incident severity is based on the affected asset and concurrent
            # confirmed endpoint outages. Infrastructure/server faults remain
            # Critical; one PC is Minor; multiple PCs are Major.
            if s['device_type'] in ('router', 'core_switch', 'server'):
                incident_severity = 'Critical'
            else:
                down_pc_count = sum(
                    1 for target in samples
                    if target['device_type'] == 'pc'
                    and not target['up']
                    and float(target.get('loss') or 0) >= 100
                    and target.get('gateway_up')
                    and int(target['vlan']) not in vlan_wide_down
                )
                incident_severity = 'Major' if down_pc_count > 1 else 'Minor'
            _record(conn,'R01',s['device_id'],
                    f"{s['ip']} down for {prev['down_streak']} polls while gateway is UP",
                    state, severity=incident_severity)
        if prev['latency_streak']>=3: _record(conn,'R04',s['device_id'],f"Latency {s['latency']} ms > 200 ms for 3 polls",state)
        if prev['loss_streak']>=2: _record(conn,'R05',s['device_id'],f"Packet loss {s['loss']}% for 2 polls",state)
        if (s['device_type'] not in ('router','core_switch')
                and len(prev['history'])==5 and prev['flaps']>3):
            _record(conn,'R14',s['device_id'],f"{s['ip']} changed UP/DOWN more than 3 times in 5 polls",state)
    # Resolve device-unreachable faults only after every configured target for
    # that device is present and UP (important for four-interface core switches).
    # Resolve performance/stability faults only from complete, measured healthy samples.
    for device_id, device_samples in by_device.items():
        expected_count=4 if device_samples[0]['device_type'] in ('router','core_switch') else 1
        complete=len({x['ip'] for x in device_samples})==expected_count
        if complete and all(x['up'] for x in device_samples):
            _resolve(conn,'R01',device_id)
        if complete and all(x.get('latency') is not None and x['latency'] <= 200 for x in device_samples):
            _resolve(conn,'R04',device_id)
        if complete and all(x.get('loss') is not None and x['loss'] <= 5 for x in device_samples):
            _resolve(conn,'R05',device_id)
        histories=[state.get('target:'+x['ip'],{}) for x in device_samples]
        if complete and histories and all(len(p.get('history',[]))==5 and p.get('flaps',0)<=3 for p in histories):
            _resolve(conn,'R14',device_id)
    # Gateway, VLAN and routing rules use the complete active-inventory
    # target counts computed above for conflict suppression and coverage checks.
    for vlan, up in gateways.items():
        vlan=int(vlan); targets=by_vlan.get(vlan,[])
        complete_vlan=expected_vlan_counts.get(vlan,0)>0 and len({x['ip'] for x in targets})==expected_vlan_counts.get(vlan,0)
        key=f'gateway:{vlan}'; p=state.setdefault(key,{'down':0}); p['down']=p.get('down',0)+1 if not up else 0
        if complete_vlan and all(not x['up'] for x in targets):
            if vlan==20:
                p=state.setdefault('R11',{'count':0}); p['count']+=1
                if p['count']>=3: _record(conn,'R11',targets[0]['device_id'],'All configured Lab VLAN 20 targets are down for 3 polls',state)
            if vlan==30:
                p=state.setdefault('R12',{'count':0}); p['count']+=1
                if p['count']>=3: _record(conn,'R12',targets[0]['device_id'],'All configured Library VLAN 30 targets are down for 3 polls',state)
            if vlan==40:
                server_rows=cur.execute(
                    "SELECT device_id,ip_address FROM devices WHERE device_type='server' AND vlan_id=40 AND COALESCE(is_active,1)=1"
                ).fetchall()
                required={'192.168.40.1','192.168.40.2'} | {row[1] for row in server_rows}
                observed={x['ip']:x for x in targets}
                server_room_down = bool(server_rows and required.issubset(observed)
                                        and all(not observed[ip]['up'] for ip in required))
                p=state.setdefault('R13',{'count':0})
                p['count']=1 if server_room_down else 0
                if server_room_down:
                    _record(conn,'R13',server_rows[0][0],
                            'Server-room gateway, core-switch interface and configured server targets are down (immediate)',state)
            # Proposal R09 is immediate: all monitored targets in a VLAN are down.
            for device_id in {target['device_id'] for target in targets}:
                _suppress(conn,'R01',device_id,f'R09 VLAN-wide failure: all monitored VLAN {vlan} targets are down')
            p=state.setdefault(f'R09:{vlan}',{'count':0})
            p['count']=1
            _record(conn,'R09',targets[0]['device_id'],
                    f'All {len(targets)} configured ping targets in VLAN {vlan} are down (immediate)',state)
        else:
            state.setdefault(f'R09:{vlan}',{'count':0})['count']=0
            all_targets_up=complete_vlan and all(x['up'] for x in targets)
            if vlan==20:
                state.setdefault('R11',{'count':0})['count']=0
                if all_targets_up: _resolve(conn,'R11',targets[0]['device_id'])
            if vlan==30:
                state.setdefault('R12',{'count':0})['count']=0
                if all_targets_up: _resolve(conn,'R12',targets[0]['device_id'])
            if all_targets_up:
                _resolve(conn,'R09',targets[0]['device_id'])
            if vlan==40:
                server_rows=cur.execute(
                    "SELECT device_id,ip_address FROM devices WHERE device_type='server' AND vlan_id=40 AND COALESCE(is_active,1)=1"
                ).fetchall()
                required={'192.168.40.1','192.168.40.2'} | {row[1] for row in server_rows}
                observed={x['ip']:x for x in targets}
                server_room_up = bool(server_rows and required.issubset(observed)
                                      and all(observed[ip]['up'] for ip in required))
                state.setdefault('R13',{'count':0})['count']=0
                if server_room_up:
                    _resolve(conn,'R13',server_rows[0][0])
    # R02 represents the shared router device. Resolve it only when every
    # VLAN gateway has recovered; a healthy VLAN must not clear another VLAN's
    # still-active gateway fault.
    down_vlans = [
        str(vlan) for vlan, up in gateways.items()
        if not up and state.get(f'gateway:{vlan}', {}).get('down', 0) >= 3
    ]
    if down_vlans:
        _record(conn, 'R02', 1,
                'VLAN gateway(s) unreachable for 3 polls: ' + ', '.join(sorted(down_vlans)),
                state)
    elif all(str(v) in gateways and gateways[str(v)] is True for v in (10,20,30,40)):
        _resolve(conn, 'R02', 1)
    gateways_healthy=all(str(v) in gateways and gateways[str(v)] is True for v in (10,20,30,40))
    if cross_vlan and gateways_healthy:
        if cross_vlan.get('reachable') is False:
            p=state.setdefault('R03',{'count':0}); p['count']+=1
            if p['count']>=3: _record(conn,'R03',1,'All VLAN gateways are UP but cross-VLAN probe fails for 3 polls',state)
        elif cross_vlan.get('reachable') is True:
            state.setdefault('R03',{})['count']=0
            _resolve(conn,'R03',1)
        else:
            state.setdefault('R03',{})['count']=0
        if cross_vlan.get('reachable') is True and cross_vlan.get('inter_latency') is not None and cross_vlan.get('intra_latency') is not None:
            if cross_vlan['inter_latency']>200 and cross_vlan['intra_latency']<20:
                p=state.setdefault('R21',{'count':0}); p['count']+=1
                if p['count']>=3: _record(conn,'R21',1,f"Inter-VLAN {cross_vlan['inter_latency']} ms; intra-VLAN {cross_vlan['intra_latency']} ms",state)
            else:
                state.setdefault('R21',{})['count']=0
                _resolve(conn,'R21',1)
        else:
            # R21 requires a reachable cross-VLAN path and both measured latencies.
            state.setdefault('R21',{})['count']=0
    else:
        # Missing/failed gateways cannot prove an inter-VLAN routing fault.
        state.setdefault('R03',{})['count']=0
        state.setdefault('R21',{})['count']=0
    # R06 root uplink: router interfaces and all VLAN endpoints unavailable.
    gateway_data_complete=all(str(v) in gateways for v in (10,20,30,40))
    endpoint_samples=[x for x in samples if x['device_type'] not in ('router','core_switch')]
    router_down=(gateway_data_complete and router_uplink_down
                 and all(not gateways.get(str(v),False) for v in (10,20,30,40)))
    expected_endpoint_count=cur.execute("SELECT COUNT(*) FROM devices WHERE COALESCE(is_active,1)=1 AND device_type NOT IN ('router','core_switch')").fetchone()[0]
    endpoint_coverage=int(expected_endpoint_count or 0)>0 and len({x['ip'] for x in endpoint_samples})==int(expected_endpoint_count or 0)
    endpoints_down=endpoint_coverage and all(not x['up'] for x in endpoint_samples)
    if router_down and endpoints_down:
        for device_id in {sample['device_id'] for sample in endpoint_samples}:
            _suppress(conn,'R01',device_id,'R06 root uplink correlation: router subinterface DOWN, all VLAN gateways and endpoints down')
        _record(conn,'R06',1,'Router e0/0.x subinterface DOWN; all VLAN gateways and monitored endpoints are down',state)
    elif (gateway_data_complete and endpoint_coverage and router_subinterfaces
          and all(status == 'UP' for status in router_subinterfaces.values())
          and all(gateways.get(str(v)) is True for v in (10,20,30,40))
          and all(x['up'] for x in endpoint_samples)):
        _resolve(conn,'R06',1)
    # R07 core-switch fault is shared across VLAN interfaces; do not clear it
    # until every monitored core-switch interface target has recovered.
    core_targets=[x for x in samples if x['device_type']=='core_switch' and x['ip'].endswith('.2')]
    for s in core_targets:
        if not s['up'] and gateways.get(str(s['vlan']),False):
            p=state.setdefault('R07:'+str(s['vlan']),{'count':0}); p['count']+=1
            if p['count']>=3: _record(conn,'R07',2,f"Core-switch {s['ip']} down while VLAN gateway is UP",state,severity='Critical')
        elif s['up']:
            state.setdefault('R07:'+str(s['vlan']),{'count':0})['count']=0
    # R08/R22 service checks tied to each reachable endpoint by target string/IP.
    for s in samples:
        key='R08:'+str(s['ip'])
        if not s['up']:
            # A host outage interrupts both consecutive service-failure streaks.
            state.setdefault(key,{'count':0})['count']=0
            state.setdefault('R22:'+str(s['ip']),{'count':0})['count']=0
            continue
        def matches_web_target(check_type, target):
            try:
                if check_type == 'TCP':
                    host, port = target.rsplit(':', 1)
                    return host.strip('[]').lower() == str(s['ip']).lower() and int(port) == 80
                if check_type == 'HTTP':
                    parsed = urlsplit(target)
                    host = parsed.hostname
                    return bool(parsed.scheme == 'http' and host and
                                host.lower() in {str(s['ip']).lower(), str(s['name']).lower()})
            except (ValueError, TypeError):
                return False
            return False
        # Only failed HTTP checks or TCP/80 failures count. A failed SSH/other
        # TCP port or a malformed configuration must not create an HTTP fault.
        matching_web_checks=[(typ,t,st) for typ,t,st,*_ in service_results
                             if typ in ('HTTP','TCP') and matches_web_target(typ,t)]
        http_down=any(st == 'DOWN' for _,_,st in matching_web_checks)
        web_check_inconclusive=any(st not in ('UP','DOWN') for _,_,st in matching_web_checks)
        tcp80_checks=[(typ,target,status) for typ,target,status in matching_web_checks
                      if typ=='TCP' and target.rsplit(':',1)[-1].strip()== '80']
        tcp80_down=any(status=='DOWN' for _,_,status in tcp80_checks)
        if web_check_inconclusive:
            state.setdefault(key,{'count':0})['count']=0
        elif http_down:
            p=state.setdefault(key,{'count':0}); p['count']+=1
            if p['count']>=2:
                _record(conn,'R08',s['device_id'],f"Configured HTTP/TCP port 80 check failed for reachable host {s['ip']}",state)
        elif matching_web_checks and all(st == 'UP' for _,_,st in matching_web_checks):
            state.setdefault(key,{'count':0})['count']=0
            _resolve(conn,'R08',s['device_id'])
        else:
            # ERROR or missing check data cannot be counted as a consecutive failure.
            state.setdefault(key,{'count':0})['count']=0
        # R22 is the specific TCP/80 case: ICMP must be fully healthy (0% loss).
        r22_key='R22:'+str(s['ip'])
        if any(status not in ('UP','DOWN') for _,_,status in tcp80_checks):
            state.setdefault(r22_key,{'count':0})['count']=0
        elif tcp80_down and float(s.get('loss') or 0)==0:
            p=state.setdefault(r22_key,{'count':0}); p['count']+=1
            if p['count']>=2:
                _record(conn,'R22',s['device_id'],f"ICMP succeeds with 0% loss for {s['ip']} but TCP port 80 connection fails",state)
        elif tcp80_checks and all(status=='UP' for _,_,status in tcp80_checks) and float(s.get('loss') or 0)==0:
            state.setdefault(r22_key,{'count':0})['count']=0
            _resolve(conn,'R22',s['device_id'])
        else:
            state.setdefault(r22_key,{'count':0})['count']=0
    core_vlan_coverage={int(x['vlan']) for x in core_targets}
    if len(core_targets)==4 and core_vlan_coverage=={10,20,30,40} and all(x['up'] for x in core_targets):
        _resolve(conn,'R07',2)
    # R15 partial VLAN reachability after three polls
    observed_vlans={int(v) for v in by_vlan}
    complete_topology=observed_vlans==set(expected_vlan_counts) and all(
        len({x['ip'] for x in by_vlan[v]})==expected_vlan_counts[v] for v in expected_vlan_counts)
    vlan_up=[any(x['up'] for x in by_vlan[v]) for v in sorted(by_vlan)] if complete_topology else []
    p=state.setdefault('R15_partial',{'count':0}); mixed=bool(vlan_up and any(vlan_up) and not all(vlan_up)); p['count']=p['count']+1 if mixed else 0
    if p['count']>=3: _record(conn,'R15',1,'Some VLANs are reachable while other VLANs are unreachable',state)
    elif complete_topology and vlan_up and all(vlan_up): _resolve(conn,'R15',1)
    # Proposal R10: only VLAN 10 is isolated while every other configured VLAN remains UP.
    admin_isolated = bool(complete_topology and by_vlan.get(10)
        and all(not x['up'] for x in by_vlan[10])
        and all(all(x['up'] for x in by_vlan[v]) for v in expected_vlan_counts if v != 10))
    p=state.setdefault('R10_admin_isolation',{'count':0})
    p['count']=p.get('count',0)+1 if admin_isolated else 0
    if p['count']>=3:
        _record(conn,'R10',1,'Only Administration VLAN 10 is unreachable for 3 consecutive polls; other VLANs remain UP',state)
    elif complete_topology and all(x['up'] for vlan in by_vlan.values() for x in vlan):
        _resolve(conn,'R10',1)
    # R16: retain a short MAC history because a host ARP cache usually shows
    # only one current MAC per IP; a duplicate may appear as an alternating entry.
    arp_observations=arp_map or {}
    # An absent ARP observation is a telemetry gap, not a consecutive poll.
    known_arp_ips={key[4:] for key in state if key.startswith('R16:')}
    for missing_ip in known_arp_ips - set(arp_observations):
        state.setdefault('R16:'+missing_ip,{'history':[]})['history']=[]
    duplicate_ips=[]
    for ip, macs in arp_observations.items():
        observed = sorted({str(mac).lower() for mac in macs if mac})
        p = state.setdefault('R16:'+ip, {'history': []})
        p['history'] = (p.get('history', []) + [observed])[-2:]
        all_macs = sorted({mac for poll in p['history'] for mac in poll})
        if len(all_macs) > 1:
            duplicate_ips.append(ip)
            _record(conn, 'R16', 1, f'Duplicate IP {ip} observed with MACs {all_macs} in one or two consecutive polls', state)
    known_arp_ips={key[4:] for key in state if key.startswith('R16:')}
    if arp_observations and known_arp_ips.issubset(arp_observations) and not duplicate_ips:
        _resolve(conn,'R16',1)
    # R17 DNS failure: resolve only when DNS checks are configured and all report UP.
    dns_checks=[x for x in service_results if x[0]=='DNS']
    def dns_server_reachable(target):
        server_ip=str(target).split('->',1)[0].strip()
        return any(s['ip']==server_ip and s['up'] for s in samples)
    for typ,target,status,*_ in dns_checks:
        reachable=dns_server_reachable(target)
        p=state.setdefault('R17:'+target,{'count':0})
        p['count']=p['count']+1 if status=='DOWN' and reachable else 0
        if p['count']>=2:
            _record(conn,'R17',1,f'DNS lookup failed for {target} while DNS server IP responds to ping for 2 polls',state)
    known_dns_targets={key[4:] for key in state if key.startswith('R17:')}
    current_dns_targets={x[1] for x in dns_checks}
    # Missing DNS telemetry breaks the consecutive-failure streak.
    for missing_target in known_dns_targets - current_dns_targets:
        state.setdefault('R17:'+missing_target,{'count':0})['count']=0
    if dns_checks and known_dns_targets.issubset(current_dns_targets) and all(
            x[2]=='UP' and dns_server_reachable(x[1]) for x in dns_checks):
        _resolve(conn,'R17',1)
    # R18 DHCP: explicit DHCP check fails or observed APIPA address.
    dhcp_checks=[x for x in service_results if x[0]=='DHCP']
    dhcp_down=any(x[2]=='DOWN' for x in dhcp_checks)
    apipa=[s for s in samples if str(s.get('assigned_ip') or '').startswith('169.254.')]
    p=state.setdefault('R18',{'count':0}); p['count']=p['count']+1 if (dhcp_down or apipa) else 0
    if p['count']>=2: _record(conn,'R18',1,'DHCP check failed or client received APIPA address for 2 polls',state)
    elif dhcp_checks and endpoint_coverage and all(x[2]=='UP' for x in dhcp_checks) and not apipa:
        _resolve(conn,'R18',1)
    # R19 CPU and R20 router/switch interface state history require SNMP/configured telemetry.
    # A failed configured CPU read breaks a consecutive-poll confirmation streak;
    # unavailable telemetry is not counted as a healthy CPU sample.
    for check_type,target,check_status,*_ in service_results:
        if check_type == 'SNMP_CPU' and check_status != 'UP':
            state.setdefault('R19:'+str(target),{'count':0})['count']=0
    router_cpu_samples=[s for s in samples if s['device_type']=='router' and s.get('snmp_cpu') is not None]
    current_cpu_targets={str(s['ip']) for s in router_cpu_samples}
    # A missing CPU reading must not allow high readings on either side of the
    # gap to count as consecutive polls.
    for key in list(state):
        if key.startswith('R19:') and key[4:] not in current_cpu_targets:
            state.setdefault(key,{'count':0})['count']=0
    high_cpu=[]
    for s in router_cpu_samples:
        cpu=s['snmp_cpu']
        p=state.setdefault('R19:'+s['ip'],{'count':0})
        p['count']=p['count']+1 if cpu>80 else 0
        if p['count']>=3: high_cpu.append((s,cpu))
    # Resolve from every configured CPU collector; a single device-level
    # router CPU OID is sufficient when that is the supported SNMP source.
    router_cpu_complete=bool(router_cpu_samples)
    if high_cpu:
        sample,cpu=high_cpu[0]
        _record(conn,'R19',sample['device_id'],f'Router CPU {cpu}% exceeds 80% for 3 polls',state)
    elif router_cpu_complete and all(s['snmp_cpu']<=80 for s in router_cpu_samples):
        _resolve(conn,'R19',router_cpu_samples[0]['device_id'])
    # A failed/missing SNMP interface query is an observation gap, not a
    # link-state transition. Break the history so states on either side of an
    # unavailable poll cannot be miscounted as consecutive flapping evidence.
    for check_type,target,check_status,*_ in service_results:
        if check_type == 'SNMP_INTERFACE' and check_status != 'UP':
            state.setdefault('R20:'+str(target),{'history':[]})['history']=[]
    current_interface_targets=set((interface_states or {}).keys())
    # Clear histories for interfaces with no reading in this poll, including
    # when a configured check disappears rather than returning an ERROR row.
    for key in list(state):
        if key.startswith('R20:') and key[4:] not in current_interface_targets:
            state.setdefault(key,{'history':[]})['history']=[]
    interface_history={}
    for iface,status in (interface_states or {}).items():
        p=state.setdefault('R20:'+iface,{'history':[]}); p['history']=(p.get('history',[])+[status])[-5:]
        changes=sum(a!=b for a,b in zip(p['history'],p['history'][1:]))
        interface_history[iface]=(len(p['history'])==5 and changes>3)
        if interface_history[iface]: _record(conn,'R20',1,f'Router/switch interface {iface} changed state {changes} times in 5 polls',state)
    known_interfaces={key[4:] for key in state if key.startswith('R20:')}
    if interface_history and known_interfaces.issubset(interface_history) and not any(interface_history.values()) and all(len(state['R20:'+iface]['history'])==5 for iface in interface_history):
        _resolve(conn,'R20',1)
    # R23 broadcast traffic and latency evidence must both be present.
    broadcast_data=broadcast or {}
    normalized_broadcast={}
    for vlan, info in broadcast_data.items():
        try:
            percent=float(info['percent']); latency=float(info['latency_ms'])
        except (KeyError,TypeError,ValueError):
            continue
        normalized_broadcast[str(vlan)]={'percent':percent,'latency_ms':latency}
        vlan_id=int(vlan)
        vlan_targets=by_vlan.get(vlan_id,[])
        expected_count=expected_vlan_counts.get(vlan_id,0)
        complete_vlan=expected_count>0 and len({x['ip'] for x in vlan_targets})==expected_count
        all_devices_high_latency=bool(complete_vlan and all(
            x['up'] and x.get('latency') is not None and float(x['latency'])>200
            for x in vlan_targets
        ))
        p=state.setdefault('R23:'+str(vlan),{'count':0})
        if percent>50 and latency>200 and all_devices_high_latency:
            p['count']+=1
            if p['count']>=2: _record(conn,'R23',1,f"VLAN {vlan}: broadcast traffic {percent}% and every monitored device latency > 200 ms for 2 consecutive polls",state)
        else:
            p['count']=0
    known_broadcast_vlans={key[4:] for key in state if key.startswith('R23:')}
    # Missing/failed broadcast or latency telemetry breaks the consecutive
    # confirmation streak without pretending the condition is healthy.
    for vlan in known_broadcast_vlans - set(normalized_broadcast):
        state.setdefault('R23:'+vlan,{'count':0})['count']=0
    for check_type,target,check_status,*_ in service_results:
        if check_type == 'SNMP_BROADCAST' and check_status != 'UP':
            state.setdefault('R23:'+str(target),{'count':0})['count']=0
    if normalized_broadcast and known_broadcast_vlans.issubset(normalized_broadcast) and all(
            info['percent']<=50 or info['latency_ms']<=200
            for info in normalized_broadcast.values()):
        _resolve(conn,'R23',1)
    # R24 compares subnet-derived VLAN with actual switch port VLAN telemetry.
    if switch_port_vlans is not None:
        mismatches_by_device={}
        configured_by_device={}
        for s in samples:
            configured=switch_port_vlans.get(s['ip'])
            try: subnet_vlan=int(str(ipaddress.ip_address(s['ip'])).split('.')[2])
            except Exception: subnet_vlan=None
            expected={10:10,20:20,30:30,40:40}.get(subnet_vlan)
            if configured is not None and expected is not None:
                try:
                    configured_vlan=int(configured)
                except (TypeError,ValueError):
                    continue
                device_id=s['device_id']
                configured_by_device.setdefault(device_id,0)
                configured_by_device[device_id]+=1
                if configured_vlan!=expected:
                    mismatches_by_device.setdefault(device_id,[]).append((s,expected,configured_vlan))
                    _record(conn,'R24',device_id,f"{s['ip']} belongs to VLAN {expected} subnet but switch port is configured for VLAN {configured_vlan}",state)
        for device_id,count in configured_by_device.items():
            expected_count=4 if any(x['device_id']==device_id and x['device_type'] in ('router','core_switch') for x in samples) else 1
            if device_id not in mismatches_by_device and count==expected_count:
                _resolve(conn,'R24',device_id)
    # Additional service rules R26-R28 use only explicitly configured checks.
    # ERROR means local tooling/configuration is incomplete and must not create a network fault.
    for sample in samples:
        if not sample['up']:
            state.setdefault('R26:'+str(sample['ip']),{'count':0})['count']=0
            state.setdefault('R27:'+str(sample['ip']),{'count':0})['count']=0
            state.setdefault('R28:'+str(sample['ip']),{'count':0})['count']=0
            state.setdefault('R28:'+str(sample['name']),{'count':0})['count']=0
            continue
        matching_https=[]
        matching_tcp=[]
        for check_type,target,status,*_ in service_results:
            try:
                if check_type == 'HTTP':
                    parsed=urlsplit(target)
                    host=(parsed.hostname or '').lower()
                    if parsed.scheme == 'https' and host in {str(sample['ip']).lower(),str(sample['name']).lower()}:
                        matching_https.append((target,status))
                elif check_type == 'TCP':
                    host,port_text=target.rsplit(':',1)
                    if host.strip('[]').lower()==str(sample['ip']).lower() and int(port_text) not in (80,443):
                        matching_tcp.append((target,status))
            except (ValueError,TypeError):
                continue
        key='R26:'+str(sample['ip'])
        if matching_https:
            p=state.setdefault(key,{'count':0})
            # Any local configuration/tool ERROR invalidates this poll; it
            # must not be combined with a network DOWN result.
            if any(status not in ('UP','DOWN') for _,status in matching_https):
                p['count']=0
            else:
                p['count']=p.get('count',0)+1 if any(status=='DOWN' for _,status in matching_https) else 0
                if p['count']>=2:
                    _record(conn,'R26',sample['device_id'],
                            'Configured HTTPS endpoint failed for 2 consecutive monitoring polls: '+
                            ', '.join(target for target,status in matching_https if status=='DOWN'),state)
                elif all(status=='UP' for _,status in matching_https):
                    _resolve(conn,'R26',sample['device_id'])
        else:
            # A poll without a matching configured HTTPS check breaks the streak.
            state.setdefault(key,{'count':0})['count']=0
        key='R27:'+str(sample['ip'])
        if matching_tcp:
            p=state.setdefault(key,{'count':0})
            # Only explicit UP/DOWN network observations count toward R27.
            if any(status not in ('UP','DOWN') for _,status in matching_tcp):
                p['count']=0
            else:
                p['count']=p.get('count',0)+1 if any(status=='DOWN' for _,status in matching_tcp) else 0
                if p['count']>=2:
                    _record(conn,'R27',sample['device_id'],
                            'Configured non-HTTP TCP application port failed for 2 consecutive monitoring polls: '+
                            ', '.join(target for target,status in matching_tcp if status=='DOWN'),state)
                elif all(status=='UP' for _,status in matching_tcp):
                    _resolve(conn,'R27',sample['device_id'])
        else:
            # Missing check data is not a successful poll and breaks the streak.
            state.setdefault(key,{'count':0})['count']=0
    snmp_checks=[item for item in service_results if item[0] in ('SNMP','SNMP_CPU','SNMP_INTERFACE','SNMP_PORT_VLAN','SNMP_BROADCAST')]
    snmp_status_by_device={}
    for check_type,target,status,*rest in snmp_checks:
        details=rest[1] if len(rest)>1 else ''
        host_match=re.search(r'(?:^|[;\s])SNMP_HOST=([0-9.]+)',str(details or ''))
        host=host_match.group(1) if host_match else str(target)
        matched=next((sample for sample in samples
                      if sample['ip']==host or sample['name']==str(target)),None)
        if matched is None:
            continue
        snmp_status_by_device.setdefault(int(matched['device_id']),[]).append(
            (check_type,str(target),status)
        )
    for sample in samples:
        device_id=int(sample['device_id'])
        checks=snmp_status_by_device.get(device_id,[])
        key='R28:'+str(sample['ip'])
        p=state.setdefault(key,{'count':0})
        if checks and any(status not in ('UP','DOWN') for _,_,status in checks):
            # A local/configuration/tool error makes this poll inconclusive.
            # Do not count a simultaneous DOWN result from another SNMP check.
            p['count']=0
        elif checks and any(status=='DOWN' for _,_,status in checks):
            p['count']=p.get('count',0)+1
            if p['count']>=2:
                failed=', '.join(f'{kind} {target}' for kind,target,status in checks if status=='DOWN')
                _record(conn,'R28',device_id,
                        f'Configured SNMP agent query failed for 2 consecutive polls: {failed}',state)
        else:
            # Missing configuration or an UP response breaks the streak.
            p['count']=0
            if checks and all(status=='UP' for _,_,status in checks):
                _resolve(conn,'R28',device_id)
    # R25 is based on actual dashboard authentication failure counters from the last 10 minutes.
    if login_failures is not None:
        failing_users=[x for x in login_failures if int(x[2])>5]
        for user_id, username, failures in failing_users:
            _record(conn,'R25',1,f'User {username} has {failures} failed login attempts in the last 10 minutes',state)
        if not failing_users: _resolve(conn,'R25',1)
    conn.commit()

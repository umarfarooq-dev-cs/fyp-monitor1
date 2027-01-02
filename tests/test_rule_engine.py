import sqlite3,pathlib,sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from devices import DEVICES
from rule_engine import evaluate_rules
from monitor_db import get_recent_login_failures, resolve_all
schema=pathlib.Path('schema-1.sql').read_text(); seed=pathlib.Path('seed-rules.sql').read_text()
def run(rule):
 c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON'); c.executescript(schema); c.executescript(seed)
 for i,d in enumerate(DEVICES,1): c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',(i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
 st={}; good={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc','vlan':10,'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True,'was_down':False,'assigned_ip':None}
 samples=[good.copy()]; gw={'10':True,'20':True,'30':True,'40':True}; sv=[]; kw={}
 if rule=='R01': samples[0].update(up=False,status='DOWN',loss=100); [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R02': gw['10']=False; [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R03': kw['cross_vlan']={'reachable':False}; [evaluate_rules(c,samples,gw,st,**kw) for _ in range(3)]
 elif rule=='R04': samples[0]['latency']=250; [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R05': samples[0]['loss']=10; [evaluate_rules(c,samples,gw,st) for _ in range(2)]
 elif rule=='R06':
  endpoint_ips=[('Admin-PC1','192.168.10.11',10,3),('Admin-PC2','192.168.10.12',10,4),
                ('Lab-PC1','192.168.20.15',20,5),('Lab-PC2','192.168.20.12',20,6),
                ('Lab-PC3','192.168.20.13',20,7),('Lab-PC4','192.168.20.14',20,8),
                ('Library-PC1','192.168.30.11',30,9),('Library-PC2','192.168.30.12',30,10),
                ('Server-PC','192.168.40.11',40,11)]
  samples=[dict(good,name=n,ip=ip,vlan=v,device_id=d,device_type='server' if v==40 else 'pc',up=False,status='DOWN',gateway_up=False) for n,ip,v,d in endpoint_ips]
  gw={str(v):False for v in (10,20,30,40)}
  kw['interface_states']={f'Ethernet0/0.{v}':'DOWN' for v in (10,20,30,40)}
  [evaluate_rules(c,samples,gw,st,**kw) for _ in range(3)]
 elif rule=='R07': samples=[dict(good,device_id=2,name='Core-Switch',ip='192.168.10.2',device_type='core_switch',up=False,status='DOWN')]; [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R08': sv=[('HTTP','http://192.168.10.11/health','DOWN',1,'down')]; [evaluate_rules(c,samples,gw,st,sv) for _ in range(2)]
 elif rule=='R09':
  samples=[dict(good,device_id=1,name='Main-Router',ip='192.168.10.1',device_type='router',up=False,status='DOWN'),
           dict(good,device_id=2,name='Core-Switch-SW1',ip='192.168.10.2',device_type='core_switch',up=False,status='DOWN'),
           dict(good,device_id=3,name='Admin-PC1',ip='192.168.10.11',up=False,status='DOWN'),
           dict(good,device_id=4,name='Admin-PC2',ip='192.168.10.12',up=False,status='DOWN')]
  [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R10':
  topology=[
   (1,'Main-Router','192.168.10.1','router',10),(1,'Main-Router','192.168.20.1','router',20),
   (1,'Main-Router','192.168.30.1','router',30),(1,'Main-Router','192.168.40.1','router',40),
   (2,'Core-Switch-SW1','192.168.10.2','core_switch',10),(2,'Core-Switch-SW1','192.168.20.2','core_switch',20),
   (2,'Core-Switch-SW1','192.168.30.2','core_switch',30),(2,'Core-Switch-SW1','192.168.40.2','core_switch',40),
   (3,'Admin-PC1','192.168.10.11','pc',10),(4,'Admin-PC2','192.168.10.12','pc',10),
   (5,'Lab-PC1','192.168.20.15','pc',20),(6,'Lab-PC2','192.168.20.12','pc',20),
   (7,'Lab-PC3','192.168.20.13','pc',20),(8,'Lab-PC4','192.168.20.14','pc',20),
   (9,'Library-PC1','192.168.30.11','pc',30),(10,'Library-PC2','192.168.30.12','pc',30),
   (11,'Server-PC','192.168.40.11','server',40)]
  samples=[dict(good,device_id=did,name=name,ip=ip,device_type=dtype,vlan=v,
                up=(v!=10),status=('UP' if v!=10 else 'DOWN'),
                latency=(10 if v!=10 else None),loss=(0 if v!=10 else 100))
           for did,name,ip,dtype,v in topology]
  [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule in ('R11','R12'):
  v=20 if rule=='R11' else 30
  target_ips={20:['192.168.20.1','192.168.20.2','192.168.20.15','192.168.20.12','192.168.20.13','192.168.20.14'],
              30:['192.168.30.1','192.168.30.2','192.168.30.11','192.168.30.12']}[v]
  samples=[dict(good,device_id=1 if i==0 else 2 if i==1 else (5+i-2 if v==20 else 9+i-2),
                name=f'Target-{i}',device_type='router' if i==0 else 'core_switch' if i==1 else 'pc',
                vlan=v,up=False,status='DOWN',ip=ip) for i,ip in enumerate(target_ips)]
  [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R13': samples=[dict(good,vlan=40,up=False,status='DOWN',ip=ip,device_id=1 if ip.endswith('.1') else 2 if ip.endswith('.2') else 11,device_type='router' if ip.endswith('.1') else 'core_switch' if ip.endswith('.2') else 'server',gateway_up=False) for ip in ('192.168.40.1','192.168.40.2','192.168.40.11')]; gw['40']=False; [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R14':
  for x in ['DOWN','UP','DOWN','UP','DOWN']:
   samples[0].update(status=x,up=x=='UP'); evaluate_rules(c,samples,gw,st)
 elif rule=='R15':
  target_ips={10:['192.168.10.1','192.168.10.2','192.168.10.11','192.168.10.12'],
              20:['192.168.20.1','192.168.20.2','192.168.20.15','192.168.20.12','192.168.20.13','192.168.20.14'],
              30:['192.168.30.1','192.168.30.2','192.168.30.11','192.168.30.12'],
              40:['192.168.40.1','192.168.40.2','192.168.40.11']}
  samples=[]
  for v,ips in target_ips.items():
   for i,ip in enumerate(ips):
    dtype='router' if i==0 else 'core_switch' if i==1 else 'server' if v==40 else 'pc'
    did=1 if i==0 else 2 if i==1 else ({10:[3,4],20:[5,6,7,8],30:[9,10],40:[11]}[v][i-2])
    up=v==10 or v in (30,40)
    samples.append(dict(good,device_id=did,name=f'Target-{v}-{i}',ip=ip,vlan=v,device_type=dtype,up=up,status='UP' if up else 'DOWN'))
  [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R16': kw['arp_map']={'192.168.10.11':['aa:aa:aa:aa:aa:aa','bb:bb:bb:bb:bb:bb']}; [evaluate_rules(c,samples,gw,st,**kw) for _ in range(2)]
 elif rule=='R17': sv=[('DNS','192.168.10.11 -> test.local','DOWN',1,'fail')]; [evaluate_rules(c,samples,gw,st,sv) for _ in range(2)]
 elif rule=='R18': sv=[('DHCP','dhcp','DOWN',1,'fail')]; [evaluate_rules(c,samples,gw,st,sv) for _ in range(2)]
 elif rule=='R19': samples=[dict(good,device_id=1,device_type='router',snmp_cpu=90)]; [evaluate_rules(c,samples,gw,st) for _ in range(3)]
 elif rule=='R20':
  for v in ['UP','DOWN','UP','DOWN','UP']: kw['interface_states']={'e0/0.10':v}; evaluate_rules(c,samples,gw,st,**kw)
 elif rule=='R21': kw['cross_vlan']={'reachable':True,'inter_latency':250,'intra_latency':10}; [evaluate_rules(c,samples,gw,st,**kw) for _ in range(3)]
 elif rule=='R22': samples=[dict(good,device_id=11,name='Server-PC',ip='192.168.40.11',device_type='server',vlan=40)]; sv=[('TCP','192.168.40.11:80','DOWN',1,'fail')]; [evaluate_rules(c,samples,gw,st,sv) for _ in range(2)]
 elif rule=='R23':
  rows=[(1,'Main-Router','192.168.10.1','router',10),(1,'Main-Router','192.168.20.1','router',20),
        (1,'Main-Router','192.168.30.1','router',30),(1,'Main-Router','192.168.40.1','router',40),
        (2,'Core-Switch-SW1','192.168.10.2','core_switch',10),(2,'Core-Switch-SW1','192.168.20.2','core_switch',20),
        (2,'Core-Switch-SW1','192.168.30.2','core_switch',30),(2,'Core-Switch-SW1','192.168.40.2','core_switch',40),
        (3,'Admin-PC1','192.168.10.11','pc',10),(4,'Admin-PC2','192.168.10.12','pc',10),
        (5,'Lab-PC1','192.168.20.15','pc',20),(6,'Lab-PC2','192.168.20.12','pc',20),
        (7,'Lab-PC3','192.168.20.13','pc',20),(8,'Lab-PC4','192.168.20.14','pc',20),
        (9,'Library-PC1','192.168.30.11','pc',30),(10,'Library-PC2','192.168.30.12','pc',30),
        (11,'Server-PC','192.168.40.11','server',40)]
  samples=[dict(good,device_id=did,name=name,ip=ip,device_type=dtype,vlan=v,
                up=True,status='UP',latency=250,loss=0) for did,name,ip,dtype,v in rows]
  kw['broadcast']={10:{'percent':60,'latency_ms':250}}
  [evaluate_rules(c,samples,gw,st,**kw) for _ in range(2)]
 elif rule=='R24': kw['switch_port_vlans']={'192.168.10.11':20}; evaluate_rules(c,samples,gw,st,**kw)
 elif rule=='R25': kw['login_failures']=[(1,'demo',6)]; evaluate_rules(c,samples,gw,st,**kw)
 count=c.execute('select count(*) from faults where rule_id=?',(rule,)).fetchone()[0]
 return count
for i in range(1,26):
    rule_id = f'R{i:02d}'
    count = run(rule_id)
    print(rule_id, count)
    expected_count = 1
    if count != expected_count:
        raise AssertionError(f'{rule_id} expected {expected_count} synthetic fault(s), got {count}')

def test_non_web_tcp_failure_does_not_fire_r08():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    state={}
    for _ in range(3):
        evaluate_rules(c,[sample],{'10':True,'20':True,'30':True,'40':True},state,
                       [('TCP','192.168.10.11:22','DOWN',1,'SSH port unavailable')])
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08'").fetchone()[0]
    if count:
        raise AssertionError('R08 must not fire for a non-HTTP TCP port (example: SSH/22)')
    print('R08 negative case: PASS (TCP/22 does not create an HTTP fault)')

test_non_web_tcp_failure_does_not_fire_r08()

def test_r01_recovery_does_not_create_proposal_r10():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open','test outage')")
    resolve_all(c.cursor(),3)
    resolve_all(c.cursor(),3)
    history=c.execute("SELECT COUNT(*) FROM fault_history WHERE device_id=3 AND message LIKE '%Device recovered%'").fetchone()[0]
    firings=c.execute("SELECT COUNT(*) FROM rule_firings WHERE device_id=3 AND rule_id='R10'").fetchone()[0]
    active=c.execute("SELECT COUNT(*) FROM faults WHERE device_id=3 AND status IN ('open','acknowledged')").fetchone()[0]
    if (history,firings,active)!=(1,0,0):
        raise AssertionError(f'R01 recovery timeline must not create a proposal R10 rule firing; got {(history,firings,active)}')
    print('R01 recovery remains separate from proposal R10: PASS')

test_r01_recovery_does_not_create_proposal_r10()

def test_r16_detects_duplicate_mac_observations_across_polls():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':4,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    state={}
    gateways={'10':True,'20':True,'30':True,'40':True}
    for macs in (['aa:aa:aa:aa:aa:aa'], ['bb:bb:bb:bb:bb:bb']):
        evaluate_rules(c,[sample],gateways,state,arp_map={'192.168.10.11':macs})
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R16'").fetchone()[0]
    if count != 1:
        raise AssertionError(f'R16 expected one cross-poll duplicate-IP fault, got {count}')
    print('R16 cross-poll MAC case: PASS')


test_r16_detects_duplicate_mac_observations_across_polls()

def test_r02_gateway_fault_survives_other_vlan_recovery():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    state={}
    mixed_gateways={'10':False,'20':True,'30':True,'40':True}
    for _ in range(3):
        evaluate_rules(c,[sample],mixed_gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R02' AND status IN ('open','acknowledged')").fetchone()[0]
    evidence=c.execute("SELECT evidence FROM faults WHERE rule_id='R02' AND status IN ('open','acknowledged')").fetchone()
    if active != 1 or not evidence or '10' not in evidence[0]:
        raise AssertionError('R02 for VLAN 10 must remain active while other VLAN gateways are healthy')
    # A different gateway beginning to fail must not clear the existing shared R02.
    another_gateway_down={'10':True,'20':False,'30':True,'40':True}
    evaluate_rules(c,[sample],another_gateway_down,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R02' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError('R02 must remain active while any gateway is currently down, even before its confirmation threshold')
    all_recovered={'10':True,'20':True,'30':True,'40':True}
    evaluate_rules(c,[sample],all_recovered,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R02' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R02 must resolve after all VLAN gateways recover')
    print('R02 multi-VLAN gateway recovery regression: PASS')

test_r02_gateway_fault_survives_other_vlan_recovery()
def test_ping_recovery_does_not_clear_independent_service_faults():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open','ICMP outage')")
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R08','open','HTTP service down')")
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R17','acknowledged','DNS failure')")
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R04','open','High latency')")
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R05','open','Packet loss')")
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R14','open','Link flapping')")
    resolve_all(c.cursor(),3)
    statuses=dict(c.execute("SELECT rule_id,status FROM faults WHERE device_id=3").fetchall())
    if statuses != {'R01':'resolved','R08':'open','R17':'acknowledged','R04':'open','R05':'open','R14':'open'}:
        raise AssertionError(f'ICMP recovery must not clear service faults: {statuses}')
    history=c.execute("SELECT COUNT(*) FROM fault_history WHERE device_id=3 AND message LIKE '%Device recovered%'").fetchone()[0]
    firings=c.execute("SELECT COUNT(*) FROM rule_firings WHERE device_id=3 AND rule_id='R10'").fetchone()[0]
    if (history,firings)!=(1,0):
        raise AssertionError(f'ICMP recovery should be a lifecycle event, not proposal R10; got {(history,firings)}')
    resolve_all(c.cursor(),3)
    history_again=c.execute("SELECT COUNT(*) FROM fault_history WHERE device_id=3 AND message LIKE '%Device recovered%'").fetchone()[0]
    if history_again != 1:
        raise AssertionError('Repeated monitor cycle must not duplicate the recovery timeline event')
    print('ICMP recovery isolation/idempotency: PASS')

test_ping_recovery_does_not_clear_independent_service_faults()




def _canonical_endpoint_samples():
    rows=[
        (3,'Admin-PC1','192.168.10.11',10,'pc'),
        (4,'Admin-PC2','192.168.10.12',10,'pc'),
        (5,'Lab-PC1','192.168.20.15',20,'pc'),
        (6,'Lab-PC2','192.168.20.12',20,'pc'),
        (7,'Lab-PC3','192.168.20.13',20,'pc'),
        (8,'Lab-PC4','192.168.20.14',20,'pc'),
        (9,'Library-PC1','192.168.30.11',30,'pc'),
        (10,'Library-PC2','192.168.30.12',30,'pc'),
        (11,'Server-PC','192.168.40.11',40,'server'),
    ]
    return [{'device_id':i,'name':name,'ip':ip,'vlan':vlan,'device_type':kind,
             'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True,
             'was_down':False,'assigned_ip':None} for i,name,ip,vlan,kind in rows]

def test_dns_and_dhcp_faults_resolve_only_after_service_recovers():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    samples=_canonical_endpoint_samples()
    state={}
    gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(2):
        evaluate_rules(c,samples,gateways,state,[
            ('DNS','192.168.40.11 -> college.local','DOWN',1,'lookup failed'),
            ('DHCP','dhcp-server','DOWN',1,'lease request failed'),
        ])
    active=c.execute("SELECT rule_id,COUNT(*) FROM faults WHERE rule_id IN ('R17','R18') AND status IN ('open','acknowledged') GROUP BY rule_id").fetchall()
    if dict(active) != {'R17':1,'R18':1}:
        raise AssertionError(f'Expected active DNS and DHCP faults after failures; got {active}')
    evaluate_rules(c,samples,gateways,state,[
        ('DNS','192.168.40.11 -> college.local','UP',1,'lookup successful'),
        ('DHCP','dhcp-server','UP',1,'lease request successful'),
    ])
    remaining=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R17','R18') AND status IN ('open','acknowledged')").fetchone()[0]
    if remaining:
        raise AssertionError('DNS and DHCP faults must resolve after their own checks recover')
    print('DNS/DHCP service-specific recovery: PASS')

test_dns_and_dhcp_faults_resolve_only_after_service_recovers()


def test_dhcp_configuration_error_does_not_create_r18():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}
    state={}
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state,[
            ('DHCP','192.0.2.54','ERROR',1,'DHCP client identity is not configured'),
        ])
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R18'").fetchone()[0]
    if count:
        raise AssertionError('DHCP configuration errors must not create an R18 outage fault')
    print('R18 ignores DHCP configuration errors: PASS')


test_dhcp_configuration_error_does_not_create_r18()


def test_missing_cross_vlan_telemetry_does_not_clear_r03():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    state={}
    gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(3):
        evaluate_rules(c,[sample],gateways,state,cross_vlan={'reachable':False})
    evaluate_rules(c,[sample],gateways,state,cross_vlan={})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R03' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError('Missing cross-VLAN telemetry must not be treated as a recovered route')
    evaluate_rules(c,[sample],gateways,state,cross_vlan={'reachable':True})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R03' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R03 must resolve after an explicit successful cross-VLAN probe')
    print('R03 explicit telemetry recovery: PASS')

test_missing_cross_vlan_telemetry_does_not_clear_r03()


def test_http_faults_resolve_after_matching_web_check_recovers():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    state={}
    gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(2):
        evaluate_rules(c,[sample],gateways,state,[('HTTP','http://192.168.10.11/health','DOWN',1,'503')])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError('Expected an active R08 fault after two failed HTTP checks')
    evaluate_rules(c,[sample],gateways,state,[('HTTP','http://192.168.10.11/health','UP',1,'200')])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R08 must resolve after its matching HTTP check succeeds')
    print('R08 HTTP recovery: PASS')

test_http_faults_resolve_after_matching_web_check_recovers()


def test_latency_and_packet_loss_faults_resolve_after_measured_recovery():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':250,'loss':10,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    state={}
    gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(3):
        evaluate_rules(c,[sample],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R04','R05') AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 2:
        raise AssertionError(f'Expected R04 and R05 faults, got {active}')
    healthy=dict(sample,latency=20,loss=0)
    evaluate_rules(c,[healthy],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R04','R05') AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R04 and R05 must resolve after measured healthy latency and loss')
    print('R04/R05 performance recovery: PASS')

test_latency_and_packet_loss_faults_resolve_after_measured_recovery()


def _insert_rule_test_devices(conn):
    for i,d in enumerate(DEVICES,1):
        conn.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                     (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))



def test_r06_root_uplink_requires_full_recovery_before_resolution():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    endpoints=[dict(x,up=False,status='DOWN',latency=None,loss=100,gateway_up=False)
               for x in _canonical_endpoint_samples()]
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open','earlier isolated host alert')")
    state={}; down={'10':False,'20':False,'30':False,'40':False}
    router_down={'e0/0.10':'DOWN','e0/0.20':'DOWN','e0/0.30':'DOWN','e0/0.40':'DOWN'}
    evaluate_rules(c,endpoints,down,state,interface_states=router_down)
    def active():
        return c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R06' AND status IN ('open','acknowledged')").fetchone()[0]
    if active()!=1: raise AssertionError('R06 should fire when all four gateways and endpoints are down')
    child_alerts=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01' AND status IN ('open','acknowledged')").fetchone()[0]
    if child_alerts:
        raise AssertionError('R06 must suppress child R01 alerts during a root-uplink outage')
    suppressed=c.execute("SELECT COUNT(*) FROM rule_firings WHERE rule_id='R01' AND result='not_fired' AND details LIKE 'Suppressed by higher-priority correlation:%'").fetchone()[0]
    if suppressed != 1:
        raise AssertionError('R06 must explicitly suppress an already-open child R01 fault')
    partial={'10':True,'20':False,'30':False,'40':False}
    evaluate_rules(c,endpoints,partial,state,interface_states=router_down)
    if active()!=1: raise AssertionError('One recovered gateway must not clear the root-uplink fault')
    healthy=[dict(x,up=True,status='UP',latency=10,loss=0,gateway_up=True) for x in endpoints]
    router_up={'e0/0.10':'UP','e0/0.20':'UP','e0/0.30':'UP','e0/0.40':'UP'}
    evaluate_rules(c,healthy,{'10':True,'20':True,'30':True,'40':True},state,interface_states=router_up)
    if active(): raise AssertionError('R06 should resolve only after all gateway and endpoint checks recover')
    print('R06 complete recovery coverage: PASS')


def test_r06_requires_direct_router_subinterface_evidence():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    endpoints=[dict(x,up=False,status='DOWN',latency=None,loss=100,gateway_up=False)
               for x in _canonical_endpoint_samples()]
    state={}; down={'10':False,'20':False,'30':False,'40':False}
    evaluate_rules(c,endpoints,down,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R06' AND status IN ('open','acknowledged')").fetchone()[0]
    if active: raise AssertionError('Gateway failures without router interface-state evidence must not trigger R06')
    evaluate_rules(c,endpoints,down,state,interface_states={'GigabitEthernet0/1':'DOWN'})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R06' AND status IN ('open','acknowledged')").fetchone()[0]
    if active: raise AssertionError('Non e0/0.x interface telemetry must not be treated as proposal R06 evidence')
    evaluate_rules(c,endpoints,down,state,interface_states={'e0/0.10':'DOWN'})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R06' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1: raise AssertionError('A confirmed router subinterface DOWN state should trigger R06')
    print('R06 direct router-interface evidence: PASS')


def test_r09_vlan_wide_fault_needs_all_targets_recovered():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=[
        {'device_id':1,'name':'Main-Router','ip':'192.168.10.1','device_type':'router','vlan':10,'up':False,'status':'DOWN','latency':None,'loss':100},
        {'device_id':2,'name':'Core-Switch-SW1','ip':'192.168.10.2','device_type':'core_switch','vlan':10,'up':False,'status':'DOWN','latency':None,'loss':100},
        {'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc','vlan':10,'up':False,'status':'DOWN','latency':None,'loss':100,'gateway_up':True},
        {'device_id':4,'name':'Admin-PC2','ip':'192.168.10.12','device_type':'pc','vlan':10,'up':False,'status':'DOWN','latency':None,'loss':100,'gateway_up':True},
    ]
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open','earlier isolated host alert')")
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(3): evaluate_rules(c,samples,gateways,state)
    def active():
        return c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R09' AND status IN ('open','acknowledged')").fetchone()[0]
    if active()!=1: raise AssertionError('R09 should fire when all VLAN targets are down')
    child_alerts=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01' AND status IN ('open','acknowledged')").fetchone()[0]
    if child_alerts:
        raise AssertionError('R09 must suppress child R01 alerts in the failed VLAN')
    suppressed=c.execute("SELECT COUNT(*) FROM rule_firings WHERE rule_id='R01' AND result='not_fired' AND details LIKE 'Suppressed by higher-priority correlation:%'").fetchone()[0]
    if suppressed != 1:
        raise AssertionError('R09 must explicitly suppress an already-open child R01 fault')
    evaluate_rules(c,[dict(samples[0],up=True,status='UP'),samples[1],samples[2]],gateways,state)
    if active()!=1: raise AssertionError('A single recovered target must not clear a VLAN-wide fault')
    evaluate_rules(c,[dict(x,up=True,status='UP',latency=10,loss=0) for x in samples],gateways,state)
    if active(): raise AssertionError('R09 should clear when every observed VLAN target is UP')
    print('R09 complete target recovery: PASS')


def test_r13_server_room_fault_needs_all_infrastructure_targets_up():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=[
        {'device_id':1,'name':'Main-Router','ip':'192.168.40.1','device_type':'router','vlan':40,'up':False,'status':'DOWN','latency':None,'loss':100},
        {'device_id':2,'name':'Core-Switch-SW1','ip':'192.168.40.2','device_type':'core_switch','vlan':40,'up':False,'status':'DOWN','latency':None,'loss':100},
        {'device_id':11,'name':'Server-PC','ip':'192.168.40.11','device_type':'server','vlan':40,'up':False,'status':'DOWN','latency':None,'loss':100},
    ]
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(3): evaluate_rules(c,samples,gateways,state)
    def active():
        return c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R13' AND status IN ('open','acknowledged')").fetchone()[0]
    if active()!=1: raise AssertionError('R13 should fire when gateway, core switch and server are down')
    partial=[dict(samples[0],up=True,status='UP',latency=10,loss=0),samples[1],samples[2]]
    evaluate_rules(c,partial,gateways,state)
    if active()!=1: raise AssertionError('Gateway recovery alone must not clear R13')
    evaluate_rules(c,[dict(x,up=True,status='UP',latency=10,loss=0) for x in samples],gateways,state)
    if active(): raise AssertionError('R13 should clear only after all three infrastructure targets recover')
    print('R13 complete infrastructure recovery: PASS')


test_r06_root_uplink_requires_full_recovery_before_resolution()
test_r06_requires_direct_router_subinterface_evidence()
test_r09_vlan_wide_fault_needs_all_targets_recovered()
test_r13_server_room_fault_needs_all_infrastructure_targets_up()


def test_core_switch_r01_waits_for_all_four_interface_targets():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (2,'R01','open','Core switch unreachable')")
    ips=['192.168.10.2','192.168.20.2','192.168.30.2','192.168.40.2']
    samples=[{'device_id':2,'name':'Core-Switch-SW1','ip':ip,'device_type':'core_switch',
              'vlan':10*(i+1) if i==0 else [10,20,30,40][i],
              'up':i==0,'status':'UP' if i==0 else 'DOWN',
              'latency':10 if i==0 else None,'loss':0 if i==0 else 100,
              'gateway_up':True} for i,ip in enumerate(ips)]
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    evaluate_rules(c,samples,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01' AND device_id=2 AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1: raise AssertionError('One healthy switch interface must not clear R01 while other interfaces remain down')
    healthy=[dict(x,up=True,status='UP',latency=10,loss=0) for x in samples]
    evaluate_rules(c,healthy,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01' AND device_id=2 AND status IN ('open','acknowledged')").fetchone()[0]
    if active: raise AssertionError('R01 should clear after all four core-switch interfaces are UP')
    print('Core-switch R01 complete recovery: PASS')


def test_r19_router_cpu_uses_all_interfaces_before_recovery():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    ips=['192.168.10.1','192.168.20.1','192.168.30.1','192.168.40.1']
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    samples=[{'device_id':1,'name':'Main-Router','ip':ip,'device_type':'router',
              'vlan':[10,20,30,40][i],'up':True,'status':'UP','latency':10,'loss':0,
              'gateway_up':True,'snmp_cpu':90} for i,ip in enumerate(ips)]
    for _ in range(3): evaluate_rules(c,samples,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1: raise AssertionError('R19 should fire after sustained high CPU telemetry')
    mixed=[dict(x,snmp_cpu=20 if i==0 else 90) for i,x in enumerate(samples)]
    evaluate_rules(c,mixed,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1: raise AssertionError('One healthy router interface must not clear shared R19 while other interfaces remain high')
    healthy=[dict(x,snmp_cpu=20) for x in samples]
    evaluate_rules(c,healthy,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active: raise AssertionError('R19 should clear only when all four router CPU samples are healthy')
    print('R19 aggregate CPU recovery: PASS')


test_core_switch_r01_waits_for_all_four_interface_targets()
test_r19_router_cpu_uses_all_interfaces_before_recovery()


def test_r19_recovers_from_single_configured_router_cpu_oid():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':1,'name':'Main-Router','ip':'192.168.10.1','device_type':'router',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'snmp_cpu':90}
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    for _ in range(3): evaluate_rules(c,[sample],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1: raise AssertionError('R19 should fire from one configured device-level CPU OID')
    evaluate_rules(c,[dict(sample,snmp_cpu=20)],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active: raise AssertionError('R19 should recover when the configured CPU OID returns healthy')
    print('R19 single-collector recovery: PASS')


test_r19_recovers_from_single_configured_router_cpu_oid()


def test_r20_recovers_when_only_one_interface_is_configured():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    for status in ['UP','DOWN','UP','DOWN','UP']:
        evaluate_rules(c,samples,gateways,state,interface_states={'GigabitEthernet0/1':status})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R20' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1: raise AssertionError('R20 should detect one configured interface flapping in five polls')
    for _ in range(5):
        evaluate_rules(c,samples,gateways,state,interface_states={'GigabitEthernet0/1':'UP'})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R20' AND status IN ('open','acknowledged')").fetchone()[0]
    if active: raise AssertionError('R20 should recover after the configured interface stays UP for five polls')
    print('R20 single-interface recovery: PASS')


test_r20_recovers_when_only_one_interface_is_configured()


def test_r20_failed_poll_breaks_flapping_history():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    sequence=[
        ('UP', []),
        ('DOWN', []),
        (None, [('SNMP_INTERFACE','GigabitEthernet0/1','ERROR',10,'timeout')]),
        ('UP', []),
        ('DOWN', []),
    ]
    for status, service_results in sequence:
        states={'GigabitEthernet0/1':status} if status else {}
        evaluate_rules(c,samples,gateways,state,service_results,
                       interface_states=states)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R20' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('An SNMP query gap must break R20 consecutive interface-state history')
    print('R20 failed-query gap handling: PASS')


test_r20_failed_poll_breaks_flapping_history()




def test_rule_engine_r01_recovery_does_not_fire_r10():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    c.execute("INSERT INTO faults(device_id,rule_id,status,evidence) VALUES (3,'R01','open','Test outage')")
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True}
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    evaluate_rules(c,[sample],gateways,state)
    evaluate_rules(c,[sample],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE device_id=3 AND rule_id='R01' AND status IN ('open','acknowledged')").fetchone()[0]
    history=c.execute("SELECT COUNT(*) FROM fault_history WHERE device_id=3 AND message LIKE '%R10%'").fetchone()[0]
    firing=c.execute("SELECT COUNT(*) FROM rule_firings WHERE device_id=3 AND rule_id='R10' AND result='fired'").fetchone()[0]
    if (active,history,firing)!=(0,0,0):
        raise AssertionError(f'R01 recovery must not create R10 event, got {(active,history,firing)}')
    print('R01 recovery is not proposal R10: PASS')


test_rule_engine_r01_recovery_does_not_fire_r10()


def test_r25_login_failure_window_is_exactly_ten_minutes():
    c=sqlite3.connect(':memory:')
    c.execute('CREATE TABLE users(user_id INTEGER, username TEXT, login_fail_count INTEGER, last_fail_at TEXT)')
    c.execute("INSERT INTO users VALUES (1,'recent',7,datetime('now','-5 minutes'))")
    c.execute("INSERT INTO users VALUES (2,'old',9,datetime('now','-15 minutes'))")
    c.execute("INSERT INTO users VALUES (3,'future',10,datetime('now','+2 minutes'))")
    result=get_recent_login_failures(c.cursor())
    if result != [(1,'recent',7)]:
        raise AssertionError(f'R25 must include only failures in the last 10 minutes; got {result}')
    missing=sqlite3.connect(':memory:')
    if get_recent_login_failures(missing.cursor()) is not None:
        raise AssertionError('Unavailable auth telemetry must remain unavailable, not look like zero failures')
    print('R25 ten-minute time window/telemetry availability: PASS')


test_r25_login_failure_window_is_exactly_ten_minutes()


def test_optional_telemetry_with_invalid_values_does_not_crash_or_clear_faults():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True}
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    evaluate_rules(c,[sample],gateways,state,broadcast={10:{'percent':None,'latency_ms':None}},
                   switch_port_vlans={'192.168.10.11':'not-a-vlan'})
    counts=c.execute("SELECT rule_id,COUNT(*) FROM faults WHERE rule_id IN ('R23','R24') GROUP BY rule_id").fetchall()
    if counts:
        raise AssertionError(f'Invalid optional telemetry must not create false R23/R24 faults: {counts}')
    print('Invalid optional telemetry handling: PASS')


test_optional_telemetry_with_invalid_values_does_not_crash_or_clear_faults()


def test_r01_severity_uses_incident_impact_tiers():
    def setup():
        conn = sqlite3.connect(':memory:')
        conn.execute('PRAGMA foreign_keys=ON')
        conn.executescript(schema)
        conn.executescript(seed)
        _insert_rule_test_devices(conn)
        return conn

    gateways = {'10': True, '20': True, '30': True, '40': True}
    sample = {
        'device_id': 3, 'name': 'Admin-PC1', 'ip': '192.168.10.11',
        'device_type': 'pc', 'vlan': 10, 'up': False, 'status': 'DOWN',
        'latency': None, 'loss': 100, 'gateway_up': True,
    }

    one_pc = setup()
    state = {}
    for _ in range(3):
        evaluate_rules(one_pc, [sample], gateways, state)
    row = one_pc.execute(
        "SELECT severity FROM faults WHERE rule_id='R01' AND device_id=3"
    ).fetchone()
    history = one_pc.execute(
        "SELECT severity FROM fault_history WHERE event_type='Fault Detected'"
    ).fetchone()
    if not row or row[0] != 'Minor' or not history or history[0] != 'Minor':
        raise AssertionError(f'One unreachable PC must be Minor in fault and history, got {row}, {history}')
    one_pc.close()

    two_pcs = setup()
    samples = [
        dict(sample, device_id=3, name='Admin-PC1', ip='192.168.10.11'),
        dict(sample, device_id=4, name='Admin-PC2', ip='192.168.10.12'),
    ]
    state = {}
    for _ in range(3):
        evaluate_rules(two_pcs, samples, gateways, state)
    severities = [row[0] for row in two_pcs.execute(
        "SELECT severity FROM faults WHERE rule_id='R01' ORDER BY device_id"
    ).fetchall()]
    if severities != ['Major', 'Major']:
        raise AssertionError(f'Multiple unreachable PCs must be Major, got {severities}')
    two_pcs.close()

    server = setup()
    server_sample = dict(sample, device_id=11, name='Server-PC',
                         ip='192.168.40.11', device_type='server', vlan=40)
    state = {}
    for _ in range(3):
        evaluate_rules(server, [server_sample], gateways, state)
    severity = server.execute(
        "SELECT severity FROM faults WHERE rule_id='R01' AND device_id=11"
    ).fetchone()
    if not severity or severity[0] != 'Critical':
        raise AssertionError(f'Server outage must be Critical, got {severity}')
    server.close()

    core = setup()
    core_samples = [{
        'device_id': 2, 'name': 'Core-Switch-SW1', 'ip': '192.168.10.2',
        'device_type': 'core_switch', 'vlan': 10, 'up': False, 'status': 'DOWN',
        'latency': None, 'loss': 100, 'gateway_up': True,
    }]
    state = {}
    for _ in range(3):
        evaluate_rules(core, core_samples, gateways, state)
    severity = core.execute(
        "SELECT severity FROM faults WHERE rule_id='R07'"
    ).fetchone()
    if not severity or severity[0] != 'Critical':
        raise AssertionError(f'Core-switch outage must be Critical, got {severity}')
    core.close()
    print('R01 impact-based severity and Critical core-switch severity: PASS')


test_r01_severity_uses_incident_impact_tiers()

def test_fault_lifecycle_event_types_are_distinct_and_idempotent():
    conn = sqlite3.connect(':memory:')
    conn.execute('PRAGMA foreign_keys=ON')
    conn.executescript(schema)
    conn.executescript(seed)
    _insert_rule_test_devices(conn)
    gateways = {'10': True, '20': True, '30': True, '40': True}
    down = {
        'device_id': 3, 'name': 'Admin-PC1', 'ip': '192.168.10.11',
        'device_type': 'pc', 'vlan': 10, 'up': False, 'status': 'DOWN',
        'latency': None, 'loss': 100, 'gateway_up': True,
    }
    state = {}
    for _ in range(3):
        evaluate_rules(conn, [down], gateways, state)
    detected = conn.execute(
        "SELECT COUNT(*) FROM fault_history WHERE event_type='Fault Detected'"
    ).fetchone()[0]
    if detected != 1:
        raise AssertionError(f'One incident should create one Fault Detected event, got {detected}')

    up = dict(down, up=True, status='UP', latency=2.4, loss=0)
    evaluate_rules(conn, [up], gateways, state)
    evaluate_rules(conn, [up], gateways, state)
    resolved = conn.execute(
        "SELECT COUNT(*) FROM fault_history WHERE event_type='Fault Resolved'"
    ).fetchone()[0]
    recovered = conn.execute(
        "SELECT COUNT(*) FROM fault_history WHERE event_type='Device Recovered'"
    ).fetchone()[0]
    if (resolved, recovered) != (1, 1):
        raise AssertionError(
            f'Recovery should create one Fault Resolved and one Device Recovered event, got {(resolved, recovered)}'
        )
    conn.close()
    print('Fault lifecycle event types/idempotency: PASS')


test_fault_lifecycle_event_types_are_distinct_and_idempotent()



def test_r09_and_r13_are_immediate_as_proposed():
    def setup():
        conn=sqlite3.connect(':memory:')
        conn.execute('PRAGMA foreign_keys=ON')
        conn.executescript(schema); conn.executescript(seed)
        _insert_rule_test_devices(conn)
        return conn
    gateways={'10':True,'20':True,'30':True,'40':True}
    vlan10=[
        {'device_id':1,'name':'Main-Router','ip':'192.168.10.1','device_type':'router','vlan':10},
        {'device_id':2,'name':'Core-Switch','ip':'192.168.10.2','device_type':'core_switch','vlan':10},
        {'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc','vlan':10},
        {'device_id':4,'name':'Admin-PC2','ip':'192.168.10.12','device_type':'pc','vlan':10},
    ]
    vlan10=[dict(x,up=False,status='DOWN',latency=None,loss=100,gateway_up=False) for x in vlan10]
    conn=setup(); state={}
    evaluate_rules(conn,vlan10,gateways,state)
    count=conn.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R09' AND status IN ('open','acknowledged')").fetchone()[0]
    if count!=1: raise AssertionError('R09 must fire on the first complete all-targets-down poll')
    conn.close()
    vlan40=[
        {'device_id':1,'name':'Main-Router','ip':'192.168.40.1','device_type':'router','vlan':40},
        {'device_id':2,'name':'Core-Switch','ip':'192.168.40.2','device_type':'core_switch','vlan':40},
        {'device_id':11,'name':'Server-PC','ip':'192.168.40.11','device_type':'server','vlan':40},
    ]
    vlan40=[dict(x,up=False,status='DOWN',latency=None,loss=100,gateway_up=False) for x in vlan40]
    conn=setup(); state={}
    evaluate_rules(conn,vlan40,dict(gateways, **{'40':False}),state)
    count=conn.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R13' AND status IN ('open','acknowledged')").fetchone()[0]
    if count!=1: raise AssertionError('R13 must fire on the first complete server-room failure poll')
    conn.close()
    print('R09/R13 immediate proposal persistence: PASS')


test_r09_and_r13_are_immediate_as_proposed()

def test_r11_r12_require_three_consecutive_complete_vlan_outage_polls():
    for rule_id, vlan, target_ips, device_ids in (
        ('R11',20,
         ['192.168.20.1','192.168.20.2','192.168.20.15','192.168.20.12','192.168.20.13','192.168.20.14'],
         [1,2,5,6,7,8]),
        ('R12',30,
         ['192.168.30.1','192.168.30.2','192.168.30.11','192.168.30.12'],
         [1,2,9,10]),
    ):
        c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
        c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
        samples=[{'device_id':did,'name':f'Target-{i}','ip':ip,
                  'device_type':'router' if i==0 else 'core_switch' if i==1 else 'pc',
                  'vlan':vlan,'up':False,'status':'DOWN','latency':None,'loss':100,
                  'gateway_up':True} for i,(ip,did) in enumerate(zip(target_ips,device_ids))]
        gateways={'10':True,'20':True,'30':True,'40':True}; state={}
        evaluate_rules(c,samples,gateways,state)
        evaluate_rules(c,samples,gateways,state)
        partial=[dict(x,up=(i==0),status='UP' if i==0 else 'DOWN',
                      latency=10 if i==0 else None,loss=0 if i==0 else 100)
                 for i,x in enumerate(samples)]
        evaluate_rules(c,partial,gateways,state)
        evaluate_rules(c,samples,gateways,state)
        evaluate_rules(c,samples,gateways,state)
        active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id=? AND status IN ('open','acknowledged')",(rule_id,)).fetchone()[0]
        if active:
            raise AssertionError(f'{rule_id} must reset its confirmation streak after a partial VLAN recovery')
        evaluate_rules(c,samples,gateways,state)
        active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id=? AND status IN ('open','acknowledged')",(rule_id,)).fetchone()[0]
        if active!=1:
            raise AssertionError(f'{rule_id} should fire after three consecutive complete VLAN outage polls')
        c.close()
    print('R11/R12 consecutive outage confirmation: PASS')


test_r11_r12_require_three_consecutive_complete_vlan_outage_polls()

def _canonical_all_target_samples(latency=240.0):
    rows=[
        (1,'Main-Router','192.168.10.1','router',10),(1,'Main-Router','192.168.20.1','router',20),
        (1,'Main-Router','192.168.30.1','router',30),(1,'Main-Router','192.168.40.1','router',40),
        (2,'Core-Switch-SW1','192.168.10.2','core_switch',10),(2,'Core-Switch-SW1','192.168.20.2','core_switch',20),
        (2,'Core-Switch-SW1','192.168.30.2','core_switch',30),(2,'Core-Switch-SW1','192.168.40.2','core_switch',40),
        (3,'Admin-PC1','192.168.10.11','pc',10),(4,'Admin-PC2','192.168.10.12','pc',10),
        (5,'Lab-PC1','192.168.20.15','pc',20),(6,'Lab-PC2','192.168.20.12','pc',20),
        (7,'Lab-PC3','192.168.20.13','pc',20),(8,'Lab-PC4','192.168.20.14','pc',20),
        (9,'Library-PC1','192.168.30.11','pc',30),(10,'Library-PC2','192.168.30.12','pc',30),
        (11,'Server-PC','192.168.40.11','server',40)]
    return [{'device_id':did,'name':name,'ip':ip,'device_type':dtype,'vlan':vlan,
             'up':True,'status':'UP','latency':latency,'loss':0,'gateway_up':True}
            for did,name,ip,dtype,vlan in rows]


def test_r23_requires_two_consecutive_broadcast_storm_observations():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_all_target_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    high={10:{'percent':65,'latency_ms':240}}
    healthy={10:{'percent':20,'latency_ms':10}}
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    evaluate_rules(c,samples,gateways,state,broadcast=healthy)
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R23' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R23 must not combine non-consecutive storm observations')
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R23' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R23 should fire after two consecutive storm observations')
    print('R23 consecutive broadcast confirmation: PASS')



test_r23_requires_two_consecutive_broadcast_storm_observations()


def test_r23_failed_telemetry_breaks_broadcast_confirmation_streak():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_all_target_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    high={10:{'percent':65,'latency_ms':240}}
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    evaluate_rules(c,samples,gateways,state,
                   service_results=[('SNMP_BROADCAST','10','ERROR',0,'SNMP timeout')])
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R23' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Failed SNMP telemetry must break the R23 confirmation streak')
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R23' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R23 should fire after two consecutive measured storm observations')
    print('R23 missing telemetry confirmation reset: PASS')


test_r23_failed_telemetry_breaks_broadcast_confirmation_streak()

def test_inactive_target_history_is_cleared_before_reactivation():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    ip='192.168.10.11'
    state={'target:'+ip:{'last':'DOWN','history':['DOWN','DOWN'],'down_streak':2,
                         'latency_streak':0,'loss_streak':0,'flaps':0}}
    gateways={'10':True,'20':True,'30':True,'40':True}
    evaluate_rules(c,[],gateways,state)
    if 'target:'+ip in state:
        raise AssertionError('Inactive target history should be removed from persisted rule state')
    sample={'device_id':3,'name':'Admin-PC1','ip':ip,'device_type':'pc','vlan':10,
            'up':False,'status':'DOWN','latency':None,'loss':100,'gateway_up':True}
    evaluate_rules(c,[sample],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE device_id=3 AND rule_id='R01' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Reactivated target must start a new three-poll confirmation streak')
    print('Inactive/reactivated target history reset: PASS')


test_inactive_target_history_is_cleared_before_reactivation()


def test_r21_missing_telemetry_breaks_consecutive_confirmation():
    c=sqlite3.connect(':memory:')
    c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed)
    for i,d in enumerate(DEVICES,1):
        c.execute('insert into devices(device_id,device_name,ip_address,device_type,vlan_id,status) values(?,?,?,?,?,?)',
                  (i,d.name,d.ip,d.type,d.vlan,'UNKNOWN'))
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'was_down':False,'assigned_ip':None}
    gateways={'10':True,'20':True,'30':True,'40':True}
    state={}
    high={'reachable':True,'inter_latency':250,'intra_latency':10}
    evaluate_rules(c,[sample],gateways,state,cross_vlan=high)
    evaluate_rules(c,[sample],gateways,state,cross_vlan=high)
    evaluate_rules(c,[sample],gateways,state,cross_vlan={})
    if state.get('R21',{}).get('count') != 0:
        raise AssertionError('Missing R21 telemetry must reset the consecutive confirmation count')
    evaluate_rules(c,[sample],gateways,state,cross_vlan=high)
    evaluate_rules(c,[sample],gateways,state,cross_vlan=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R21 must not combine high-latency samples across a missing poll')
    evaluate_rules(c,[sample],gateways,state,cross_vlan=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError('R21 must fire after three consecutive complete high-latency samples')
    print('R21 missing telemetry resets confirmation: PASS')


test_r21_missing_telemetry_breaks_consecutive_confirmation()


def test_r10_detects_only_admin_vlan_isolation_for_three_polls():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    rows=[
        (1,'Main-Router','192.168.10.1','router',10),
        (1,'Main-Router','192.168.20.1','router',20),
        (1,'Main-Router','192.168.30.1','router',30),
        (1,'Main-Router','192.168.40.1','router',40),
        (2,'Core-Switch-SW1','192.168.10.2','core_switch',10),
        (2,'Core-Switch-SW1','192.168.20.2','core_switch',20),
        (2,'Core-Switch-SW1','192.168.30.2','core_switch',30),
        (2,'Core-Switch-SW1','192.168.40.2','core_switch',40),
        (3,'Admin-PC1','192.168.10.11','pc',10),(4,'Admin-PC2','192.168.10.12','pc',10),
        (5,'Lab-PC1','192.168.20.15','pc',20),(6,'Lab-PC2','192.168.20.12','pc',20),
        (7,'Lab-PC3','192.168.20.13','pc',20),(8,'Lab-PC4','192.168.20.14','pc',20),
        (9,'Library-PC1','192.168.30.11','pc',30),(10,'Library-PC2','192.168.30.12','pc',30),
        (11,'Server-PC','192.168.40.11','server',40)]
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for poll in range(3):
        samples=[{'device_id':did,'name':name,'ip':ip,'device_type':dtype,'vlan':vlan,
                  'up':vlan!=10,'status':'UP' if vlan!=10 else 'DOWN',
                  'latency':10 if vlan!=10 else None,'loss':0 if vlan!=10 else 100,
                  'gateway_up':True} for did,name,ip,dtype,vlan in rows]
        evaluate_rules(c,samples,gateways,state)
        active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R10' AND status IN ('open','acknowledged')").fetchone()[0]
        if poll<2 and active: raise AssertionError('R10 must wait for three consecutive isolated VLAN 10 polls')
    if active!=1: raise AssertionError('R10 must fire when only VLAN 10 is down for three polls')
    print('R10 Admin VLAN isolation: PASS')


test_r10_detects_only_admin_vlan_isolation_for_three_polls()


def test_r23_requires_high_latency_on_every_device_in_the_vlan():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_all_target_samples()
    samples[8]['latency']=199.0
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    high={10:{'percent':70,'latency_ms':240}}
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    evaluate_rules(c,samples,gateways,state,broadcast=high)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R23' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R23 must not fire unless every monitored device in the VLAN exceeds 200 ms')
    print('R23 all-devices latency requirement: PASS')


test_r23_requires_high_latency_on_every_device_in_the_vlan()


def test_r03_requires_healthy_vlan_gateways_before_diagnosing_routing_failure():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples(); state={}
    gateways={'10':True,'20':False,'30':True,'40':True}
    for _ in range(4):
        evaluate_rules(c,samples,gateways,state,cross_vlan={'reachable':False})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R03' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R03 must not fire when a VLAN gateway is down')
    print('R03 gateway prerequisite: PASS')


test_r03_requires_healthy_vlan_gateways_before_diagnosing_routing_failure()


def test_r17_requires_dns_server_ip_to_respond_to_ping():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    samples=[dict(x,up=False,status='DOWN') if x['ip']=='192.168.40.11' else x for x in samples]
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state,[('DNS','192.168.40.11 -> college.local','DOWN',1,'lookup failed')])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R17' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R17 must not classify DNS service failure when its server IP is unreachable')
    print('R17 ping prerequisite: PASS')


test_r17_requires_dns_server_ip_to_respond_to_ping()


def _additional_service_rule_fixture():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=[{'device_id':11,'name':'Server-PC','ip':'192.168.40.11','device_type':'server',
              'vlan':40,'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True}]
    return c,samples,{'10':True,'20':True,'30':True,'40':True},{}


def test_r26_https_service_failure_and_recovery():
    c,samples,gateways,state=_additional_service_rule_fixture()
    down=[('HTTP','https://192.168.40.11/health','DOWN',10,'connection refused')]
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R26'").fetchone()[0]:
        raise AssertionError('R26 must wait for two failed polls')
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R26' AND status='open'").fetchone()[0]!=1:
        raise AssertionError('R26 must fire after two HTTPS failures')
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08' AND status='open'").fetchone()[0]:
        raise AssertionError('HTTPS failures must not be duplicated as proposal HTTP R08 faults')
    evaluate_rules(c,samples,gateways,state,[('HTTP','https://192.168.40.11/health','UP',10,'200')])
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R26' AND status='resolved'").fetchone()[0]!=1:
        raise AssertionError('R26 must resolve after successful HTTPS verification')
    print('R26 HTTPS detection/recovery: PASS')


def test_r27_non_http_tcp_service_failure_and_error_is_not_fault():
    c,samples,gateways,state=_additional_service_rule_fixture()
    error=[('TCP','192.168.40.11:22','ERROR',0,'invalid configuration')]
    evaluate_rules(c,samples,gateways,state,error)
    evaluate_rules(c,samples,gateways,state,error)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R27'").fetchone()[0]:
        raise AssertionError('R27 must not treat configuration ERROR as a network outage')
    down=[('TCP','192.168.40.11:22','DOWN',10,'connection refused')]
    evaluate_rules(c,samples,gateways,state,down)
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R27' AND status='open'").fetchone()[0]!=1:
        raise AssertionError('R27 must detect a configured non-HTTP TCP service outage')
    print('R27 TCP detection and ERROR handling: PASS')


def test_r26_mixed_down_and_error_does_not_count_as_network_failure():
    c,samples,gateways,state=_additional_service_rule_fixture()
    mixed=[
        ('HTTP','https://192.168.40.11/health','DOWN',10,'connection refused'),
        ('HTTP','https://192.168.40.11/other','ERROR',0,'local configuration error'),
    ]
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state,mixed)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R26'").fetchone()[0]:
        raise AssertionError('R26 must reset its streak when any matching HTTPS check has a local ERROR')
    down=[('HTTP','https://192.168.40.11/health','DOWN',10,'connection refused')]
    evaluate_rules(c,samples,gateways,state,down)
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R26' AND status='open'").fetchone()[0]!=1:
        raise AssertionError('R26 should fire after two clean consecutive network failures')
    print('R26 local ERROR exclusion: PASS')


def test_r27_mixed_down_and_error_does_not_count_as_network_failure():
    c,samples,gateways,state=_additional_service_rule_fixture()
    mixed=[
        ('TCP','192.168.40.11:22','DOWN',10,'connection refused'),
        ('TCP','192.168.40.11:2222','ERROR',0,'local configuration error'),
    ]
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state,mixed)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R27'").fetchone()[0]:
        raise AssertionError('R27 must reset its streak when any matching TCP check has a local ERROR')
    down=[('TCP','192.168.40.11:22','DOWN',10,'connection refused')]
    evaluate_rules(c,samples,gateways,state,down)
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R27' AND status='open'").fetchone()[0]!=1:
        raise AssertionError('R27 should fire after two clean consecutive network failures')
    print('R27 local ERROR exclusion: PASS')


def test_r28_snmp_agent_failure_requires_two_polls_and_recovers():
    c,samples,gateways,state=_additional_service_rule_fixture()
    down=[('SNMP','192.168.40.11','DOWN',10,'timeout')]
    evaluate_rules(c,samples,gateways,state,down)
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status='open'").fetchone()[0]!=1:
        raise AssertionError('R28 must fire after two failed SNMP agent queries')
    evaluate_rules(c,samples,gateways,state,[('SNMP','192.168.40.11','UP',10,'sysDescr response')])
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status='resolved'").fetchone()[0]!=1:
        raise AssertionError('R28 must resolve after successful SNMP query')
    print('R28 SNMP detection/recovery: PASS')


test_r26_https_service_failure_and_recovery()
test_r27_non_http_tcp_service_failure_and_error_is_not_fault()
test_r28_snmp_agent_failure_requires_two_polls_and_recovers()
test_r26_mixed_down_and_error_does_not_count_as_network_failure()
test_r27_mixed_down_and_error_does_not_count_as_network_failure()


def test_service_extensions_do_not_duplicate_http_rules_or_accumulate_across_host_outage():
    c,samples,gateways,state=_additional_service_rule_fixture()
    http_only=[('HTTP','http://192.168.40.11/health','DOWN',10,'503')]
    tcp_web=[('TCP','192.168.40.11:80','DOWN',10,'refused')]
    tcp_tls=[('TCP','192.168.40.11:443','DOWN',10,'refused')]
    for _ in range(2):
        evaluate_rules(c,samples,gateways,state,http_only+tcp_web+tcp_tls)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R26','R27')").fetchone()[0]:
        raise AssertionError('HTTP/80 and HTTPS/443 TCP duplicates must not trigger R26/R27')
    down=[('TCP','192.168.40.11:22','DOWN',10,'refused')]
    evaluate_rules(c,samples,gateways,state,down)
    samples[0].update(up=False,status='DOWN')
    evaluate_rules(c,samples,gateways,state,down)
    samples[0].update(up=True,status='UP')
    evaluate_rules(c,samples,gateways,state,down)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R27' AND status='open'").fetchone()[0]
    if active:
        raise AssertionError('R27 failure streak must restart after the monitored host becomes unreachable')
    print('Service-rule overlap and host-outage reset: PASS')


test_service_extensions_do_not_duplicate_http_rules_or_accumulate_across_host_outage()


def test_r08_error_and_host_outage_break_consecutive_failure_streak():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True}
    gateways={'10':True,'20':True,'30':True,'40':True}
    state={}
    down=('HTTP','http://192.168.10.11/health','DOWN',1,'503')
    error=('HTTP','http://192.168.10.11/health','ERROR',0,'local check error')
    evaluate_rules(c,[sample],gateways,state,[down])
    evaluate_rules(c,[sample],gateways,state,[error])
    evaluate_rules(c,[sample],gateways,state,[down])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('An ERROR poll must break the R08 consecutive failure streak')
    sample.update(up=False,status='DOWN')
    evaluate_rules(c,[sample],gateways,state,[down])
    sample.update(up=True,status='UP')
    evaluate_rules(c,[sample],gateways,state,[down])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('A host outage must break the R08 consecutive failure streak')
    evaluate_rules(c,[sample],gateways,state,[down])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R08' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError('R08 must fire after two consecutive failed HTTP checks on a reachable host')
    print('R08 consecutive-failure reset on ERROR/host outage: PASS')


test_r08_error_and_host_outage_break_consecutive_failure_streak()


def test_r01_requires_exact_full_packet_loss():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':False,'status':'DOWN','latency':None,'loss':99.9,'gateway_up':True}
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for loss in (99.9,99.9,100.0):
        sample['loss']=loss
        evaluate_rules(c,[sample],gateways,state)
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01'").fetchone()[0]
    if count:
        raise AssertionError('Partial-loss polls must not count toward R01 full-loss persistence')
    sample['loss']=100.0
    for _ in range(2): evaluate_rules(c,[sample],gateways,state)
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01'").fetchone()[0]
    if count != 1:
        raise AssertionError('R01 must fire after three consecutive 100% loss polls')
    print('R01 exact 100% packet-loss threshold: PASS')


def test_r14_is_limited_to_end_devices_not_router_or_core_switch():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':1,'name':'Main-Router','ip':'192.168.10.1','device_type':'router',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,'gateway_up':True}
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for status in ('DOWN','UP','DOWN','UP','DOWN'):
        sample.update(up=status=='UP',status=status,loss=0 if status=='UP' else 100)
        evaluate_rules(c,[sample],gateways,state)
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R14'").fetchone()[0]
    if count:
        raise AssertionError('R14 covers end-device flapping; infrastructure interfaces belong to R20')
    print('R14 end-device-only scope: PASS')


test_r01_requires_exact_full_packet_loss()
test_r14_is_limited_to_end_devices_not_router_or_core_switch()


def test_r22_requires_zero_loss_ping_and_failed_tcp_port_80():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':10,'gateway_up':True}
    gateways={'10':True,'20':True,'30':True,'40':True}
    state={}
    down=('TCP','192.168.10.11:80','DOWN',1,'connection refused')
    for _ in range(2): evaluate_rules(c,[sample],gateways,state,[down])
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R22'").fetchone()[0]
    if count:
        raise AssertionError('R22 requires a fully healthy ping with 0% packet loss')
    sample['loss']=0
    http_5xx=('HTTP','http://192.168.10.11/health','DOWN',1,'503')
    for _ in range(2): evaluate_rules(c,[sample],gateways,state,[http_5xx])
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R22'").fetchone()[0]
    if count:
        raise AssertionError('An HTTP response failure is not proof that TCP port 80 connection failed')
    for _ in range(2): evaluate_rules(c,[sample],gateways,state,[down])
    count=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R22' AND status='open'").fetchone()[0]
    if count != 1:
        raise AssertionError('R22 must detect two failed TCP/80 checks while ICMP has 0% loss')
    print('R22 specific healthy-ping/TCP-80 condition: PASS')


test_r22_requires_zero_loss_ping_and_failed_tcp_port_80()




def test_severity_policy_and_fault_history_keep_exact_tiers():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    expected_seed={
        'R01':'Critical','R02':'Critical','R03':'Major','R04':'Warning',
        'R05':'Warning','R06':'Critical','R07':'Major','R08':'Major',
        'R09':'Critical','R10':'Minor','R11':'Major','R12':'Major',
        'R13':'Critical','R14':'Warning','R15':'Major','R16':'Critical',
        'R17':'Major','R18':'Major','R19':'Warning','R20':'Warning',
        'R21':'Warning','R22':'Major','R23':'Critical','R24':'Major',
        'R25':'Warning',
    }
    actual=dict(c.execute(
        "SELECT rule_id,severity FROM rules WHERE rule_id BETWEEN 'R01' AND 'R25'"
    ).fetchall())
    if actual != expected_seed:
        raise AssertionError(f'Rule severity metadata mismatch: {actual}')
    sample={'device_id':3,'name':'Admin-PC1','ip':'192.168.10.11','device_type':'pc',
            'vlan':10,'up':False,'status':'DOWN','latency':None,'loss':100,'gateway_up':True}
    state={}; gateways={'10':True,'20':True,'30':True,'40':True}
    for _ in range(3): evaluate_rules(c,[sample],gateways,state)
    fault_severity=c.execute(
        "SELECT severity FROM faults WHERE rule_id='R01' AND device_id=3"
    ).fetchone()[0]
    history_severity=c.execute(
        "SELECT severity FROM fault_history WHERE event_type='Fault Detected' AND device_id=3"
    ).fetchone()[0]
    if (fault_severity,history_severity) != ('Minor','Minor'):
        raise AssertionError(f'Single-PC fault and history severity must both be Minor: {(fault_severity,history_severity)}')
    c.close()
    print('Severity policy and exact fault-history tiers: PASS')


test_severity_policy_and_fault_history_keep_exact_tiers()


def test_r02_shared_gateway_fault_does_not_duplicate_or_stick_after_resolve():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    c.execute("INSERT INTO faults(device_id,rule_id,severity,status,evidence) VALUES (5,'R02','Critical','open','Gateway unavailable after verified resolve')")
    samples=_canonical_endpoint_samples()
    state={}
    gateways={'10':False,'20':False,'30':False,'40':False}
    for _ in range(3): evaluate_rules(c,samples,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R02' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError(f'R02 must not duplicate an existing shared gateway fault: {active}')
    gateways={'10':True,'20':True,'30':True,'40':True}
    evaluate_rules(c,samples,gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R02' AND status IN ('open','acknowledged')").fetchone()[0]
    status=c.execute("SELECT status FROM faults WHERE rule_id='R02'").fetchone()[0]
    if active or status != 'resolved':
        raise AssertionError(f'Recovered gateway must resolve R02 even when its device_id differs: {status}/{active}')
    history=c.execute("SELECT COUNT(*) FROM fault_history WHERE device_id=5 AND event_type='Fault Resolved'").fetchone()[0]
    if history != 1:
        raise AssertionError(f'Expected one resolution event against the affected device, got {history}')
    c.close()
    print('R02 shared gateway duplicate prevention and recovery: PASS')


test_r02_shared_gateway_fault_does_not_duplicate_or_stick_after_resolve()


def test_non_r01_recovery_is_recorded_as_a_separate_lifecycle_event():
    from rule_engine import _resolve
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    c.execute("INSERT INTO faults(device_id,rule_id,severity,status,evidence) VALUES (3,'R10','Critical','open','Admin VLAN isolated')")
    _resolve(c,'R10',3,'Admin VLAN targets recovered')
    events=[row[0] for row in c.execute(
        "SELECT event_type FROM fault_history WHERE device_id=3 ORDER BY alert_id"
    ).fetchall()]
    if events != ['Fault Resolved','Condition Recovered']:
        raise AssertionError(f'Expected distinct resolution and recovery events, got {events}')
    c.close()
    print('Non-R01 recovery lifecycle event separation: PASS')


test_non_r01_recovery_is_recorded_as_a_separate_lifecycle_event()


def test_r26_r27_missing_check_poll_breaks_failure_streak():
    c,samples,gateways,state=_additional_service_rule_fixture()
    https=('HTTP','https://192.168.40.11/health','DOWN',10,'connection refused')
    tcp=('TCP','192.168.40.11:22','DOWN',10,'connection refused')
    evaluate_rules(c,samples,gateways,state,[https,tcp])
    evaluate_rules(c,samples,gateways,state,[])
    evaluate_rules(c,samples,gateways,state,[https,tcp])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R26','R27') AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('A poll with no matching configured service check must break R26/R27 failure streaks')
    evaluate_rules(c,samples,gateways,state,[https,tcp])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R26','R27') AND status='open'").fetchone()[0]
    if active != 2:
        raise AssertionError(f'R26/R27 should fire only after two consecutive failed checks, got {active}')
    print('R26/R27 missing-check consecutive-poll reset: PASS')


def test_r28_matches_snmp_label_to_host_and_resets_nonconsecutive_failures():
    c,samples,gateways,state=_additional_service_rule_fixture()
    labelled_down=('SNMP','Server-Agent','DOWN',10,'SNMP_HOST=192.168.40.11; timeout')
    evaluate_rules(c,samples,gateways,state,[labelled_down])
    evaluate_rules(c,samples,gateways,state,[])
    evaluate_rules(c,samples,gateways,state,[labelled_down])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('A missing SNMP poll must break R28 consecutive failure history')
    evaluate_rules(c,samples,gateways,state,[labelled_down])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status='open'").fetchone()[0]
    if active != 1:
        raise AssertionError('R28 must associate a custom SNMP label with its SNMP_HOST IP and fire after two failures')
    evaluate_rules(c,samples,gateways,state,[('SNMP','Server-Agent','ERROR',0,'SNMP_HOST=192.168.40.11; local configuration error')])
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status IN ('open','acknowledged')").fetchone()[0]
    if active != 1:
        raise AssertionError('A configuration ERROR must not resolve an existing R28 fault')
    evaluate_rules(c,samples,gateways,state,[('SNMP','Server-Agent','UP',10,'SNMP_HOST=192.168.40.11; sysDescr response')])
    resolved=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status='resolved'").fetchone()[0]
    if resolved != 1:
        raise AssertionError('A successful SNMP query must resolve R28')
    print('R28 custom-label association, streak reset and recovery: PASS')


test_r26_r27_missing_check_poll_breaks_failure_streak()
test_r28_matches_snmp_label_to_host_and_resets_nonconsecutive_failures()


def test_r16_missing_arp_poll_breaks_duplicate_ip_history():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    first={'192.168.10.11':['aa:aa:aa:aa:aa:aa']}
    second={'192.168.10.11':['bb:bb:bb:bb:bb:bb']}
    evaluate_rules(c,samples,gateways,state,arp_map=first)
    evaluate_rules(c,samples,gateways,state,arp_map={})
    evaluate_rules(c,samples,gateways,state,arp_map=second)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R16' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Missing ARP telemetry must break R16 consecutive-poll history')
    evaluate_rules(c,samples,gateways,state,arp_map=first)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R16' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R16 should fire after two consecutive conflicting MAC observations')
    print('R16 missing ARP poll reset: PASS')


def test_r17_missing_dns_poll_breaks_failure_streak():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    failed=[('DNS','192.168.40.11 -> college.local','DOWN',1,'lookup failed')]
    evaluate_rules(c,samples,gateways,state,failed)
    evaluate_rules(c,samples,gateways,state,[])
    evaluate_rules(c,samples,gateways,state,failed)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R17' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Missing DNS telemetry must break R17 consecutive-failure history')
    evaluate_rules(c,samples,gateways,state,failed)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R17' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R17 should fire after two consecutive failed DNS checks')
    print('R17 missing DNS poll reset: PASS')


def test_r19_missing_cpu_poll_breaks_high_cpu_streak():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    sample={'device_id':1,'name':'Main-Router','ip':'192.168.10.1','device_type':'router',
            'vlan':10,'up':True,'status':'UP','latency':10,'loss':0,
            'gateway_up':True,'snmp_cpu':90}
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    evaluate_rules(c,[sample],gateways,state)
    evaluate_rules(c,[sample],gateways,state)
    evaluate_rules(c,[dict(sample,snmp_cpu=None)],gateways,state)
    evaluate_rules(c,[sample],gateways,state)
    evaluate_rules(c,[sample],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Missing CPU telemetry must break R19 consecutive-high history')
    evaluate_rules(c,[sample],gateways,state)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R19' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R19 should fire after three consecutive high CPU readings')
    print('R19 missing CPU poll reset: PASS')


def test_r20_missing_interface_poll_breaks_flapping_history():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    for status in ('UP','DOWN'):
        evaluate_rules(c,samples,gateways,state,interface_states={'GigabitEthernet0/1':status})
    evaluate_rules(c,samples,gateways,state,interface_states={})
    for status in ('UP','DOWN','UP'):
        evaluate_rules(c,samples,gateways,state,interface_states={'GigabitEthernet0/1':status})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R20' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Missing interface telemetry must break R20 flapping history')
    for status in ('DOWN','UP'):
        evaluate_rules(c,samples,gateways,state,interface_states={'GigabitEthernet0/1':status})
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R20' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R20 should fire after five consecutive measured state samples with over three changes')
    print('R20 missing interface poll reset: PASS')


test_r16_missing_arp_poll_breaks_duplicate_ip_history()
test_r17_missing_dns_poll_breaks_failure_streak()
test_r19_missing_cpu_poll_breaks_high_cpu_streak()
test_r20_missing_interface_poll_breaks_flapping_history()


def test_r21_requires_three_consecutive_slow_cross_vlan_measurements_and_recovers():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    slow={'reachable':True,'inter_latency':250,'intra_latency':10}
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('R21 must wait for three consecutive slow measurements')
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status IN ('open','acknowledged')").fetchone()[0]
    if active!=1:
        raise AssertionError('R21 should fire on the third consecutive slow measurement')
    healthy={'reachable':True,'inter_latency':80,'intra_latency':10}
    evaluate_rules(c,samples,gateways,state,cross_vlan=healthy)
    resolved=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status='resolved'").fetchone()[0]
    if resolved!=1:
        raise AssertionError('R21 should resolve when inter-VLAN latency returns below threshold')
    print('R21 three-poll threshold and recovery: PASS')


def test_r21_missing_measurement_or_unhealthy_gateways_breaks_streak():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=_canonical_endpoint_samples()
    gateways={'10':True,'20':True,'30':True,'40':True}; state={}
    slow={'reachable':True,'inter_latency':250,'intra_latency':10}
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    evaluate_rules(c,samples,gateways,state,cross_vlan={'reachable':True,'inter_latency':None,'intra_latency':10})
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('Missing latency data must break the R21 consecutive-poll streak')
    unhealthy=dict(gateways); unhealthy['20']=False
    evaluate_rules(c,samples,unhealthy,state,cross_vlan=slow)
    evaluate_rules(c,samples,gateways,state,cross_vlan=slow)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R21' AND status IN ('open','acknowledged')").fetchone()[0]
    if active:
        raise AssertionError('An unhealthy gateway poll must break the R21 streak')
    print('R21 missing-data and gateway-prerequisite resets: PASS')


test_r21_requires_three_consecutive_slow_cross_vlan_measurements_and_recovers()
test_r21_missing_measurement_or_unhealthy_gateways_breaks_streak()


def test_r28_mixed_down_and_error_does_not_count_as_network_failure():
    c,samples,gateways,state=_additional_service_rule_fixture()
    mixed=[
        ('SNMP','Server-Agent','DOWN',10,'SNMP_HOST=192.168.40.11; timeout'),
        ('SNMP_CPU','192.168.40.11','ERROR',0,'local configuration/tool error'),
    ]
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state,mixed)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28'").fetchone()[0]:
        raise AssertionError('R28 must reset its streak when any matching SNMP check has a local ERROR')
    down=[('SNMP','Server-Agent','DOWN',10,'SNMP_HOST=192.168.40.11; timeout')]
    evaluate_rules(c,samples,gateways,state,down)
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28' AND status='open'").fetchone()[0]!=1:
        raise AssertionError('R28 should fire after two clean consecutive SNMP network failures')
    print('R28 mixed local ERROR exclusion: PASS')


test_r28_mixed_down_and_error_does_not_count_as_network_failure()


def test_r08_r22_mixed_down_and_error_do_not_count_as_network_failure():
    c,samples,gateways,state=_additional_service_rule_fixture()
    mixed=[
        ('HTTP','http://192.168.40.11/health','DOWN',10,'HTTP connection failed'),
        ('HTTP','http://Server-PC/status','ERROR',0,'local configuration/tool error'),
        ('TCP','192.168.40.11:80','DOWN',10,'connection refused'),
        ('TCP','192.168.40.11:80','ERROR',0,'local configuration/tool error'),
        ('TCP','192.168.40.11:8080','ERROR',0,'local configuration/tool error'),
    ]
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state,mixed)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R08','R22')").fetchone()[0]:
        raise AssertionError('R08/R22 must reset their streaks when matching service checks include a local ERROR')
    clean_down=[
        ('HTTP','http://192.168.40.11/health','DOWN',10,'HTTP connection failed'),
        ('TCP','192.168.40.11:80','DOWN',10,'connection refused'),
    ]
    evaluate_rules(c,samples,gateways,state,clean_down)
    evaluate_rules(c,samples,gateways,state,clean_down)
    active=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id IN ('R08','R22') AND status='open'").fetchone()[0]
    if active != 2:
        raise AssertionError(f'R08/R22 should fire after two clean consecutive failures, got {active}')
    print('R08/R22 mixed local ERROR exclusion: PASS')


test_r08_r22_mixed_down_and_error_do_not_count_as_network_failure()


def test_r07_core_switch_outage_does_not_duplicate_r01():
    c=sqlite3.connect(':memory:'); c.execute('PRAGMA foreign_keys=ON')
    c.executescript(schema); c.executescript(seed); _insert_rule_test_devices(c)
    samples=[]
    targets=[
        ('192.168.10.2',10,False),
        ('192.168.20.2',20,True),
        ('192.168.30.2',30,True),
        ('192.168.40.2',40,True),
    ]
    for ip,vlan,up in targets:
        samples.append({
            'device_id':2,'name':'Core-Switch-SW1','ip':ip,
            'device_type':'core_switch','vlan':vlan,'up':up,
            'status':'UP' if up else 'DOWN','latency':10 if up else None,
            'loss':0 if up else 100,'sent':10,'received':10 if up else 0,
            'gateway_up':True,'was_down':False,'assigned_ip':None,
        })
    gateways={'10':True,'20':True,'30':True,'40':True}
    state={}
    for _ in range(3):
        evaluate_rules(c,samples,gateways,state)
    r07=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R07'").fetchone()[0]
    r01=c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R01'").fetchone()[0]
    if (r07,r01)!=(1,0):
        raise AssertionError(f'Core-switch outage should create R07 only, got R07={r07}, R01={r01}')
    print('R07 core-switch diagnosis does not duplicate generic R01: PASS')


test_r07_core_switch_outage_does_not_duplicate_r01()


def test_r28_includes_snmp_interface_agent_failures():
    c,samples,gateways,state=_additional_service_rule_fixture()
    down=[('SNMP_INTERFACE','Server-Interface','DOWN',10,
           'SNMP_HOST=192.168.40.11; SNMP query timed out')]
    evaluate_rules(c,samples,gateways,state,down)
    if c.execute("SELECT COUNT(*) FROM faults WHERE rule_id='R28'").fetchone()[0]:
        raise AssertionError('R28 must wait for two consecutive SNMP interface-query failures')
    evaluate_rules(c,samples,gateways,state,down)
    fault=c.execute(
        "SELECT device_id FROM faults WHERE rule_id='R28' AND status='open'"
    ).fetchone()
    if fault != (11,):
        raise AssertionError(f'R28 must associate an SNMP interface failure with its agent device, got {fault}')
    print('R28 SNMP interface-agent failure detection: PASS')


test_r28_includes_snmp_interface_agent_failures()

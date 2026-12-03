# devices.py - FINAL FIXED - Matches Real Linux + EVE + Proposal
# Total Devices = 12 (1 Router + 1 Switch + 1 Monitoring-Node + 1 Server + 8 PCs)
# Total VPCS Hosts = 9 (8 PCs + 1 Server-PC)
# Total Ping Targets = 17 (Router 4 + Switch 4 + 9 VPCS Hosts)
# Monitoring-Node khud ko ping NAHI karta, is liye wo 17 me count NAHI hota
from dataclasses import dataclass, field

@dataclass
class Interface:
    ip: str
    vlan: int
    service: str

@dataclass
class Device:
    name: str
    type: str
    ip: str
    vlan: int
    interfaces: list = field(default_factory=list)

    def get(self, key, default=None):
        mapping = {
            "device": self.name,
            "name": self.name,
            "device_name": self.name,
            "host": self.name,
            "ip": self.ip,
            "ip_address": self.ip,
            "type": self.type,
            "device_type": self.type,
            "vlan": self.vlan,
            "vlan_id": self.vlan,
            "location": self.name,
            "interface": "",
        }
        return mapping.get(key, default)

    def __getitem__(self, key):
        return self.get(key)

# Asli Linux - Kal wali setting, isko mat chherna
# Linux (ens3) = 192.168.20.11/24, Static, VLAN 20 access port
MONITOR_SELF_IP = "192.168.20.11"

DEVICES = [
    Device("Main-Router", "router", "192.168.10.1", 10, [
        Interface("192.168.10.1", 10, "Main-GW-VLAN10"),
        Interface("192.168.20.1", 20, "Main-GW-VLAN20"),
        Interface("192.168.30.1", 30, "Main-GW-VLAN30"),
        Interface("192.168.40.1", 40, "Main-GW-VLAN40"),
    ]),
    Device("Core-Switch-SW1", "core_switch", "192.168.10.2", 10, [
        Interface("192.168.10.2", 10, "Core-SW-VLAN10"),
        Interface("192.168.20.2", 20, "Core-SW-VLAN20"),
        Interface("192.168.30.2", 30, "Core-SW-VLAN30"),
        Interface("192.168.40.2", 40, "Core-SW-VLAN40"),
    ]),
    Device("Monitoring-Node", "monitor", "192.168.20.11", 20, []),
    Device("Server-PC", "server", "192.168.40.11", 40, []),
    Device("Admin-PC1", "host", "192.168.10.11", 10, []),
    Device("Admin-PC2", "host", "192.168.10.12", 10, []),
    # Lab-PC1 pehle 20.11 tha, jo Monitoring-Node se clash karta tha
    # Is liye isko 20.15 kar diya hai - EVE me bhi VPCS ki IP 20.15 karni hai
    Device("Lab-PC1", "host", "192.168.20.15", 20, []),
    Device("Lab-PC2", "host", "192.168.20.12", 20, []),
    Device("Lab-PC3", "host", "192.168.20.13", 20, []),
    Device("Lab-PC4", "host", "192.168.20.14", 20, []),
    Device("Library-PC1", "host", "192.168.30.11", 30, []),
    Device("Library-PC2", "host", "192.168.30.12", 30, []),
]

# monitor_v2.py / app.py ke liye
FLAT_TARGETS = [
    {
        "device": d.name,
        "name": d.name,
        "device_name": d.name,
        "host": d.name,
        "ip": d.ip,
        "ip_address": d.ip,
        "type": d.type,
        "device_type": d.type,
        "vlan": d.vlan,
        "vlan_id": d.vlan,
        "location": d.name,
        "interface": "",
    }
    for d in DEVICES
]

# Asli Ping Targets = 17 - Monitoring-Node ko exclude karke
# Router 4 + Switch 4 + 9 VPCS = 17
def get_ping_targets():
    targets = []
    for d in DEVICES:
        if d.name == "Monitoring-Node":
            continue
        if d.interfaces:
            for iface in d.interfaces:
                targets.append({"device": d.name, "ip": iface.ip, "vlan": iface.vlan, "service": iface.service})
        else:
            targets.append({"device": d.name, "ip": d.ip, "vlan": d.vlan, "service": ""})
    return targets

# Check: len(get_ping_targets()) == 17 hona chahiye
# Check: Koi duplicate IP nahi honi chahiye

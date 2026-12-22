//! SAMPLE fixture snapshot (labelled SAMPLE in GUI), identical schema.
pub const SAMPLE_JSON: &str = r#"{
 "schema": "forgesimulator-snapshot/1",
 "snapshot_id": "m2-sample",
 "export_timestamp": 1766000000,
 "exporter_version": "fixture/1",
 "devices": [
  {
   "id": "leaf-1",
   "vendor": "eos",
   "version": "4.36",
   "collected_at": 1766000000,
   "config": "hostname leaf-1\nvlan 10\ninterface Ethernet1\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n no shutdown\ninterface Vlan10\n ip address 10.20.10.1 255.255.255.0\n no shutdown\ninterface Vlan20\n ip address 10.20.20.1 255.255.255.0\n no shutdown\nip route 10.30.0.0 255.255.255.0 10.20.10.254\ninterface Ethernet2\n switchport mode access\n switchport access vlan 10\n no shutdown\nrouter bgp 65001\n bgp router-id 10.20.10.1\n neighbor 10.20.10.254 remote-as 65002\n network 10.20.20.0 mask 255.255.255.0\n",
   "interfaces": [
    {
     "name": "Et1",
     "oper": "up"
    },
    {
     "name": "Vlan10",
     "oper": "up"
    },
    {
     "name": "Vlan20",
     "oper": "up"
    },
    {
     "name": "Ethernet2",
     "oper": "up"
    }
   ],
   "neighbours": [],
   "arp": [],
   "mac": [],
   "routes": [
    {
     "source": "connected",
     "prefix": "10.20.10.0/24",
     "table": "rib"
    },
    {
     "source": "local",
     "prefix": "10.20.10.1/32",
     "table": "rib"
    },
    {
     "source": "connected",
     "prefix": "10.20.20.0/24",
     "table": "rib"
    },
    {
     "source": "local",
     "prefix": "10.20.20.1/32",
     "table": "rib"
    },
    {
     "source": "static",
     "prefix": "10.30.0.0/24",
     "table": "rib"
    }
   ]
  },
  {
   "id": "core-1",
   "vendor": "ios-xe",
   "version": "17.9",
   "collected_at": 1766000000,
   "config": "hostname core-1\ninterface GigabitEthernet0/1\n no switchport\n ip address 10.20.10.254 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/2\n no switchport\n ip address 10.30.0.1 255.255.255.0\n no shutdown\nip route 10.20.20.0 255.255.255.0 10.20.10.1\nrouter bgp 65002\n bgp router-id 10.20.10.254\n neighbor 10.20.10.1 remote-as 65001\n network 10.30.0.0 mask 255.255.255.0\n",
   "interfaces": [
    {
     "name": "Gi0/1",
     "oper": "up"
    },
    {
     "name": "Gi0/2",
     "oper": "up"
    }
   ],
   "neighbours": [],
   "arp": [],
   "mac": [],
   "routes": [
    {
     "source": "connected",
     "prefix": "10.20.10.0/24",
     "table": "rib"
    },
    {
     "source": "local",
     "prefix": "10.20.10.254/32",
     "table": "rib"
    },
    {
     "source": "connected",
     "prefix": "10.30.0.0/24",
     "table": "rib"
    },
    {
     "source": "local",
     "prefix": "10.30.0.1/32",
     "table": "rib"
    },
    {
     "source": "static",
     "prefix": "10.20.20.0/24",
     "table": "rib"
    }
   ]
  },
  {
   "id": "branch-1",
   "vendor": "junos",
   "version": "23.4",
   "collected_at": 1766000000,
   "config": "set system host-name branch-1\nset interfaces ge-0/0/0 unit 0 family inet address 10.40.0.2/24\nset interfaces irb unit 30 family inet address 10.40.30.1/24\nset vlans users vlan-id 30\nset routing-options static route 0.0.0.0/0 next-hop 10.40.0.1\nset protocols ospf area 0.0.0.0 interface ge-0/0/0\nset routing-options autonomous-system 65003\n",
   "interfaces": [
    {
     "name": "ge-0/0/0",
     "oper": "up"
    },
    {
     "name": "irb.30",
     "oper": "up"
    }
   ],
   "neighbours": [],
   "arp": [],
   "mac": [],
   "routes": []
  },
  {
   "id": "fw-1",
   "vendor": "fortios",
   "version": "7.4.9",
   "collected_at": 1766000000,
   "config": "config system global\n set hostname fw-1\nend\nconfig system interface\n edit \"port1\"\n  set ip 10.40.0.1 255.255.255.0\n  set role lan\n next\n edit \"port2\"\n  set ip 10.50.0.1 255.255.255.0\n  set role wan\n next\nend\nconfig router static\n edit 1\n  set dst 10.40.30.0 255.255.255.0\n  set gateway 10.40.0.2\n  set distance 10\n next\nend\nconfig firewall policy\n edit 1\n  set srcintf \"port1\"\n  set dstintf \"port2\"\n  set srcaddr \"all\"\n  set dstaddr \"all\"\n  set service \"ALL\"\n  set action accept\n next\nend\n",
   "interfaces": [
    {
     "name": "port1",
     "oper": "up"
    },
    {
     "name": "port2",
     "oper": "up"
    }
   ],
   "neighbours": [],
   "arp": [],
   "mac": [],
   "routes": []
  }
 ],
 "topology_evidence": [
  {
   "device": "leaf-1",
   "interface": "Ethernet1",
   "neighbour_device": "core-1",
   "neighbour_interface": "GigabitEthernet0/1",
   "kind": "physical"
  },
  {
   "device": "core-1",
   "interface": "GigabitEthernet0/1",
   "neighbour_device": "leaf-1",
   "neighbour_interface": "Ethernet1",
   "kind": "physical"
  },
  {
   "device": "branch-1",
   "interface": "ge-0/0/0",
   "neighbour_device": "fw-1",
   "neighbour_interface": "port1",
   "kind": "physical"
  },
  {
   "device": "fw-1",
   "interface": "port1",
   "neighbour_device": "branch-1",
   "neighbour_interface": "ge-0/0/0",
   "kind": "physical"
  }
 ],
 "hosts": [
  {
   "id": "host-a",
   "ip": "10.20.10.15",
   "vlan": 10,
   "device": "leaf-1",
   "iface": "Ethernet2"
  },
  {
   "id": "app-server",
   "ip": "10.30.0.25"
  },
  {
   "id": "host-c",
   "ip": "10.40.30.15",
   "vlan": 30
  }
 ],
 "management": {
  "sources": [
   "10.30.0.10"
  ],
  "fallback_local": true,
  "vrf": "default"
 }
}"#;

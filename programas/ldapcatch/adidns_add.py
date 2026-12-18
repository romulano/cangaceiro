#!/usr/bin/env python3
import sys, struct, socket
from ldap3 import Server, Connection, ALL, MODIFY_ADD
def dns_a_record(ip):
    data = socket.inet_aton(ip)
    rtype=1; ver=5; rank=0xf0; flags=0; serial=0; ttl=3600; reserved=0; ts=0
    rec = struct.pack('<HHBBIIII', len(data), rtype, ver, rank, flags, serial, reserved, ts)
    rec = struct.pack('<H', len(data)) + struct.pack('<H', rtype) + bytes([ver, rank]) + struct.pack('<H', flags) + struct.pack('>I', serial) + struct.pack('>I', ttl) + struct.pack('<I', reserved) + struct.pack('<I', ts)
    return rec + data
dc=sys.argv[1]; user=sys.argv[2]; pw=sys.argv[3]; name=sys.argv[4]; ip=sys.argv[5]
zone='reinforcement.local'
base=f"DC=DomainDnsZones,DC=reinforcement,DC=local"
node_dn=f"DC={name},DC={zone},CN=MicrosoftDNS,DC=DomainDnsZones,DC=reinforcement,DC=local"
s=Server(dc, get_info=ALL)
c=Connection(s, user=f"reinforcement.local\\{user}", password=pw, authentication='NTLM')
if not c.bind():
    print("bind fail:", c.result); sys.exit(1)
print("bind ok")
rec=dns_a_record(ip)
attrs={'objectClass':['top','dnsNode'],'dnsRecord':[rec],'dNSTombstoned':False}
ok=c.add(node_dn, ['top','dnsNode'], {'dnsRecord':[rec]})
print("add:", ok, c.result.get('description'), c.result.get('message','')[:120])

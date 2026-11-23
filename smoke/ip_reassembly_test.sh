#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

. $(dirname $0)/_init.sh

port_add p0
grcli address add 172.16.0.1/24 iface p0

netns_add n0
move_to_netns x-p0 n0
ip -n n0 addr add 172.16.0.2/24 dev x-p0

packets() {
	grcli -j stats show software brief zero pattern "$1" | jq ".$1"
}

payload=1800

ip netns exec n0 ping -i0.01 -c3 -n 172.16.0.1
[ "$(packets ip_input_local_reassemble)" -eq 0 ] || fail "whole datagrams were reassembled"

ip netns exec n0 ping -i0.01 -c5 -n -s $payload 172.16.0.1
[ "$(packets ip_input_local_reassemble)" -eq 10 ] || fail "datagrams in 2 fragments not reassembled"

ip -n n0 route add 172.16.0.1/32 dev x-p0 mtu lock 576
ip netns exec n0 ping -i0.01 -c5 -n -s $payload 172.16.0.1
[ "$(packets ip_input_local_reassemble)" -eq 30 ] || fail "datagrams in 4 fragments not reassembled"
ip -n n0 route del 172.16.0.1/32 dev x-p0

if ip netns exec n0 ping -i0.01 -c2 -W1 -n -s 4000 172.16.0.1; then
	fail "a datagram larger than a buffer was answered"
fi
[ "$(packets ip_input_local_reassemble_too_big)" -eq 2 ] || fail "datagrams too big not counted"

tc -n n0 qdisc add dev x-p0 clsact
tc -n n0 filter add dev x-p0 egress protocol ip flower ip_flags frag/nofirstfrag action drop
if ip netns exec n0 ping -i0.01 -c3 -W1 -n -s $payload 172.16.0.1; then
	fail "a datagram without its last fragment was answered"
fi
tc -n n0 qdisc del dev x-p0 clsact
ip netns exec n0 ping -i0.01 -c3 -n -s $payload 172.16.0.1

ip netns exec n0 python3 -c "
import time
from scapy.layers.inet import IP
from scapy.packet import Raw
from scapy.sendrecv import send

def fragment(datagram, index):
    return IP(dst='172.16.0.1', proto=17, id=datagram, flags='MF', frag=index) / Raw(bytes(8))

send([fragment(d, i) for d in range(64) for i in range(7)], verbose=0)
time.sleep(2.5)
send(fragment(63, 7), verbose=0)
"
ip netns exec n0 ping -i0.01 -c3 -n -s $payload 172.16.0.1 ||
	fail "no reassembly after 64 datagrams expired"
[ "$(packets ip_input_local_reassemble_bad_length)" -eq 0 ] || fail "fragments with a bad length"

grcli interface add vrf gr-vrf1
grcli interface add vrf gr-vrf2
for n in 1 2; do
	port_add p$n vrf gr-vrf$n
	grcli address add 172.16.0.1/24 iface p$n
	grcli nexthop add l3 iface p$n address 172.16.0.2 mac 02:00:00:00:00:0$n
	ip link set x-p$n up
done
python3 - $(grcli -j interface show name p1 | jq -r .mac) \
	$(grcli -j interface show name p2 | jq -r .mac) <<'EOF' || fail "fragments of two VRFs were mixed"
import sys
from scapy.layers.inet import ICMP, IP, fragment
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.sendrecv import sendp, sniff

def request(n, mac):
    eth = Ether(src='02:00:00:00:00:0%d' % n, dst=mac)
    ip = IP(src='172.16.0.2', dst='172.16.0.1', id=7)
    return fragment(eth / ip / ICMP() / Raw(bytes([n]) * 56), fragsize=32)

def answered(n, frags):
    port = 'x-p%d' % n
    replies = sniff(
        iface=port, count=1, timeout=2,
        lfilter=lambda p: ICMP in p and p[ICMP].type == 0,
        started_callback=lambda: sendp(frags, iface=port, verbose=0),
    )
    return len(replies) == 1 and replies[0][Raw].load == bytes([n]) * 56

one, two = request(1, sys.argv[1]), request(2, sys.argv[2])
sendp(one[1], iface='x-p1', verbose=0)
sys.exit(not (answered(2, two) and answered(1, one[0])))
EOF

grcli interface add vlan p1.42 parent p1 vlan-id 42 vrf gr-vrf1
python3 - $(grcli -j interface show name p1 | jq -r .mac) <<'EOF' || fail "no reassembly after an interface was deleted"
import subprocess
import sys
from scapy.layers.inet import ICMP, IP, fragment
from scapy.layers.l2 import Dot1Q, Ether
from scapy.packet import Raw
from scapy.sendrecv import sendp, sniff

eth = Ether(src='02:00:00:00:00:01', dst=sys.argv[1])
ip = IP(src='172.16.0.2', dst='172.16.0.1', id=8) / ICMP() / Raw(bytes(56))
sendp(fragment(eth / Dot1Q(vlan=42) / ip, fragsize=32)[0], iface='x-p1', verbose=0)
subprocess.run(['grcli', 'interface', 'del', 'p1.42'], check=True)
replies = sniff(
    iface='x-p1', count=1, timeout=2,
    lfilter=lambda p: ICMP in p and p[ICMP].type == 0,
    started_callback=lambda: sendp(fragment(eth / ip, fragsize=32)[1], iface='x-p1', verbose=0),
)
sys.exit(len(replies) != 1)
EOF

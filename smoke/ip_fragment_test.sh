#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2025 Anthony Harivel
# Test IPv4 fragmentation

. $(dirname $0)/_init.sh

port_add p0
# Set smaller MTU on p1 (egress) to force fragmentation
port_add p1 mtu 1280
grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	ip link set $p mtu 1500
	move_to_netns $p $ns
	ip -n $ns addr add 172.16.$n.2/24 dev $p
	ip -n $ns route add default via 172.16.$n.1
	# Clear PMTU cache to ensure kernel uses interface MTU
	ip -n $ns route flush cache
done

# Test 1: Ping with default packet size (should work without fragmentation)
ip netns exec n0 ping -i0.01 -c3 -n 172.16.1.2

# Test 2: Large packet with DF flag set (should get ICMP fragmentation needed error)
# Send 1260-byte packet with DF=1 (Don't Fragment)
# Packet size: 1260 + 8 (ICMP) + 20 (IP) = 1288 bytes
# Fits in p0 MTU (1500) but exceeds p1 MTU (1280)
# Expected: ICMP Type 3 Code 4 (Fragmentation Needed and DF Set)
ip netns exec n0 ping -i0.01 -c3 -s 1260 -M do -n 172.16.1.2 && fail "ping with DF flag should have failed"

# The error reports the MTU of the egress interface (RFC 1191).
ip netns exec n0 ip route flush cache
out=$(ip netns exec n0 ping -c1 -s 1260 -M do -n 172.16.1.2 2>&1 || true)
echo "$out"
echo "$out" | grep -qF 'mtu = 1280' || fail "MTU not reported in fragmentation needed error"
ip -n n0 route get 172.16.1.2 | grep -qw 'mtu 1280' || fail "path MTU not learned"

# Test 3: Large packet without DF flag (should fragment and succeed)
# Send 1260-byte packet with DF=0 (fragmentation allowed)
# Packet size: 1260 + 8 (ICMP) + 20 (IP) = 1288 bytes
# Fits in p0 MTU (1500) but needs fragmentation for p1 MTU (1280)
# Expected: Packet is fragmented into 2 fragments (1276 + 32 bytes) and ping succeeds
ip netns exec n0 ip route flush cache
ip netns exec n0 ping -i0.01 -c3 -s 1260 -M dont -n 172.16.1.2

# Test 4: run tracepath to do PMTU discovery
ip netns exec n0 ip route flush cache
ip netns exec n0 tracepath -n 172.16.1.2 | tee $tmp/tracepath
grep -qw 'pmtu 1280' $tmp/tracepath || fail "tracepath did not discover the path MTU"

# Test 5: fragmentation needed messages draw from a budget of their own. A
# flood of other ICMP errors (e.g. the TTL exceeded burst of a traceroute)
# must not starve path MTU discovery.
grcli graph config set icmp-error-rate 1 icmp-pmtu-rate 1000
grcli stats reset

# Keep the generic ICMP error budget drained with TTL exceeded for the whole
# duration of the path MTU probe below. ping is not usable here, it gives up
# as soon as the first error comes back.
ip netns exec n0 python3 -c "
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import send

send(IP(dst='172.16.1.2', ttl=1) / UDP(dport=33434), count=1000, inter=0.01, verbose=0)
" &
flood_pid=$!

# Probe only once the generic budget is known to be exhausted.
SECONDS=0
until grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' >/dev/null
do
	[ "$SECONDS" -lt 10 ] || fail "icmp error rate limiting did not drop any packet"
	sleep 0.1
done

ip netns exec n0 ip route flush cache
out=$(ip netns exec n0 ping -c1 -W2 -s 1260 -M do -n 172.16.1.2 2>&1 || true)
echo "$out"
echo "$out" | grep -qF 'mtu = 1280' ||
	fail "fragmentation needed starved by the generic ICMP error budget"

kill_wait $flood_pid 2 || true

grcli graph config set icmp-error-rate 0 icmp-pmtu-rate 0

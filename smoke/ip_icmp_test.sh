#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2024 Christophe Fontaine

. $(dirname $0)/_init.sh

port_add p0
port_add p1
grcli address add 172.16.2.1/24 iface p0
grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
	ip -n $ns addr add 172.16.$n.2/24 dev $p
	ip -n $ns route add default via 172.16.$n.1
done

set -m

ping -i0.1 -c10 -n 172.16.0.2 &
ping -i0.01 -c3 -n 172.16.1.2

fg

# Expect these to fail
grcli route get 1.1.1.1 && fail "unknown destination resolved"
ping -c1 -W1 -n 172.16.1.3 && fail "ping to non-existent host succeeded"

traceroute -N1 -n 172.16.0.2

# Test ICMP error rate limiting
grcli stats reset
grcli graph config set icmp-error-rate 1

# Send a burst of pings to a non-routable destination to trigger ICMP dest
# unreachable errors. Most of them should be rate limited.
pids=""
for _ in {0..20}; do
	ip netns exec n0 ping -q -W 1 -c 1 -n 1.1.1.1 &
	pids="$pids $!"
done
wait $pids || true
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "icmp error rate limiting did not drop any packet"

# Test ICMP echo input rate limiting
grcli stats reset
grcli graph config set icmp-echo-rate 1

# Send a burst of pings to the router local address. Most of them should be
# rate limited.
ip netns exec n0 ping -w 1 -i 0.01 -c 50 -n 172.16.0.1 || true
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "icmp echo input rate limiting did not drop any packet"

# Test received ICMP error rate limiting
grcli stats reset
grcli graph config set icmp-input-error-rate 1

# Inject a burst of ICMP destination unreachable addressed to the router.
ip netns exec n0 python3 -c "
from scapy.layers.inet import ICMP, IP, UDP
from scapy.sendrecv import send

err = IP(dst='172.16.0.1') / ICMP(type=3, code=3)
quoted = IP(src='172.16.0.2', dst='8.8.8.8') / UDP()
send(err / quoted, count=50, verbose=0)
"
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "icmp input error rate limiting did not drop any packet"

# Test ARP input rate limiting
grcli stats reset
grcli graph config set arp-rate 1

pids=""
for _ in {0..20}; do
	ip netns exec n0 arping -q -c1 -w1 -I x-p0 -s 172.16.0.2 172.16.0.1 &
	pids="$pids $!"
done
wait $pids || true
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "arp input rate limiting did not drop any packet"

grcli graph config set icmp-error-rate 0 icmp-echo-rate 0 \
	icmp-input-error-rate 0 arp-rate 0

# Test per-interface ping-ignore flag
grcli interface set port p0 ping-ignore on
grcli stats reset
ip netns exec n0 ping -W 1 -c 3 -n 172.16.0.1 || true
grcli -j stats show software brief pattern ping_ignored |
	jq -e '.ping_ignored > 0' ||
	fail "ping-ignore flag did not drop any echo request"
grcli interface set port p0 ping-ignore off
ip netns exec n0 ping -W 1 -c 1 -n 172.16.0.1 ||
	fail "ping failed after disabling ping-ignore"

# Test per-interface err-ignore flag
grcli interface set port p0 err-ignore on
grcli stats reset
ip netns exec n0 ping -W 1 -c 3 -n 1.1.1.1 || true
grcli -j stats show software brief pattern error_ignored |
	jq -e '.error_ignored > 0' ||
	fail "err-ignore flag did not drop any ICMP error"
grcli interface set port p0 err-ignore off

# No ICMP error is sent about another ICMP error, nor about a fragment other than
# the first one (RFC 1812, section 4.3.2.7). They don't use up the budget of others.
grcli stats reset
grcli graph config set icmp-error-rate 1
ip netns exec n0 python3 -c "
from scapy.layers.inet import ICMP, IP, UDP
from scapy.sendrecv import send

quoted = IP(src='172.16.1.2', dst='172.16.0.2') / UDP()
for icmp_type in 3, 4, 5, 11, 12:
    send(IP(dst='172.16.1.2', ttl=1) / ICMP(type=icmp_type) / quoted, verbose=0)
send(IP(dst='172.16.1.2', ttl=1, proto=17, frag=100) / bytes(64), verbose=0)
"
SECONDS=0
until grcli -j stats show software brief pattern ip_error_ttl_exceeded |
	jq -e '.ip_error_ttl_exceeded == 6' >/dev/null
do
	[ "$SECONDS" -lt 5 ] || fail "packets with a TTL of 1 not received"
	sleep 0.1
done
grcli -j stats show software brief pattern error_ignored |
	jq -e '.error_ignored == 6' ||
	fail "ICMP error sent about an ICMP error or a later fragment"
out=$(ip netns exec n0 ping -W 1 -c 1 -t 1 -n 172.16.1.2 || true)
echo "$out" | grep -qF 'Time to live exceeded' ||
	fail "no ICMP error sent about an echo request"
grcli graph config set icmp-error-rate 0

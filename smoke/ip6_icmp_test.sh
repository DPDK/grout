#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2025 Olivier Gournet

. $(dirname $0)/_init.sh

port_add p0
port_add p1
grcli address add fd00:ba4:0::1/64 iface p0
grcli address add fd00:ba4:1::1/64 iface p1

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
	ip -n $ns addr add fd00:ba4:$n::2/64 dev $p
	ip -n $ns route add default via fd00:ba4:$n::1 dev $p
done

ping6 -i0.1 -c10 -n fd00:ba4:0::2
ping6 -i0.01 -c3 -n fd00:ba4:1::2

# Expect these to fail
grcli route get fd00:baa::1 && fail "unknown destination resolved"
ping6 -c1 -W1 -n fd00:ba4:1::3 && fail "ping to non-existent host succeeded"

traceroute -N1 -n fd00:ba4:1::2

# Test ICMPv6 error rate limiting
grcli stats reset
grcli graph config set icmp-error-rate 1

# Send a burst of pings to a non-routable destination to trigger ICMPv6 dest
# unreachable errors. Most of them should be rate limited.
pids=""
for _ in {0..20}; do
	ip netns exec n0 ping6 -q -W 1 -c 1 -n fd00:baa::1 &
	pids="$pids $!"
done
wait $pids || true
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "icmpv6 error rate limiting did not drop any packet"

# Test ICMPv6 echo input rate limiting
grcli stats reset
grcli graph config set icmp-echo-rate 1

# Send a burst of pings to the router local address. Most of them should be
# rate limited.
ip netns exec n0 ping6 -w 1 -i 0.01 -c 50 -n fd00:ba4:0::1 || true
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "icmpv6 echo input rate limiting did not drop any packet"

# Test received ICMPv6 error rate limiting
grcli stats reset
grcli graph config set icmp-input-error-rate 1

# Inject a burst of ICMPv6 destination unreachable addressed to the router.
ip netns exec n0 python3 -c "
from scapy.layers.inet import UDP
from scapy.layers.inet6 import ICMPv6DestUnreach, IPv6
from scapy.sendrecv import send

err = IPv6(dst='fd00:ba4:0::1') / ICMPv6DestUnreach()
quoted = IPv6(src='fd00:ba4:0::2', dst='fd00:baa::1') / UDP()
send(err / quoted, count=50, verbose=0)
"
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "icmpv6 input error rate limiting did not drop any packet"

# Test NDP input rate limiting
grcli stats reset
grcli graph config set ndp-rate 1

pids=""
for _ in {0..20}; do
	ip netns exec n0 ndisc6 -1 -q -r1 -w1000 -s fd00:ba4:0::2 fd00:ba4:0::1 x-p0 &
	pids="$pids $!"
done
wait $pids || true
grcli -j stats show software brief pattern error_rate_limited |
	jq -e '.error_rate_limited > 0' ||
	fail "ndp input rate limiting did not drop any packet"

grcli graph config set icmp-error-rate 0 icmp-echo-rate 0 \
	icmp-input-error-rate 0 ndp-rate 0

# Test per-interface ping-ignore flag
grcli interface set port p0 ping-ignore on
grcli stats reset
ip netns exec n0 ping6 -W 1 -c 3 -n fd00:ba4:0::1 || true
grcli -j stats show software brief pattern ping_ignored |
	jq -e '.ping_ignored > 0' ||
	fail "ping-ignore flag did not drop any echo request"
grcli interface set port p0 ping-ignore off
ip netns exec n0 ping6 -W 1 -c 1 -n fd00:ba4:0::1 ||
	fail "ping failed after disabling ping-ignore"

# Test per-interface err-ignore flag
grcli interface set port p0 err-ignore on
grcli stats reset
ip netns exec n0 ping6 -W 1 -c 3 -n fd00:baa::1 || true
grcli -j stats show software brief pattern error_ignored |
	jq -e '.error_ignored > 0' ||
	fail "err-ignore flag did not drop any ICMPv6 error"
grcli interface set port p0 err-ignore off

# No ICMPv6 error is sent about another ICMPv6 error, nor about a redirect, also
# behind extension headers (RFC 4443, section 2.4 e). They don't use up the budget
# of others. No error is sent about a packet with more than eight such headers.
grcli stats reset
grcli graph config set icmp-error-rate 1
ip netns exec n0 python3 -c "
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6ND_Redirect,
    ICMPv6PacketTooBig,
    ICMPv6ParamProblem,
    ICMPv6TimeExceeded,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    UDP,
)
from scapy.sendrecv import send

ip = IPv6(dst='fd00:ba4:1::2', hlim=1)
quoted = IPv6(src='fd00:ba4:1::2', dst='fd00:ba4:0::2') / UDP()
send(ip / ICMPv6DestUnreach() / quoted, verbose=0)
send(ip / ICMPv6PacketTooBig() / quoted, verbose=0)
send(ip / ICMPv6TimeExceeded() / quoted, verbose=0)
send(ip / ICMPv6ParamProblem() / quoted, verbose=0)
send(ip / ICMPv6ND_Redirect(), verbose=0)
send(ip / IPv6ExtHdrDestOpt() / IPv6ExtHdrFragment(m=1) / ICMPv6TimeExceeded() / quoted, verbose=0)
for count in 7, 9:
    err = ICMPv6TimeExceeded() / quoted
    for _ in range(count):
        err = IPv6ExtHdrDestOpt() / err
    send(ip / err, verbose=0)
"
SECONDS=0
until grcli -j stats show software brief pattern ip6_error_ttl_exceeded |
	jq -e '.ip6_error_ttl_exceeded == 8' >/dev/null
do
	[ "$SECONDS" -lt 5 ] || fail "packets with a hop limit of 1 not received"
	sleep 0.1
done
grcli -j stats show software brief pattern error_ignored |
	jq -e '.error_ignored == 8' ||
	fail "ICMPv6 error sent about an ICMPv6 error"
out=$(ip netns exec n0 ping6 -W 1 -c 1 -t 1 -n fd00:ba4:1::2 || true)
echo "$out" | grep -qF 'Hop limit' ||
	fail "no ICMPv6 error sent about an echo request"
grcli graph config set icmp-error-rate 0

# A later fragment does not tell what it is a part of, so an error is sent.
grcli stats reset
ip netns exec n0 python3 -c "
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.sendrecv import send

ip = IPv6(dst='fd00:ba4:1::2', hlim=1)
send(ip / IPv6ExtHdrFragment(nh=58, offset=100) / bytes([3] * 64), verbose=0)
"
SECONDS=0
until grcli -j stats show software brief pattern ip6_error_ttl_exceeded |
	jq -e '.ip6_error_ttl_exceeded == 1' >/dev/null
do
	[ "$SECONDS" -lt 5 ] || fail "later fragment with a hop limit of 1 not received"
	sleep 0.1
done
grcli -j stats show software brief pattern error_ignored |
	jq -e '(.error_ignored // 0) == 0' ||
	fail "no ICMPv6 error sent about a later fragment"

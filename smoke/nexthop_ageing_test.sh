#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2025 Robin Jarry

. $(dirname $0)/_init.sh

check_neigh() {
	local ip="$1"
	local expect_reacheable="$2"
	local attempts=25
	while [ "$attempts" -gt 0 ]; do
		grcli -j neigh show | jq -e --arg a "$ip" '.[] | select(.addr == $a and .state == "reachable")'
		local result=$?

		if [ "$expect_reacheable" = "true" ] && [ "$result" -eq 0 ]; then
			return 0
		fi
		if [ "$expect_reacheable" = "false" ] && [ "$result" -ne 0 ]; then
			return 0
		fi

		sleep 0.2
		attempts=$((attempts - 1))
	done

	return 1
}

# wait for the result of a command to change
retry() {
	local attempts=50
	until "$@"; do
		[ "$attempts" -gt 0 ] || return 1
		sleep 0.2
		attempts=$((attempts - 1))
	done
}

# check that the longest match for an address is a given connected route
routed_via() {
	grcli -j route get "$1" | jq -e --arg a "$2" '.nexthop.addr == $a'
}

no_neigh() {
	grcli -j neigh show | jq -e --arg a "$1" 'all(.[]; .addr != $a)'
}

grcli nexthop config set lifetime 2 unreachable 1 ucast-probes 1 bcast-probes 1
port_add p0
port_add p1
grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1
grcli address add fd00:1::1/64 iface p0

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
	ip -n $ns addr add 172.16.$n.2/24 dev $p
	ip -n $ns route add default via 172.16.$n.1
done

ip -n n0 -6 addr add fd00:1::2/64 dev x-p0
ip netns exec n0 ndisc6 -1 -r1 -s fd00:1::2 fd00:1::1 x-p0

ip netns exec n0 ping -i0.01 -c3 -n 172.16.1.2
ip netns exec n1 ping -i0.01 -c3 -n 172.16.0.2
grcli route add 10.77.1.0/24 via 172.16.1.2

grcli interface set port p0 neigh-snoop on
ip -n n0 addr add 172.16.99.2/24 dev x-p0
ip netns exec n0 arping -U -c1 -w1 -I x-p0 172.16.99.2
ip -n n0 addr add 172.16.99.3/24 dev x-p0
ip netns exec n0 arping -U -c1 -w1 -I x-p0 172.16.99.3
grcli route add 10.77.0.0/24 via 172.16.99.2

grcli neigh show
# let nexthops lifetime expire and wait for ARP probes to be sent
sleep 3

grcli neigh show

# ensure that nexthops are still reachable
check_neigh '172.16.0.2' true || fail "nexthop 172.16.0.2 should be reachable"
check_neigh '172.16.1.2' true || fail "nexthop 172.16.1.2 should be reachable"

# ensure addresses were not destroyed
grcli -j address show | jq -e '.[] | select(.iface == "p0" and .address == "172.16.0.1/24")' || fail "addresses were destroyed"
grcli -j address show | jq -e '.[] | select(.iface == "p1" and .address == "172.16.1.1/24")' || fail "addresses were destroyed"

# force interfaces down so that linux does not reply to ARP requests anymore
mark_events
ip -n n0 link set x-p0 down
ip -n n1 link set x-p1 down

# unreachable neighbors are reported as soon as all probes have failed
for addr in 172.16.0.2 fd00:1::2 172.16.99.3 172.16.1.2 172.16.99.2; do
	wait_event -t 10 "neigh del: iface=p[01] addr=$addr mac=.* state=failed learn"
done

# ensure that learned neighbors and their host routes have been removed
for addr in 172.16.0.2 fd00:1::2 172.16.99.3; do
	retry no_neigh $addr || fail "unreachable neighbor $addr was not removed"
done
retry routed_via 172.16.0.2 172.16.0.1/24 || fail "learned IPv4 host route was not removed"
retry routed_via 172.16.1.2 172.16.1.1/24 || fail "referenced learned IPv4 host route was not removed"
retry routed_via fd00:1::2 fd00:1::1/64 || fail "learned IPv6 host route was not removed"

# An external route keeps the unreachable nexthop alive.
grcli -j route show | jq -e '.[] | select(.destination == "10.77.0.0/24")' || fail "external route was removed"
grcli -j route show | jq -e '.[] | select(.destination == "10.77.1.0/24")' || fail "external route was removed with host route"
grcli -j neigh show | jq -e '.[] | select(.addr == "172.16.99.2" and .state == "failed")' || fail "unreachable nexthop was removed with its external route"
grcli -j neigh show | jq -e '.[] | select(.addr == "172.16.1.2" and .state == "failed")' || fail "unreachable nexthop was removed with its external route"
mark_events
grcli route del 10.77.0.0/24
wait_event -t 10 'route4 del: vrf=main 10.77.0.0/24'
retry no_neigh 172.16.99.2 || fail "unreachable neighbor was not removed with its last route"
grcli route del 10.77.1.0/24
wait_event -t 10 'route4 del: vrf=main 10.77.1.0/24'
retry no_neigh 172.16.1.2 || fail "unreachable neighbor was not removed with its last route"

# ensure addresses were not destroyed
grcli -j address show | jq -e '.[] | select(.iface == "p0" and .address == "172.16.0.1/24")' || fail "addresses were destroyed"
grcli -j address show | jq -e '.[] | select(.iface == "p1" and .address == "172.16.1.1/24")' || fail "addresses were destroyed"

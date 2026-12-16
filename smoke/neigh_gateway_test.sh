#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

# Neighbor ageing for explicit nexthops, which outlive their neighbor.

. $(dirname $0)/_init.sh

grcli nexthop config set lifetime 1 unreachable 1 ucast-probes 1 bcast-probes 2

for n in 0 1; do
	port_add p$n
	grcli address add 172.16.$n.1/24 iface p$n
	netns_add n$n
	move_to_netns x-p$n n$n
	ip -n n$n addr add 172.16.$n.2/24 dev x-p$n
	ip -n n$n addr add 16.$n.0.1/32 dev lo
	ip -n n$n route add default via 172.16.$n.1
	grcli nexthop add l3 iface p$n address 172.16.$n.2 id $((n + 10))
	grcli route add 16.$n.0.0/16 via id $((n + 10))
done

check_gateway() {
	grcli -j nexthop show id 10 | jq -e '.addr == "172.16.0.2"' ||
		fail "nexthop 10 was deleted along with its neighbor"
	grcli -j route get 16.0.0.1 | jq -e '.nexthop.addr == "172.16.0.2"' ||
		fail "route via nexthop 10 was deleted along with its neighbor"
}

no_neigh() {
	grcli -j neigh show | jq -e 'all(.[]; .addr != "172.16.0.2")'
}

wait_no_neigh() {
	local attempts=50
	until no_neigh; do
		[ "$attempts" -gt 0 ] || fail "unreachable neighbor was not removed"
		sleep 0.2
		attempts=$((attempts - 1))
	done
}

# The first request is lost. The gateway must be probed again without any other
# packet from it or to it.
ip -n n0 link set x-p0 arp off
mark_events
ip netns exec n1 ping -c1 -W1 -n -I 16.1.0.1 16.0.0.1 && fail "gateway should not be resolved"
ip -n n0 link set x-p0 arp on
wait_event -t 5 "neigh add: iface=p0 addr=172.16.0.2 mac=$(stable_mac p0) state=reachable learn"
ip netns exec n1 ping -i0.01 -c3 -n -I 16.1.0.1 16.0.0.1

# The gateway is down. Its nexthop and routes must be preserved.
mark_events
ip -n n0 link set x-p0 arp off
wait_event -t 10 "neigh del: iface=p0 addr=172.16.0.2 mac=.* state=failed learn"
wait_no_neigh
check_gateway

# Nobody answers, the gateway must not remain in the pending state forever.
ip netns exec n1 ping -c1 -W1 -n -I 16.1.0.1 16.0.0.1 && fail "gateway should not be resolved"
wait_no_neigh
check_gateway

# The gateway is up again.
mark_events
ip -n n0 link set x-p0 arp on
ip netns exec n1 ping -i0.1 -c20 -n -I 16.1.0.1 16.0.0.1
wait_event "neigh add: iface=p0 addr=172.16.0.2 mac=$(stable_mac p0) state=reachable learn"

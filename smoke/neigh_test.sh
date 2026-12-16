#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

. $(dirname $0)/_init.sh

neigh_is() {
	grcli -j neigh show | jq -e --arg a "$1" ".[] | select(.addr == \$a) | $2" ||
		fail "neighbor $1 does not match: $2"
}

no_neigh() {
	grcli -j neigh show | jq -e --arg a "$1" 'all(.[]; .addr != $a)' ||
		fail "neighbor $1 should not exist"
}

route_via() {
	grcli -j route get "$1" | jq -e --arg a "$2" '.nexthop.addr == $a' ||
		fail "$1 should be routed via $2"
}

port_add p0
port_add p1
grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1
grcli address add fd00:1::1/64 iface p0
netns_add n0
move_to_netns x-p0 n0
ip -n n0 addr add 172.16.0.2/24 dev x-p0
ip -n n0 addr add fd00:1::2/64 dev x-p0 nodad
ip -n n0 route add default via 172.16.0.1
mac=$(stable_mac p0)
bad=02:00:00:00:00:01

# Invalid requests.
grcli neigh add 172.16.0.1 mac $bad iface p0 && fail "replaced a local address"
grcli neigh add 224.0.0.5 mac $bad iface p0 && fail "added a multicast neighbor"
grcli neigh add 172.16.0.9 mac 01:00:5e:00:00:05 iface p0 && fail "accepted a multicast MAC"
grcli neigh del 172.16.0.1 iface p0 && fail "deleted a local address"

# A neighbor on a connected subnet gets a host route but it is not a nexthop.
mark_events
grcli neigh add 172.16.0.2 mac $bad iface p0
wait_event "neigh add: iface=p0 addr=172.16.0.2 mac=$bad state=reachable static"
grcli neigh add fd00:1::2 mac $mac iface p0
neigh_is 172.16.0.2 '.state == "reachable"'
route_via 172.16.0.2 172.16.0.2
route_via fd00:1::2 fd00:1::2
grcli -j nexthop show | jq -e 'length == 0' || fail "neighbors are listed as nexthops"

# ARP does not change a static neighbor.
ip netns exec n0 arping -c1 -w1 -I x-p0 -s 172.16.0.2 172.16.0.1
ip netns exec n0 arping -U -c1 -w1 -I x-p0 172.16.0.2
neigh_is 172.16.0.2 ".mac == \"$bad\""

# The user can.
mark_events
grcli neigh add 172.16.0.2 mac $mac iface p0
wait_event "neigh update: iface=p0 addr=172.16.0.2 mac=$mac state=reachable static"
ip netns exec n0 ping -i0.01 -c3 -n 172.16.0.1
ip netns exec n0 ping6 -i0.01 -c3 -n fd00:1::1

# Without a connected subnet, there is no host route.
grcli neigh add 10.9.9.9 mac $mac iface p0
grcli route get 10.9.9.9 && fail "unexpected host route for 10.9.9.9"

# A neighbor that is nothing else can move to another interface.
mark_events
grcli neigh add 10.9.9.9 mac $bad iface p1
wait_event "neigh del: iface=p0 addr=10.9.9.9 mac=$mac state=reachable static"
wait_event "neigh add: iface=p1 addr=10.9.9.9 mac=$bad state=reachable static"
grcli neigh del 10.9.9.9 iface p1
no_neigh 10.9.9.9

# A nexthop that takes over the neighbor keeps its MAC address...
mark_events
grcli nexthop add l3 iface p0 address 172.16.0.2 id 42
wait_event "nh new: type=L3 id=42 iface=p0 .*addr=172.16.0.2( |$)"
neigh_is 172.16.0.2 ".mac == \"$mac\""
grcli route add 10.1.0.0/16 via id 42
grcli neigh add 172.16.0.2 mac $mac iface p1 && fail "moved the neighbor of a nexthop"

# ...and leaves it behind when it is deleted.
mark_events
grcli nexthop del 42
wait_event "route4 del: vrf=main 10.1.0.0/16"
wait_event "nh del: type=L3 id=42 "
neigh_is 172.16.0.2 ".mac == \"$mac\""
route_via 172.16.0.2 172.16.0.2
grcli -j nexthop show | jq -e 'length == 0' || fail "nexthop 42 was not deleted"
ip netns exec n0 ping -i0.01 -c3 -n 172.16.0.1

# The ID must be available again.
grcli nexthop add l3 iface p1 address 172.16.1.2 id 42

# Setting the neighbor of an existing nexthop does not affect its ID.
mark_events
grcli route add 10.2.0.0/16 via id 42
grcli neigh add 172.16.1.2 mac $bad iface p1
wait_event "neigh add: iface=p1 addr=172.16.1.2 mac=$bad state=reachable static"
grcli -j nexthop show id 42 | jq -e '.addr == "172.16.1.2"' || fail "nexthop 42 has changed"

# Deleting it preserves the nexthop and its routes.
grcli neigh del 172.16.1.2 iface p1
wait_event "neigh del: iface=p1 addr=172.16.1.2 mac=$bad state=reachable static"
no_neigh 172.16.1.2
grcli -j nexthop show id 42 | jq -e '.addr == "172.16.1.2"' || fail "nexthop 42 was deleted"
route_via 10.2.0.1 172.16.1.2
grcli nexthop del 42

# Deleting a neighbor used by a route does not remove the route. The address is
# resolved again when there is traffic.
grcli route add 10.3.0.0/16 via 172.16.0.2
mark_events
grcli neigh del 172.16.0.2 iface p0
wait_event "neigh del: iface=p0 addr=172.16.0.2 mac=$mac state=reachable static"
route_via 10.3.0.1 172.16.0.2
ip netns exec n0 ping -i0.1 -c3 -n 172.16.0.1
wait_event "neigh add: iface=p0 addr=172.16.0.2 mac=$mac state=reachable learn"
grcli route del 10.3.0.0/16

# Flush by owner and interface.
grcli neigh add 172.16.0.3 mac $bad iface p0
grcli neigh add 172.16.1.3 mac $bad iface p1
grcli neigh flush
no_neigh 172.16.0.2
neigh_is 172.16.0.3 '.iface == "p0"'
grcli neigh flush static iface p0
no_neigh 172.16.0.3
neigh_is 172.16.1.3 '.iface == "p1"'

# Neighbors do not outlive their interface, even when a nexthop uses them.
grcli nexthop add l3 iface p1 address 172.16.1.3 id 43
mark_events
grcli interface del p1
wait_event "neigh del: iface=.* addr=172.16.1.3 mac=$bad state=reachable static"
wait_event "nh del: type=L3 id=43 "
no_neigh 172.16.1.3

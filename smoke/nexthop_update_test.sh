#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

# Change the address, interface or VRF of existing nexthops.

. $(dirname $0)/_init.sh

grcli interface add vrf v1
port_add p0
port_add p1
port_add p2 vrf v1
grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1
grcli address add 172.16.2.1/24 iface p2

mac=02:00:00:00:00:02

# check_nexthop ID JQ_FILTER
check_nexthop() {
	grcli -j nexthop show id "$1" | jq -e "$2" ||
		fail "nexthop $1 does not match: $2"
}

# check_neigh ADDR JQ_FILTER
check_neigh() {
	grcli -j neigh show | jq -e --arg a "$1" "map(select(.addr == \$a)) | $2" ||
		fail "neighbor $1 does not match: $2"
}

# The MAC address of the previous neighbor must not be used for the new one.
grcli nexthop add l3 iface p0 id 10 address 172.16.0.2
grcli neigh add 172.16.0.2 mac $mac iface p0
mark_events
grcli nexthop add l3 iface p0 id 10 address 172.16.0.3
wait_event "neigh del: iface=p0 addr=172.16.0.2 mac=$mac state=reachable static"
check_nexthop 10 '.addr == "172.16.0.3"'
check_neigh 172.16.0.2 'length == 0'
check_neigh 172.16.0.3 'length == 0'

# Same address on another interface.
grcli nexthop add l3 iface p0 id 11 address 172.16.0.4
grcli neigh add 172.16.0.4 mac $mac iface p0
mark_events
grcli nexthop add l3 iface p1 id 11 address 172.16.0.4
wait_event "neigh del: iface=p0 addr=172.16.0.4 mac=$mac state=reachable static"
check_nexthop 11 '.iface == "p1"'
check_neigh 172.16.0.4 'length == 0'

# An update that does not change the neighbor keeps its MAC address.
grcli neigh add 172.16.0.4 mac $mac iface p1
grcli nexthop add l3 iface p1 id 11 address 172.16.0.4
check_neigh 172.16.0.4 ".[0].mac == \"$mac\""

# The address must be available again in the VRF that the nexthop has left.
grcli nexthop add l3 iface p0 id 12 address 172.16.0.5
grcli nexthop add l3 iface p2 id 12 address 172.16.0.5
check_nexthop 12 '.vrf == "v1"'
grcli nexthop add l3 iface p0 id 13 address 172.16.0.5 ||
	fail "172.16.0.5 is still in use in main"
check_nexthop 12 '.vrf == "v1" and .iface == "p2"'
check_nexthop 13 '.vrf == "main" and .iface == "p0"'

# Delete events identify the nexthop.
for id in 10 11 12 13; do
	mark_events
	grcli nexthop del $id
	wait_event "nh del: type=L3 id=$id "
done

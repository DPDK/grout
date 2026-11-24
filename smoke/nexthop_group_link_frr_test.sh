#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

. $(dirname $0)/_init_frr.sh

FLOWS=64

create_interface p0
create_interface p1
create_interface p2

netns_add n0
move_to_netns x-p0 n0
ip -n n0 addr add 172.16.0.2/24 dev x-p0
ip -n n0 route add default via 172.16.0.1

netns_add n1
move_to_netns x-p1 n1
move_to_netns x-p2 n1
ip -n n1 addr add 192.0.0.2/32 dev lo
ip -n n1 addr add 172.16.1.2/24 dev x-p1
ip -n n1 addr add 172.16.2.2/24 dev x-p2

set_ip_address p0 172.16.0.1/24
set_ip_address p1 172.16.1.1/24
set_ip_address p2 172.16.2.1/24

vtysh <<-EOF2
	configure terminal
	ip route 192.0.0.0/24 172.16.1.2
	ip route 192.0.0.0/24 172.16.2.2
EOF2

rx_pkts() {
	ip -n n1 -j -s link show "$1" | jq '.[0].stats64.rx.packets'
}

flows() {
	local before1=$(rx_pkts x-p1) before2=$(rx_pkts x-p2)

	ip netns exec n0 bash -c \
		"for i in \$(seq $FLOWS); do echo flow > /dev/udp/192.0.0.2/7777; done"
	sleep 0.3
	delta1=$(($(rx_pkts x-p1) - before1))
	delta2=$(($(rx_pkts x-p2) - before2))
}

active() {
	local i n
	for i in $(seq 100); do
		n=$(vtysh -c "show ip route 192.0.0.0/24 json" |
			jq '[.[][] | select(.selected) | .nexthops[] | select(.active)] | length')
		[ "$n" = "$1" ] && return
		sleep 0.1
	done
	vtysh -c "show ip route 192.0.0.0/24"
	fail "zebra has $n active nexthops for 192.0.0.0/24, expected $1"
}

active 2
ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.0.1
flows
[ "$delta1" -ge 8 ] && [ "$delta2" -ge 8 ] ||
	fail "$delta1 flows by the first gateway and $delta2 by the second of $FLOWS"

ip -n n1 link set x-p1 down
active 1
vtysh -c "show ip route 192.0.0.0/24"
grcli route show
flows
[ "$delta2" -ge $FLOWS ] ||
	fail "$delta2 flows of $FLOWS by the second gateway while the first one has no link"

ip -n n1 link set x-p1 up
active 2
flows
[ "$delta1" -ge 8 ] && [ "$delta2" -ge 8 ] ||
	fail "$delta1 flows by the first gateway and $delta2 by the second of $FLOWS, link back"

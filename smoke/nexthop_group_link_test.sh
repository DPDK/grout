#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

. $(dirname $0)/_init.sh

FLOWS=64

port_add p0
port_add p1
port_add p2
grcli interface add vlan p0.42 parent p0 vlan-id 42
grcli interface add vlan p1.42 parent p1 vlan-id 42

netns_add n0
move_to_netns x-p0 n0
move_to_netns x-p1 n0
ip -n n0 addr add 192.200.0.2/24 dev lo
ip -n n0 addr add 192.200.1.2/24 dev lo
ip -n n0 addr add 172.16.0.2/24 dev x-p0
ip -n n0 addr add 172.16.1.2/24 dev x-p1
for p in 0 1; do
	ip -n n0 link add link x-p$p name x-p$p.42 type vlan id 42
	ip -n n0 link set x-p$p.42 up
	ip -n n0 addr add 172.16.1$p.2/24 dev x-p$p.42
done
ip -n n0 route add 172.16.2.0/24 via 172.16.1.1

netns_add n1
move_to_netns x-p2 n1
ip -n n1 addr add 172.16.2.2/24 dev x-p2
ip -n n1 route add default via 172.16.2.1

grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1
grcli address add 172.16.2.1/24 iface p2
grcli address add 172.16.10.1/24 iface p0.42
grcli address add 172.16.11.1/24 iface p1.42

grcli nexthop add l3 iface p0 address 172.16.0.2 id 100
grcli nexthop add l3 iface p1 address 172.16.1.2 id 101
grcli nexthop add group id 10 member 100 member 101
grcli route add 192.200.0.0/24 via id 10
grcli nexthop add l3 iface p0.42 address 172.16.10.2 id 200
grcli nexthop add l3 iface p1.42 address 172.16.11.2 id 201
grcli nexthop add group id 20 member 200 member 201
grcli route add 192.200.1.0/24 via id 20

ip netns exec n0 ping -i0.01 -c3 -W1 -n -I x-p0 172.16.0.1
ip netns exec n0 ping -i0.01 -c3 -W1 -n -I x-p1 172.16.1.1
ip netns exec n0 ping -i0.01 -c3 -W1 -n -I x-p0.42 172.16.10.1
ip netns exec n0 ping -i0.01 -c3 -W1 -n -I x-p1.42 172.16.11.1

rx_pkts() {
	ip -n n0 -j -s link show "$1" | jq '.[0].stats64.rx.packets'
}

flows() {
	local dst="$1" before0=$(rx_pkts "$2") before1=$(rx_pkts "$3")

	ip netns exec n1 bash -c \
		"for i in \$(seq $FLOWS); do echo flow > /dev/udp/$dst/7777; done"
	sleep 0.3
	delta0=$(($(rx_pkts "$2") - before0))
	delta1=$(($(rx_pkts "$3") - before1))
}

both() {
	local min="${4:-8}"

	flows "$1" "$2" "$3"
	[ "$delta0" -ge "$min" ] && [ "$delta1" -ge "$min" ] ||
		fail "$1: $delta0 flows by $2 and $delta1 by $3 of $FLOWS, expected both"
}

only() {
	flows "$@"
	[ "$delta1" -ge $FLOWS ] ||
		fail "$1: $delta1 flows of $FLOWS by $3 while $2 is down"
}

running() {
	local i state
	for i in $(seq 50); do
		state=no
		grcli -j interface show name "$1" | jq -e '.flags | index("running")' >/dev/null &&
			state=yes
		[ "$state" = "$2" ] && return
		sleep 0.1
	done
	grcli interface show
	fail "$1: running is $state, expected $2"
}

both 192.200.0.2 x-p0 x-p1
both 192.200.1.2 x-p0.42 x-p1.42

ip -n n0 link set x-p0 down
running p0 no
running p0.42 no
only 192.200.0.2 x-p0 x-p1
only 192.200.1.2 x-p0.42 x-p1.42

ip -n n0 link set x-p0 up
ip -n n0 link set x-p0.42 up
running p0 yes
running p0.42 yes
both 192.200.0.2 x-p0 x-p1
both 192.200.1.2 x-p0.42 x-p1.42

grcli interface set port p1 down
running p1 no
running p1.42 no
flows 192.200.0.2 x-p1 x-p0
[ "$delta1" -ge $FLOWS ] || fail "192.200.0.2: $delta1 flows of $FLOWS by x-p0 while p1 is down"
flows 192.200.1.2 x-p1.42 x-p0.42
[ "$delta1" -ge $FLOWS ] || fail "192.200.1.2: $delta1 flows of $FLOWS by x-p0.42 while p1 is down"

grcli interface set port p1 up
running p1 yes
running p1.42 yes
both 192.200.0.2 x-p0 x-p1
both 192.200.1.2 x-p0.42 x-p1.42

ip -n n0 link set x-p0 down
running p0 no
grcli route del 192.200.0.0/24
grcli nexthop del 10
grcli nexthop add group id 11 member 100 member 101 weight 3
grcli route add 192.200.0.0/24 via id 11
only 192.200.0.2 x-p0 x-p1
ip -n n0 link set x-p0 up
running p0 yes
both 192.200.0.2 x-p0 x-p1 2

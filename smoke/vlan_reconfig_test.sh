#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

. $(dirname $0)/_init.sh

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

port_add p0
grcli interface add vlan p0.42 parent p0 vlan-id 42
grcli address add 172.16.0.1/24 iface p0.42

ip link set x-p0 down
running p0 no
running p0.42 no
grcli interface set vlan p0.42 mtu 1400

netns_add n0
ip link set x-p0 netns n0
ip -n n0 link add x-p0.42 link x-p0 type vlan id 42
ip -n n0 link set x-p0 up
ip -n n0 link set x-p0.42 up
ip -n n0 addr add 172.16.0.2/24 dev x-p0.42

running p0 yes
running p0.42 yes
[ "$(grcli -j interface show name p0.42 | jq .mtu)" = 1400 ] || fail "the MTU was not set"
ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.0.1

grcli interface set vlan p0.42 mtu 1300
grcli interface set vlan p0.42 mac 02:00:00:00:42:01
running p0.42 yes
ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.0.1

ip -n n0 link set x-p0 down
running p0 no
running p0.42 no
ip -n n0 link set x-p0 up
ip -n n0 link set x-p0.42 up
running p0.42 yes
ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.0.1

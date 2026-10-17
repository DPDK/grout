#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2024 Robin Jarry

. $(dirname $0)/_init.sh

port_add p0
port_add p1
grcli interface add vlan p0.42 parent p0 vlan_id 42
grcli interface add vlan p1.43 parent p1 vlan_id 43
grcli address add 172.16.0.1/24 iface p0.42
grcli address add 172.16.1.1/24 iface p1.43

for n in 0 1; do
	p=x-p$n
	ns=n$n
	v=$p.$((n+42))
	netns_add $ns
	ip link set $p netns $ns
	ip -n $ns link add $v link $p type vlan id $((n+42))
	ip -n $ns link set $p up
	ip -n $ns link set $v up
	ip -n $ns addr add 172.16.$n.2/24 dev $v
	ip -n $ns route add default via 172.16.$n.1
done

ip netns exec n0 ping -i0.01 -c3 -n 172.16.1.2
ip netns exec n1 ping -i0.01 -c3 -n 172.16.0.2

# An unknown tag on a VRF interface without a matching VLAN subinterface must
# be dropped. Give p0 an address in the tag's subnet so that ignoring the tag
# would make it reply.
grcli address add 172.16.44.1/24 iface p0
ip -n n0 link add v44 link x-p0 type vlan id 44
ip -n n0 link set v44 up
ip -n n0 addr add 172.16.44.2/24 dev v44
grcli stats reset
if ip netns exec n0 ping -I v44 -c1 -W1 -n 172.16.44.1; then
	fail "unknown VLAN reached the VRF interface"
fi
grcli -j stats show software brief |
	jq -e '.iface_input_unknown_vlan > 0'

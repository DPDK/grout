#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Harrison Caldicott

. $(dirname $0)/_init.sh

# Exercise both a standalone port and a bond with a native bridge and tagged
# subinterfaces. Tagged ingress must be resolved before native bridge learning.
for kind in port bond; do
	wire=${kind}wire
	parent=$wire
	for vid in 0 42 43; do
		grcli interface add bridge ${kind}br$vid
	done
	if [ "$kind" = bond ]; then
		parent=uplink
		grcli interface add bond $parent mode active-backup domain ${kind}br0
		port_add $wire domain $parent
	else
		port_add $wire domain ${kind}br0
	fi

	netns_add $wire
	move_to_netns x-$wire $wire
	ip -n $wire addr add 172.16.0.1/24 dev x-$wire
	for vid in 42 43; do
		grcli interface add vlan ${kind}v$vid parent $parent vlan-id $vid domain ${kind}br$vid
		ip -n $wire link add v$vid link x-$wire type vlan id $vid
		ip -n $wire link set v$vid up
		ip -n $wire addr add 172.16.$vid.1/24 dev v$vid
	done

	for vid in 0 42 43; do
		guest=${kind}g$vid
		port_add $guest domain ${kind}br$vid
		netns_add $guest
		move_to_netns x-$guest $guest
		ip -n $guest addr add 172.16.$vid.2/24 dev x-$guest
		ip netns exec $wire ping -i0.01 -c3 -W1 -n 172.16.$vid.2
		ip netns exec $guest ping -i0.01 -c3 -W1 -n 172.16.$vid.1

		# Each wire-side source must be learned on its own logical interface,
		# with the VLAN metadata consumed before reaching the bridge.
		iface=$parent
		[ "$vid" = 0 ] || iface=${kind}v$vid
		mac=$(ip netns exec $wire cat /sys/class/net/x-$wire/address)
		grcli -j fdb show iface $iface learn |
			jq -e --arg mac "$mac" '.[] | select(.mac == $mac and .vlan == 0)'
	done

	# Unknown tags are not dropped in bridge mode: they stay in the native
	# bridge, are learned with their VLAN ID and switched transparently.
	guest=${kind}g0
	ip -n $wire link add v44 link x-$wire type vlan id 44
	ip -n $wire link set v44 address 02:00:00:00:44:01 up
	ip -n $wire addr add 172.16.44.1/24 dev v44
	ip -n $guest link add v44 link x-$guest type vlan id 44
	ip -n $guest link set v44 address 02:00:00:00:44:02 up
	ip -n $guest addr add 172.16.44.2/24 dev v44
	ip netns exec $wire ping -i0.01 -c3 -W1 -n 172.16.44.2
	ip netns exec $guest ping -i0.01 -c3 -W1 -n 172.16.44.1
	grcli -j fdb show iface $parent learn |
		jq -e '.[] | select(.mac == "02:00:00:00:44:01" and .vlan == 44)'
	grcli -j fdb show iface $guest learn |
		jq -e '.[] | select(.mac == "02:00:00:00:44:02" and .vlan == 44)'
done

#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

# Zebra must forget the nexthops which are deleted from grout.

. $(dirname $0)/_init_frr.sh

create_interface p0
set_ip_address p0 172.16.0.1/24

# wait_zebra_nexthop ID present|absent
wait_zebra_nexthop() {
	local state i
	for i in $(seq 50); do
		state=absent
		vtysh -c "show nexthop-group rib $1" | grep -q "^ID: $1 " && state=present
		[ "$state" = "$2" ] && return
		sleep 0.1
	done
	vtysh -c "show nexthop-group rib"
	fail "nexthop $1 is $state in zebra, expected $2"
}

grcli nexthop add l3 iface p0 id 4242 address 172.16.0.2
wait_zebra_nexthop 4242 present
grcli nexthop del 4242
wait_zebra_nexthop 4242 absent

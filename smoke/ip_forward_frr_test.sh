#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2025 Maxime Leroy, Free Mobile

. $(dirname $0)/_init_frr.sh

create_interface p0
create_interface p1

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
	ip -n $ns addr add 172.16.$n.2/24 dev $p
	if [[ $n -eq 0 ]]; then
		ip -n $ns addr add 16.$n.0.1/16 dev lo
	else
		ip -n $ns addr add 16.$n.0.1/16 dev $p
	fi
	ip -n $ns route add default via 172.16.$n.1
done

set_ip_address p0 172.16.0.1/24
set_ip_address p1 172.16.1.1/24
set_ip_route 16.0.0.0/16 172.16.0.2
set_ip_route 16.1.0.0/16 p1

ip netns exec n0 ping -i0.01 -c3 -n 16.1.0.1
ip netns exec n1 ping -i0.01 -c3 -n 16.0.0.1
ip netns exec n0 ping -i0.01 -c3 -n 172.16.1.2
ip netns exec n1 ping -i0.01 -c3 -n 172.16.0.2
ip netns exec n0 ping -i0.01 -c3 -n 172.16.0.1
ip netns exec n1 ping -i0.01 -c3 -n 172.16.1.1
ip netns exec n0 traceroute -N1 -n 16.1.0.1
ip netns exec n1 traceroute -N1 -n 16.0.0.1
ip netns exec n0 traceroute -N1 -n 172.16.1.2
ip netns exec n1 traceroute -N1 -n 172.16.0.2

grep -F "that we are still using for a route" "$frr_log" &&
	fail "zebra was told again about its own nexthops"
exit 0

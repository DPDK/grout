#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

# Traffic must not be interrupted while the neighbors are being refreshed.

. $(dirname $0)/_init.sh

grcli nexthop config set lifetime 1

for n in 0 1; do
	port_add p$n
	grcli address add 172.16.$n.1/24 iface p$n
	grcli address add fd00:$n::1/64 iface p$n
	netns_add n$n
	move_to_netns x-p$n n$n
	ip -n n$n addr add 172.16.$n.2/24 dev x-p$n
	ip -n n$n addr add fd00:$n::2/64 dev x-p$n nodad
	ip -n n$n route add default via 172.16.$n.1
	ip -n n$n -6 route add default via fd00:$n::1
done

ip netns exec n0 ping -i0.01 -c3 -n 172.16.1.2
ip netns exec n0 ping -6 -i0.01 -c3 -n fd00:1::2

# During this time, all neighbors become stale several times.
grcli stats reset
ip netns exec n0 ping -i0.01 -w6 -q -n 172.16.1.2 >$tmp/ping4 &
ip netns exec n0 ping -6 -i0.01 -w6 -q -n fd00:1::2 >$tmp/ping6
wait $!
cat $tmp/ping4 $tmp/ping6
grcli stats show software | tee $tmp/stats
grep -qw arp_output_request $tmp/stats || fail "IPv4 neighbors were not refreshed"
grep -qw ndp_ns_output $tmp/stats || fail "IPv6 neighbors were not refreshed"
grep -qw ndp_na_input_inval $tmp/stats && fail "replies to unicast probes were rejected"
grep -wE "ip6?_hold" $tmp/stats && fail "packets were held for stale neighbors"
exit 0

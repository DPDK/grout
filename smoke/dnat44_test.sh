#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2024 Robin Jarry

. $(dirname $0)/_init.sh

port_add p0
port_add p1
grcli address add 172.16.0.1/24 iface p0
grcli address add 10.99.0.1/24 iface p1
grcli dnat44 add interface p0 destination 172.16.0.99 replace 10.99.0.99
grcli dnat44 show
grcli nexthop show

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
done

ip -n n0 addr add 172.16.0.2/24 dev x-p0
ip -n n1 addr add 10.99.0.99/24 dev x-p1
ip -n n1 route add default via 10.99.0.1

ip netns exec n0 ping -i0.01 -c3 -n 172.16.0.99

grcli dnat44 show
grcli nexthop show type dnat

# deleting the rule must delete its nexthops, the same rule can be re-created
grcli dnat44 del interface p0 destination 172.16.0.99
grcli -j dnat44 show | jq -e 'length == 0' || fail "dnat44 rule still present"
grcli dnat44 add interface p0 destination 172.16.0.99 replace 10.99.0.99

# both the rule nexthop and the internal nexthop that answers ARP requests for
# the matched address must be deleted along with the interface
grcli interface del p0
grcli -j dnat44 show | jq -e 'length == 0' || fail "dnat44 rule still present"

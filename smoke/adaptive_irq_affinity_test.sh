#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

if [ "${adaptive_irq:-false}" != true ]; then
	echo "$0: rx interrupts are only used with adaptive_irq=true"
	exit 125
fi
. $(dirname $0)/_init.sh

grcli affinity cpus set control 0 datapath 1,2
port_add p0
port_add p1
grcli address add 172.16.0.1/24 iface p0
grcli address add 172.16.1.1/24 iface p1

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
	ip -n $ns addr add 172.16.$n.2/24 dev $p
	ip -n $ns route add default via 172.16.$n.1
done

ping_idle() {
	for i in 1 2 3; do
		sleep 1
		ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.1.2
		ip netns exec n1 ping -i0.01 -c3 -W1 -n 172.16.0.2
	done
}

ping_idle
grcli affinity qmap set p0 rxq 0 cpu 2
grcli affinity qmap set p1 rxq 0 cpu 1
ping_idle
grcli affinity cpus set datapath 2,3
ping_idle

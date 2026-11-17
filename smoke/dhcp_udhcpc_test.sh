#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

# Validate that busybox udhcpc can configure a grout interface through the
# udhcpc companion script, including classless routes from option 121.

. $(dirname $0)/_init.sh

require_tools dnsmasq udhcpc

netns_add dhcp-server

# The companion scripts keep their state in /run/grout-dhcp.<iface> which is
# not isolated by the test mount namespace. Use a different interface name
# than dhcp_test.sh: smoke tests run in parallel.
port_add p1

move_to_netns x-p1 dhcp-server
ip -n dhcp-server addr add 192.168.100.1/24 dev x-p1

# Option 121 overrides option 3, even when the latter has a different router.
cat > $tmp/dnsmasq.conf <<EOF
# DHCP server configuration
interface=x-p1
bind-interfaces
dhcp-range=192.168.100.50,192.168.100.150,12h
dhcp-option=option:router,192.168.100.2
dhcp-option=option:classless-static-route,0.0.0.0/0,192.168.100.1,10.10.0.0/16,192.168.100.1,172.16.5.0/24,192.168.100.1
dhcp-authoritative
log-dhcp
no-daemon
EOF

ip netns exec dhcp-server dnsmasq \
	--conf-file=$tmp/dnsmasq.conf \
	--log-facility=$tmp/dnsmasq.log \
	--pid-file=$tmp/dnsmasq.pid &

cat >> $tmp/cleanup <<EOF
[ -f $tmp/dnsmasq.pid ] && kill \$(cat $tmp/dnsmasq.pid) 2>/dev/null || true
EOF

leased_addr() {
	grcli -j address show iface p1 |
		jq -r '.[] | select(.address | startswith("192.168.100.")) | .address'
}

has_route() {
	grcli -j route show ipv4 | jq -e --arg dest "$1" '.[] |
		select(.destination == $dest and
		       .origin == "dhcp" and
		       (.next_hop | contains("192.168.100.1")))' >/dev/null
}

no_dhcp_routes() {
	[ -z "$(grcli -j route show ipv4 |
		jq -r '.[] | select(.origin == "dhcp") | .destination')" ]
}

# The client must run in the same network namespace as grout, on the control
# plane tap which has the same name as the grout interface. Ask the server to
# broadcast its replies: until the address is configured in grout, a unicast
# reply cannot be routed to the control plane tap. Unlike dhcpcd, udhcpc passes
# its own environment to the script, GROUT_SOCK_PATH and PATH are inherited.
script=$(cd "$here/../cli" && pwd)/udhcpc-script
# -f keeps udhcpc in the foreground, -R makes it release the lease and run the
# script with deconfig on SIGTERM.
mark_events
udhcpc -f -B -R -O staticroutes -i p1 -s "$script" &
udhcpc_pid=$!

cat >> $tmp/cleanup <<EOF
kill $udhcpc_pid 2>/dev/null || true
rm -f /run/grout-dhcp.p1
EOF

wait_event -t 15 'route4 add: vrf=main 192\.168\.100\.[0-9]+/24 origin=link'
wait_event -t 15 'addr4 add: iface=p1 192\.168\.100\.[0-9]+/24'
echo "lease: $(leased_addr)"

wait_event -t 15 'route4 add: vrf=main 0.0.0.0/0 origin=dhcp'
wait_event -t 15 'route4 add: vrf=main 10.10.0.0/16 origin=dhcp'
wait_event -t 15 'route4 add: vrf=main 172.16.5.0/24 origin=dhcp'
for dest in 0.0.0.0/0 10.10.0.0/16 172.16.5.0/24; do
	has_route "$dest" || fail "DHCP route $dest via 192.168.100.1 is missing"
done

mark_events
kill -USR1 "$udhcpc_pid"
wait_event -t 15 'route4 add: vrf=main 172.16.5.0/24 origin=dhcp'
if tail -n +$((__event_mark + 1)) "$tmp/events.log" |
	grep -qE 'route4 del: vrf=main (0.0.0.0/0|10.10.0.0/16|172.16.5.0/24) origin=dhcp'; then
	fail "DHCP routes were removed during renewal"
fi

mark_events
kill -TERM "$udhcpc_pid"
wait "$udhcpc_pid" || true

wait_event -t 15 'addr4 del: iface=p1 192\.168\.100\.[0-9]+/24'
[ -z "$(leased_addr)" ] || fail "DHCP address not removed after release"
no_dhcp_routes || fail "DHCP routes not removed after release"

echo "DHCP udhcpc smoke test passed!"

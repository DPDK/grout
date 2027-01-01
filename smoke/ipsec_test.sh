#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Thilak Raj Surendra Babu

# IPsec ESP tunnel with manual keys between grout and the Linux kernel, whose
# end is an XFRM interface with the same if_id.

. $(dirname $0)/_init.sh

# ESP needs the aesni_gcm crypto driver of DPDK, which is only built with
# libipsec-mb (x86_64 only).
if grep -qs 'IPsec security associations are not available' $tmp/grout.log $tmp/grout.err; then
	echo "$0: IPsec is not available: DPDK was built without libipsec-mb"
	exit 125
fi

key() {
	echo "0x$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')"
}

# AES-128 keys followed by the salt, per SA.
k_out4=$(key) k_in4=$(key) k_out6=$(key) k_in6=$(key) k_rekey=$(key)

port_add p0
port_add p1
grcli address add 10.99.0.1/24 iface p0
grcli address add fd00:99::1/64 iface p0
grcli address add 172.16.1.1/24 iface p1
grcli interface add ipsec esp0 if_id 7
grcli address add 10.98.0.1/24 iface esp0
grcli address add fd00:98::1/64 iface esp0

# IPv4 and IPv6 inner packets need separate SAs.
grcli ipsec sa add out spi 0x1000 if_id 7 src 172.16.1.1 dst 172.16.1.2 key $k_out4
grcli ipsec sa add in spi 0x2000 if_id 7 src 172.16.1.2 dst 172.16.1.1 key $k_in4
grcli ipsec sa add out spi 0x1001 if_id 7 src 172.16.1.1 dst 172.16.1.2 key $k_out6 ipv6
grcli ipsec sa add in spi 0x2001 if_id 7 src 172.16.1.2 dst 172.16.1.1 key $k_in6 ipv6

netns_add n0
move_to_netns x-p0 n0
ip -n n0 addr add 10.99.0.2/24 dev x-p0
ip -n n0 addr add fd00:99::2/64 dev x-p0 nodad
ip -n n0 route add default via 10.99.0.1
ip -n n0 route add default via fd00:99::1

netns_add n1
move_to_netns x-p1 n1
ip -n n1 addr add 172.16.1.2/24 dev x-p1
ip -n n1 link add esp0 type xfrm dev x-p1 if_id 7
ip -n n1 link set esp0 up
ip -n n1 addr add 10.98.0.2/24 dev esp0
ip -n n1 addr add fd00:98::2/64 dev esp0 nodad
ip -n n1 route add 10.99.0.0/24 dev esp0
ip -n n1 route add fd00:99::/64 dev esp0

aead="aead rfc4106(gcm(aes))"
xfrm_sa() { # SRC DST SPI REQID KEY [state options]
	local src=$1 dst=$2 spi=$3 reqid=$4 k=$5
	shift 5
	ip -n n1 xfrm state add src $src dst $dst proto esp spi $spi reqid $reqid \
		mode tunnel replay-window 64 $aead $k 128 if_id 7 "$@"
}
xfrm_sa 172.16.1.1 172.16.1.2 0x1000 1 $k_out4
xfrm_sa 172.16.1.2 172.16.1.1 0x2000 1 $k_in4
xfrm_sa 172.16.1.1 172.16.1.2 0x1001 2 $k_out6 sel src ::/0 dst ::/0
xfrm_sa 172.16.1.2 172.16.1.1 0x2001 2 $k_in6 sel src ::/0 dst ::/0
for dir in in out; do
	if [ $dir = out ]; then
		tmpl="src 172.16.1.2 dst 172.16.1.1"
	else
		tmpl="src 172.16.1.1 dst 172.16.1.2"
	fi
	ip -n n1 xfrm policy add dir $dir src 0.0.0.0/0 dst 0.0.0.0/0 if_id 7 \
		tmpl $tmpl proto esp mode tunnel reqid 1
	ip -n n1 xfrm policy add dir $dir src ::/0 dst ::/0 if_id 7 \
		tmpl $tmpl proto esp mode tunnel reqid 2
done

# sa_stat SPI DST FIELD
sa_stat() {
	grcli -j ipsec sa show | jq -r \
		".[] | select(.spi == \"$(printf 0x%08x $1)\" and .dst == \"$2\") | .$3"
}

# An SA that never carried a packet has no idle time.
[ "$(sa_stat 0x1000 172.16.1.2 idle)" = "-" ] || fail "unused SA reports an idle time"

ip netns exec n0 ping -i0.01 -c3 -n 10.98.0.2 || fail "IPv4 ping through esp0 failed"
ip netns exec n1 ping -i0.01 -c3 -n 10.99.0.2 || fail "IPv4 ping from the peer failed"
# Both SAs of the pings were used just now.
for spi in "0x1000 172.16.1.2" "0x2000 172.16.1.1"; do
	idle=$(sa_stat $spi idle)
	[ "$idle" != "-" ] && [ "$idle" -le 2 ] || fail "SA $spi idle for $idle seconds after a ping"
done
ip netns exec n0 ping -i0.01 -c3 -n fd00:98::2 || fail "IPv6 ping through esp0 failed"
ip netns exec n1 ping -i0.01 -c3 -n fd00:99::2 || fail "IPv6 ping from the peer failed"
ping -i0.01 -c3 -n 10.98.0.2 || fail "ping from grout through esp0 failed"

# A route through a gateway on the tunnel: no neighbour resolution is needed.
ip -n n1 addr add 10.2.2.1/32 dev lo
grcli route add 10.2.2.0/24 via 10.98.0.2
ip netns exec n0 ping -i0.01 -c3 -n 10.2.2.1 || fail "ping through a routed gateway failed"

grcli ipsec sa show
[ "$(sa_stat 0x1000 172.16.1.2 packets)" -ge 12 ] || fail "outbound IPv4 SA counters"
[ "$(sa_stat 0x2000 172.16.1.1 packets)" -ge 9 ] || fail "inbound IPv4 SA counters"
[ "$(sa_stat 0x1001 172.16.1.2 packets)" -ge 6 ] || fail "outbound IPv6 SA counters"
[ "$(sa_stat 0x2001 172.16.1.1 packets)" -ge 6 ] || fail "inbound IPv6 SA counters"
[ "$(sa_stat 0x2000 172.16.1.1 errors)" -eq 0 ] || fail "inbound IPv4 SA errors"
ip -n n1 -s xfrm state

# Rekey the outbound IPv4 SA, make before break: the new SA takes over at
# once and the old one stays installed until it is deleted.
xfrm_sa 172.16.1.1 172.16.1.2 0x1002 1 $k_rekey
grcli ipsec sa add out spi 0x1002 if_id 7 src 172.16.1.1 dst 172.16.1.2 key $k_rekey
[ "$(sa_stat 0x1002 172.16.1.2 flags)" = active ] || fail "new outbound SA is not active"
[ "$(sa_stat 0x1000 172.16.1.2 flags)" = "" ] || fail "old outbound SA is still active"
old=$(sa_stat 0x1000 172.16.1.2 packets)
ip netns exec n0 ping -i0.01 -c3 -n 10.98.0.2 || fail "ping after rekey failed"
[ "$(sa_stat 0x1000 172.16.1.2 packets)" -eq "$old" ] || fail "old outbound SA still used"
[ "$(sa_stat 0x1002 172.16.1.2 packets)" -ge 3 ] || fail "new outbound SA not used"
grcli ipsec sa del spi 0x1000 dst 172.16.1.2
ip -n n1 xfrm state del src 172.16.1.1 dst 172.16.1.2 proto esp spi 0x1000
ip netns exec n0 ping -i0.01 -c3 -n 10.98.0.2 || fail "ping after old SA deletion failed"

# Deleting the active SA falls back to no SA: packets are dropped.
grcli ipsec sa del spi 0x1002 dst 172.16.1.2
ip netns exec n0 ping -i0.01 -c3 -W1 -n 10.98.0.2 && fail "ping without outbound SA succeeded"

# Inbound SPIs are unique, and SAs need an existing interface.
grcli ipsec sa add in spi 0x2000 if_id 7 src 172.16.1.3 dst 172.16.1.1 key $k_in4 \
	&& fail "duplicate inbound SPI accepted"
grcli ipsec sa add in spi 0x3000 if_id 8 src 172.16.1.2 dst 172.16.1.1 key $k_in4 \
	&& fail "SA without interface accepted"

grcli ipsec sa flush
[ "$(grcli -j ipsec sa show | jq length)" -eq 0 ] || fail "SAs left after flush"

# Deleting an interface deletes its SAs.
grcli ipsec sa add out spi 0x1000 if_id 7 src 172.16.1.1 dst 172.16.1.2 key $k_out4
grcli ipsec sa add in spi 0x2000 if_id 7 src 172.16.1.2 dst 172.16.1.1 key $k_in4
grcli interface del esp0
[ "$(grcli -j ipsec sa show | jq length)" -eq 0 ] || fail "SAs left after interface deletion"

# Shutting down with an interface and SAs left must not crash.
grcli interface add ipsec esp0 if_id 7
grcli ipsec sa add out spi 0x1000 if_id 7 src 172.16.1.1 dst 172.16.1.2 key $k_out4
grcli ipsec sa add in spi 0x2000 if_id 7 src 172.16.1.2 dst 172.16.1.1 key $k_in4
kill -INT "$grout_pid"
wait "$grout_pid" || fail "grout crashed on shutdown with IPsec SAs"
# grout has been shutdown, avoid running any grcli command
sed -i '/^grcli/d' $tmp/cleanup

#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Vincent Jardin <vjardin@free.fr>, Free Mobile

# ICMPv6 errors sent to the source of the packets that cannot be forwarded.

. $(dirname $0)/_init.sh

port_add p0
port_add p1 mtu 1400
grcli address add fd00:ba4:0::1/64 iface p0
grcli address add fd00:ba4:1::1/64 iface p1

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	ip link set $p mtu 1500
	move_to_netns $p $ns
	ip -n $ns addr add fd00:ba4:$n::2/64 dev $p
	ip -n $ns route add default via fd00:ba4:$n::1
done

ip netns exec n0 ping -i0.01 -c3 -n fd00:ba4:1::2

# capture_error TYPE COMMAND...
capture_error() {
	local type="$1" pid
	shift
	mark_events
	timeout 10 grcli capture iface p0 direction out count 1 \
		filter "ip6[40]=$type" > $tmp/error.pcapng &
	pid=$!
	wait_event -t10 "capture start"
	"$@" && fail "unexpected success: $*"
	wait $pid || fail "no ICMPv6 error of type $type"
}

# A large invoking packet is truncated: the error is 1280 bytes long.
capture_error 3 ip netns exec n0 ping -c1 -W1 -t1 -s 1400 -n fd00:ba4:1::2
$pktcheck read $tmp/error.pcapng --equal IPv6.plen=1240 ||
	fail "error larger than the minimum MTU"
# A small one is copied as a whole.
capture_error 3 ip netns exec n0 ping -c1 -W1 -t1 -n fd00:ba4:1::2
$pktcheck read $tmp/error.pcapng --equal IPv6.plen=112 ||
	fail "invoking packet not copied as a whole"

counter() {
	grcli -j stats show software | jq -r --arg n "$1" \
		'[.[] | select(.node == $n) | .packets] | add // 0'
}

# A packet which is larger than the MTU of the output interface is not
# forwarded: its source is notified, with the MTU and no more than 1280 bytes.
capture_error 2 ip netns exec n0 ping -c1 -W1 -s 1400 -n fd00:ba4:1::2
$pktcheck read $tmp/error.pcapng --equal ICMPv6PacketTooBig.mtu=1400 ||
	fail "MTU not reported"
$pktcheck read $tmp/error.pcapng --equal IPv6.plen=1240 ||
	fail "error larger than the minimum MTU"
[ "$(counter ip6_error_pkt_too_big)" -eq 1 ] || fail "packet too big error not counted"
ip -n n0 route get fd00:ba4:1::2 | grep -qw 'mtu 1400' || fail "path MTU not learned"
ip netns exec n0 ping -i0.01 -c3 -s 1400 -n fd00:ba4:1::2
ip netns exec n0 ip -6 route flush cache
ip netns exec n0 tracepath -n fd00:ba4:1::2 | tee $tmp/tracepath
grep -qw 'pmtu 1400' $tmp/tracepath || fail "tracepath did not discover the path MTU"

# The errors are rate limited with the budget of the path MTU errors. With one
# error per second.
grcli graph config set icmp-pmtu-rate 1
sleep 1
limited=$(counter error_rate_limited)
for _ in $(seq 10); do
	ip netns exec n0 ip -6 route flush cache
	timeout 0.1 ip netns exec n0 ping -q -c1 -s 1400 -n fd00:ba4:1::2 || true
done
[ "$(counter error_rate_limited)" -ge $((limited + 5)) ] \
	|| fail "packet too big errors are not rate limited"
grcli graph config set icmp-pmtu-rate 0

# The other errors do not starve them: while probes of hop limit 1 keep the
# budget of the other errors drained, a packet too big is still sent.
grcli graph config set icmp-error-rate 1
limited=$(counter error_rate_limited)
# ping gives up at the first error that comes back
ip netns exec n0 python3 -c "
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.sendrecv import send

send(IPv6(dst='fd00:ba4:1::2', hlim=1) / UDP(dport=33434), count=1000, inter=0.01, verbose=0)
" &
flood=$!
SECONDS=0
until [ "$(counter error_rate_limited)" -gt "$limited" ]; do
	[ "$SECONDS" -lt 3 ] || fail "time exceeded errors are not rate limited"
	sleep 0.1
done
ip netns exec n0 ip -6 route flush cache
capture_error 2 ip netns exec n0 ping -c1 -W1 -s 1400 -n fd00:ba4:1::2
$pktcheck read $tmp/error.pcapng --equal ICMPv6PacketTooBig.mtu=1400 ||
	fail "packet too big starved by the other errors"
kill_wait $flood 2 || true
grcli graph config set icmp-error-rate 0

grcli interface set port p0 err-ignore on
ip netns exec n0 ip -6 route flush cache
ignored=$(counter error_ignored)
sent=$(counter ip6_error_pkt_too_big)
ip netns exec n0 ping -c1 -W1 -s 1400 -M do -n fd00:ba4:1::2 && fail "unexpected reply"
[ "$(counter error_ignored)" -eq $((ignored + 1)) ] || fail "large packet not counted as ignored"
ip -n n0 route get fd00:ba4:1::2 | grep -qw 'mtu 1400' && fail "path MTU learned without error"
grcli interface set port p0 err-ignore off
capture_error 2 ip netns exec n0 ping -c1 -W1 -s 1400 -M do -n fd00:ba4:1::2
$pktcheck read $tmp/error.pcapng --equal ICMPv6PacketTooBig.mtu=1400 ||
	fail "MTU not reported again"
[ "$(counter ip6_error_pkt_too_big)" -eq $((sent + 2)) ] || fail "packets not counted by the node"

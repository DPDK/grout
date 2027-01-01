#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Thilak Raj Surendra Babu

# Invalid IPsec requests, and invalid ESP packets: everything must be rejected
# for the expected reason, without side effects on the valid SAs.

. $(dirname $0)/_init.sh

# ESP needs the aesni_gcm crypto driver of DPDK, which is only built with
# libipsec-mb (x86_64 only).
if grep -qs 'IPsec security associations are not available' $tmp/grout.log $tmp/grout.err; then
	echo "$0: IPsec is not available: DPDK was built without libipsec-mb"
	exit 125
fi

key() { # [LENGTH]
	echo "0x$(od -An -v -N${1:-20} -tx1 /dev/urandom | tr -d ' \n')"
}

# expect_err REASON COMMAND...: COMMAND must fail and report REASON.
expect_err() {
	local reason=$1 out
	shift
	if out=$("$@" 2>&1); then
		fail "accepted, expected $reason: $*"
	fi
	grep -qF "$reason" <<<"$out" || fail "expected $reason, got '$out': $*"
}

sa_count() {
	grcli -j ipsec sa show | jq length
}

# sa_stat SPI FIELD
sa_stat() {
	grcli -j ipsec sa show | jq -r \
		".[] | select(.spi == \"$(printf 0x%08x $1)\") | .$2"
}

# drops NODE: number of packets that went through a drop node.
drops() {
	grcli -j stats show software brief pattern "$1" | jq -r ".$1 // 0"
}

# wait_value EXPECTED DESCRIPTION COMMAND...
wait_value() {
	local expected=$1 desc=$2 value
	shift 2
	SECONDS=0
	while value=$("$@"); [ "$value" != "$expected" ]; do
		[ "$SECONDS" -le 5 ] || fail "$desc: expected $expected, got $value"
		sleep 0.1
	done
}

port_add p1
grcli address add 172.16.1.1/24 iface p1
grcli address add 172.16.3.1/24 iface p1
grcli interface add ipsec esp0 if_id 7
grcli address add 10.98.0.1/24 iface esp0
grcli address add fd00:98::1/64 iface esp0

# Configuration ###############################################################

ep_out="src 172.16.1.1 dst 172.16.1.2"
ep_in="src 172.16.1.2 dst 172.16.1.1"

# Interfaces.
expect_err EADDRINUSE grcli interface add ipsec esp1 if_id 7
expect_err "invalid arguments" grcli interface add ipsec esp1 if_id 0
expect_err "invalid arguments" grcli interface add ipsec esp1
[ "$(grcli -j interface show type ipsec | jq length)" -eq 1 ] || fail "stray ipsec interface"

# Values refused by the command line.
expect_err "invalid arguments" grcli ipsec sa add out spi 255 if_id 7 $ep_out key $(key)
expect_err "invalid arguments" grcli ipsec sa add out spi 0x100000000 if_id 7 $ep_out key $(key)
expect_err "invalid arguments" grcli ipsec sa add out spi 0x1000 if_id 0 $ep_out key $(key)
expect_err "invalid arguments" grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out
expect_err "invalid arguments" grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key 19)
expect_err "invalid arguments" grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key 37)
expect_err "invalid arguments" grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key 19)zz
expect_err "invalid arguments" grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $(key) window 4097
expect_err "invalid arguments" grcli ipsec sa add out spi 0x1000 if_id 7 \
	src fd00::1 dst fd00::2 key $(key)

# Values refused by grout. A 16 byte key must come with its 4 byte salt.
expect_err EINVAL grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key 24)
expect_err EINVAL grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key)0
expect_err EINVAL grcli ipsec sa add out spi 0x1000 if_id 7 \
	src 172.16.1.1 dst 172.16.1.1 key $(key)
expect_err EINVAL grcli ipsec sa add out spi 0x1000 if_id 7 \
	src 0.0.0.0 dst 172.16.1.2 key $(key)
expect_err EINVAL grcli ipsec sa add out spi 0x1000 if_id 7 \
	src 172.16.1.1 dst 0.0.0.0 key $(key)
expect_err EINVAL grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $(key) window 0 esn
expect_err ENODEV grcli ipsec sa add out spi 0x1000 if_id 8 $ep_out key $(key)
expect_err ENOENT grcli ipsec sa del spi 0x1000 dst 172.16.1.2
[ "$(sa_count)" -eq 0 ] || fail "SA installed by an invalid request"

# The command line cannot express these: send them to the API socket.
cat > $tmp/api.py <<'PY'
import errno
import os
import re
import socket
import struct
import sys

HELLO = 0xCAFE1981
SA_ADD, SA_DEL, SA_GET = 0xE5E50002, 0xE5E50003, 0xE5E50004
IP4, IP6 = socket.AF_INET, socket.AF_INET6
MAX_SA = 4096

with open(sys.argv[1]) as f:
    version = int(re.search(r"GR_API_VERSION (\d+)", f.read()).group(1))

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(os.environ["GROUT_SOCK_PATH"])
failed = False


def recv(size):
    buf = b""
    while len(buf) < size:
        data = sock.recv(size - len(buf))
        if not data:
            sys.exit("fail: grout closed the connection")
        buf += data
    return buf


def request(req_type, payload):
    sock.sendall(struct.pack("=III", 1, req_type, len(payload)) + payload)
    _, status, size = struct.unpack("=III", recv(12))
    recv(size)
    return status


def addr(af, ip):
    return struct.pack("=B3x16s", af, socket.inet_pton(af, ip))


def sa_key(spi=0x5000, af=IP4, dst="172.16.1.2"):
    return struct.pack("=I", spi) + addr(af, dst)


def sa(
    spi=0x5000,
    direction=2,
    alg=1,
    flags=0,
    inner=IP4,
    src=(IP4, "172.16.1.1"),
    dst=(IP4, "172.16.1.2"),
    window=0,
    sport=0,
    dport=0,
    key_len=20,
):
    buf = struct.pack("=IIBBBB", spi, 7, direction, alg, flags, inner)
    buf += addr(*src) + addr(*dst)
    buf += struct.pack("=HHH2x", window, sport, dport)
    return buf + struct.pack("=B36s3x", key_len, os.urandom(36))


def check(name, expected, status):
    global failed
    ok = status == expected
    failed |= not ok
    print(
        f"{'ok' if ok else 'FAIL'}: {name}: {errno.errorcode.get(status, status)}"
        f" (expected {errno.errorcode.get(expected, expected)})"
    )


check("hello", 0, request(HELLO, struct.pack("=I128s", version, b"")))

# The requests below differ from this one by a single field.
check("valid SA", 0, request(SA_ADD, sa()))
check("valid get", 0, request(SA_GET, sa_key()))
check("valid delete", 0, request(SA_DEL, sa_key()))

v6 = (IP6, "fd00::1")
for name, expected, args in (
    ("direction 0", errno.EINVAL, {"direction": 0}),
    ("direction 3", errno.EINVAL, {"direction": 3}),
    ("algorithm 0", errno.EPROTONOSUPPORT, {"alg": 0}),
    ("algorithm 2", errno.EPROTONOSUPPORT, {"alg": 2}),
    ("UDP encapsulation flag", errno.EOPNOTSUPP, {"flags": 2}),
    ("unknown flag", errno.EOPNOTSUPP, {"flags": 0x80}),
    ("UDP source port", errno.EINVAL, {"sport": 4500}),
    ("UDP destination port", errno.EINVAL, {"dport": 4500}),
    ("no inner family", errno.EAFNOSUPPORT, {"inner": 0}),
    ("unknown inner family", errno.EAFNOSUPPORT, {"inner": 99}),
    ("IPv6 source", errno.EAFNOSUPPORT, {"src": v6}),
    ("IPv6 destination", errno.EAFNOSUPPORT, {"dst": v6}),
    ("SPI 0", errno.EINVAL, {"spi": 0}),
    ("reserved SPI 255", errno.EINVAL, {"spi": 255}),
    ("window too large", errno.ERANGE, {"direction": 1, "window": 4097}),
    ("no key", errno.EINVAL, {"key_len": 0}),
    ("key without salt", errno.EINVAL, {"key_len": 16}),
    ("key length over the buffer", errno.EINVAL, {"key_len": 255}),
):
    check(name, expected, request(SA_ADD, sa(**args)))

check("truncated add", errno.EMSGSIZE, request(SA_ADD, sa()[:-1]))
check("empty add", errno.EMSGSIZE, request(SA_ADD, b""))
check("truncated delete", errno.EMSGSIZE, request(SA_DEL, sa_key()[:-1]))
check("delete unknown SA", errno.ENOENT, request(SA_DEL, sa_key()))
check("get unknown SA", errno.ENOENT, request(SA_GET, sa_key()))
check("get with IPv6 address", errno.ENOENT, request(SA_GET, sa_key(0x5000, *v6)))

sys.exit(failed)
PY
python3 $tmp/api.py $here/../api/gr_api.h || fail "API validation"
[ "$(sa_count)" -eq 0 ] || fail "SA installed by an invalid API request"

# Duplicates and changes that would leave SAs inconsistent.
grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key)
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $(key)
expect_err EEXIST grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key)
expect_err EEXIST grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $(key)
expect_err EEXIST grcli ipsec sa add in spi 0x2000 if_id 7 \
	src 172.16.1.2 dst 172.16.3.1 key $(key)
expect_err ENOENT grcli ipsec sa del spi 0x1000 dst 172.16.1.9
grcli interface add vrf blue
expect_err EBUSY grcli interface set ipsec esp0 if_id 9
expect_err EBUSY grcli interface set ipsec esp0 vrf blue
[ "$(sa_count)" -eq 2 ] || fail "SAs changed by a refused request"
[ "$(sa_stat 0x1000 flags)" = active ] || fail "outbound SA not active after refused requests"
grcli ipsec sa flush

# Outbound packets ############################################################

netns_add n1
move_to_netns x-p1 n1
ip -n n1 addr add 172.16.1.2/24 dev x-p1
ping -i0.01 -c3 -n 172.16.1.2 || fail "underlay ping failed"

# capture FILE COUNT FILTER: start capturing COUNT packets received by n1.
capture() {
	rm -f $tmp/tcpdump.err
	ip netns exec n1 timeout 20 tcpdump -i x-p1 -U -c $2 -w $1 "$3" 2>$tmp/tcpdump.err &
	capture_pid=$!
	SECONDS=0
	while ! grep -q "listening on" $tmp/tcpdump.err; do
		[ "$SECONDS" -le 5 ] || fail "tcpdump did not start"
		sleep 0.1
	done
}

# Without an outbound SA for the inner family, packets must be dropped and not
# sent in the clear. The last ping, outside of the tunnel, ends the capture and
# shows that a leak would have been seen.
check_no_leak() { # ADDRESS
	local before=$(drops ipsec_output_no_sa)
	capture $tmp/leak.pcap 1 \
		"icmp6[icmp6type] == icmp6-echo or icmp[icmptype] == icmp-echo or esp"
	ping -i0.01 -c3 -W1 -n $1 && fail "ping without outbound SA succeeded"
	ping -c1 -W1 -n 172.16.1.2 || fail "underlay ping failed"
	wait $capture_pid || fail "nothing captured"
	$pktcheck read $tmp/leak.pcap -l ICMP -e IP.dst=172.16.1.2 ||
		fail "packet to $1 sent without an SA"
	[ "$(drops ipsec_output_no_sa)" -ge $((before + 3)) ] ||
		fail "packets to $1 not counted as dropped"
}
check_no_leak 10.98.0.2
check_no_leak fd00:98::2
grcli ipsec sa add out spi 0x1000 if_id 7 $ep_out key $(key)
check_no_leak fd00:98::2
grcli ipsec sa del spi 0x1000 dst 172.16.1.2
check_no_leak 10.98.0.2

# Inbound packets #############################################################

# Let Linux encrypt pings that grout cannot decrypt yet, and save the packets.
# They have consecutive sequence numbers, starting from 1.
k4=$(key) k6=$(key)
ip -n n1 link add esp0 type xfrm dev x-p1 if_id 7
ip -n n1 link set esp0 up
ip -n n1 addr add 10.98.0.2/24 dev esp0
ip -n n1 addr add fd00:98::2/64 dev esp0 nodad
ip -n n1 xfrm state add $ep_in proto esp spi 0x2000 reqid 1 mode tunnel \
	aead "rfc4106(gcm(aes))" $k4 128 if_id 7
ip -n n1 xfrm state add $ep_in proto esp spi 0x2001 reqid 2 mode tunnel \
	aead "rfc4106(gcm(aes))" $k6 128 if_id 7 sel src ::/0 dst ::/0
ip -n n1 xfrm policy add dir out src 0.0.0.0/0 dst 0.0.0.0/0 if_id 7 \
	tmpl $ep_in proto esp mode tunnel reqid 1
ip -n n1 xfrm policy add dir out src ::/0 dst ::/0 if_id 7 \
	tmpl $ep_in proto esp mode tunnel reqid 2

before=$(drops ipsec_input_no_sa)
capture $tmp/esp4.pcap 140 "esp and ip[20:4] == 0x2000"
ip netns exec n1 ping -q -i0.002 -c140 -W1 -n 10.98.0.1 && fail "ping without inbound SA succeeded"
wait $capture_pid || fail "could not capture IPv4 ESP packets"
capture $tmp/esp6.pcap 3 "esp and ip[20:4] == 0x2001"
ip netns exec n1 ping -q -i0.002 -c3 -W1 -n fd00:98::1 && fail "ping without inbound SA succeeded"
wait $capture_pid || fail "could not capture IPv6 ESP packets"
[ "$(drops ipsec_input_no_sa)" -ge $((before + 143)) ] || fail "unknown SPIs not counted"

# Send saved packets, after modifying them.
cat > $tmp/inject.py <<'PY'
import sys

from scapy.layers.inet import IP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.sendrecv import sendp
from scapy.utils import rdpcap

ICV = 16


def put(esp, offset, data):
    return esp[:offset] + data + esp[offset + len(data) :]


def flip(esp, offset):
    offset %= len(esp)
    return put(esp, offset, bytes([esp[offset] ^ 1]))


# The ESP header is the SPI, the sequence number, then the IV.
MODS = {
    "asis": lambda e: [e],
    "icv": lambda e: [flip(e, -1), flip(e, -ICV)],
    "noicv": lambda e: [e[:-ICV] + bytes(ICV)],
    "cipher": lambda e: [flip(e, 16), flip(e, -ICV - 1)],
    "iv": lambda e: [flip(e, 8)],
    # Forged sequence numbers: close, and as far as possible.
    "seq": lambda e: [put(e, 4, bytes([0, 0, 0, 99])), put(e, 4, b"\xff" * 4)],
    "seq0": lambda e: [put(e, 4, bytes(4))],
    # Truncated after the header: header only, IV, partial and full ICV,
    # and lengths that are not a multiple of 4.
    "short": lambda e: [e[:n] for n in (8, 12, 16, 24, 31, 32, 33, 36, len(e) - 4)],
    "long": lambda e: [e + bytes(4)],
    # Too short to hold an SPI and a sequence number.
    "nohdr": lambda e: [e[:n] for n in (0, 1, 4, 7)],
    "spi": lambda e: [put(e, 0, bytes([0, 0, 0x99, 0x99])), put(e, 0, bytes(4))],
    "dst": lambda e: [e],
}

frames = []
packets = rdpcap(sys.argv[1])
for arg in sys.argv[2:]:
    mod, seq = arg.split(":")
    # Raw bytes after the outer IPv4 header, without any dissection.
    pkt = packets[int(seq) - 1]
    esp = bytes(pkt[IP].payload)
    assert int.from_bytes(esp[4:8], "big") == int(seq), "unexpected sequence number"
    dst = "172.16.3.1" if mod == "dst" else pkt[IP].dst
    for data in MODS[mod](esp):
        eth = Ether(src=pkt[Ether].src, dst=pkt[Ether].dst)
        frames.append(eth / IP(src=pkt[IP].src, dst=dst, proto=50) / Raw(data))
sendp(frames, iface="x-p1", verbose=False)
PY
inject() { # FILE MODIFICATION:SEQUENCE...
	local file=$1
	shift
	ip netns exec n1 python3 $tmp/inject.py $tmp/$file.pcap "$@"
}

sa_counters() {
	echo "$(sa_stat $1 packets)/$(sa_stat $1 errors)"
}

# check_sa DESCRIPTION SPI ACCEPTED REJECTED FILE MODIFICATION:SEQUENCE...
check_sa() {
	local desc=$1 spi=$2 accepted=$3 rejected=$4
	local packets=$(sa_stat $2 packets) errors=$(sa_stat $2 errors)
	shift 4
	inject "$@"
	wait_value $((packets + accepted))/$((errors + rejected)) \
		"$desc (accepted/rejected)" sa_counters $spi
}

# check_drop DESCRIPTION NODE COUNT MODIFICATION:SEQUENCE...: packets dropped
# before they reach the SA.
check_drop() {
	local desc=$1 node=$2 count=$3
	local before=$(drops $2) counters=$(sa_counters 0x2000)
	shift 3
	inject esp4 "$@"
	wait_value $((before + count)) "$desc" drops $node
	[ "$(sa_counters 0x2000)" = "$counters" ] || fail "$desc: packet reached the SA"
}

grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $k4 window 64
check_sa "valid packets" 0x2000 2 0 esp4 asis:1 asis:2

# Every modified packet has a sequence number that was not received yet, so
# that only the integrity check can refuse it. The unmodified packet must be
# accepted afterwards: forged packets must not move the replay window.
check_sa "modified ICV" 0x2000 0 2 esp4 icv:3
check_sa "cleared ICV" 0x2000 0 1 esp4 noicv:3
check_sa "modified ciphertext" 0x2000 0 2 esp4 cipher:3
check_sa "modified IV" 0x2000 0 1 esp4 iv:3
check_sa "modified sequence number" 0x2000 0 2 esp4 seq:3
check_sa "sequence number 0" 0x2000 0 1 esp4 seq0:3
check_sa "truncated packets" 0x2000 0 9 esp4 short:3
check_sa "trailing bytes" 0x2000 0 1 esp4 long:3
check_drop "no ESP header" ipsec_input_invalid 4 nohdr:3
check_drop "wrong SPI" ipsec_input_no_sa 2 spi:3
check_drop "wrong destination" ipsec_input_no_sa 1 dst:3
check_sa "valid packet after forged ones" 0x2000 1 0 esp4 asis:3

# A bad packet does not affect the others of the same burst.
check_sa "mixed burst" 0x2000 3 2 esp4 asis:4 icv:5 asis:5 asis:6

# Replay protection, with a window of 64 packets.
check_sa "replay" 0x2000 0 2 esp4 asis:6 asis:1
check_sa "duplicate in a burst" 0x2000 1 1 esp4 asis:7 asis:7
check_sa "window moved" 0x2000 1 0 esp4 asis:100
check_sa "reordered in the window" 0x2000 1 0 esp4 asis:50
check_sa "older than the window" 0x2000 0 2 esp4 asis:8 asis:30

# Larger windows span several blocks of the replay bitmap.
grcli ipsec sa del spi 0x2000 dst 172.16.1.1
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $k4 window 128
check_sa "window of 128" 0x2000 3 0 esp4 asis:10 asis:40 asis:130
check_sa "reordered in a window of 128" 0x2000 2 0 esp4 asis:11 asis:63
check_sa "older than a window of 128" 0x2000 1 1 esp4 asis:140 asis:9

# An interface that is down does not receive, and the packet can come later.
grcli interface set ipsec esp0 down
check_drop "interface down" iface_input_admin_down 1 asis:60
grcli interface set ipsec esp0 up
check_sa "interface up again" 0x2000 1 0 esp4 asis:60

# SAs that do not match the peer.
grcli ipsec sa del spi 0x2000 dst 172.16.1.1
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $(key)
check_sa "wrong key" 0x2000 0 1 esp4 asis:1
grcli ipsec sa del spi 0x2000 dst 172.16.1.1
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key ${k4:0:34}$(key 4 | cut -c3-)
check_sa "wrong salt" 0x2000 0 1 esp4 asis:1
grcli ipsec sa del spi 0x2000 dst 172.16.1.1
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $k4 esn
check_sa "ESN not used by the peer" 0x2000 0 1 esp4 asis:1
grcli ipsec sa del spi 0x2000 dst 172.16.1.1

# The inner packet must be of the family of the SA.
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $k4 ipv6
check_sa "IPv4 packet on an IPv6 SA" 0x2000 0 1 esp4 asis:1
grcli ipsec sa add in spi 0x2001 if_id 7 $ep_in key $k6
check_sa "IPv6 packet on an IPv4 SA" 0x2001 0 1 esp6 asis:1
grcli ipsec sa flush

# Packets are refused again once the SA is deleted, and grout still works.
before=$(drops ipsec_input_no_sa)
inject esp4 asis:1
wait_value $((before + 1)) "deleted SA" drops ipsec_input_no_sa
grcli ipsec sa add in spi 0x2000 if_id 7 $ep_in key $k4
check_sa "valid packet at the end" 0x2000 1 0 esp4 asis:1

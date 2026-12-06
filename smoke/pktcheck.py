#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

"""
Select packets by dissected fields instead of parsing tcpdump text output.

Read a pcap/pcapng file or sniff a live interface and keep the packets that
carry all the requested layers and field values. Matching packets are printed
on stdout, one per line, as the requested field values or as a summary. The
exit status is 0 when at least --count packets matched, or when none did with
--count 0. Otherwise the captured packets are dumped on stderr to show what
was really seen.

Layers and fields are named after scapy, e.g. ICMP, IPv6.plen, UDP.sport or
IPv6ExtHdrSegmentRouting.segleft.
"""

import argparse
import sys

# Importing a layer module registers its dissection bindings. Only the
# protocol families used by the smoke tests are pulled in: scapy.all would
# load the whole library and double the startup time.
import scapy.layers.inet6  # noqa: F401
import scapy.layers.l2  # noqa: F401
import scapy.layers.vxlan  # noqa: F401
from scapy.config import conf
from scapy.sendrecv import sniff
from scapy.utils import rdpcap

# How many packets to dump on stderr when not enough of them matched.
MAX_DUMP = 20


def field_value(pkt, spec):
    """
    Return the value of a "LAYER.FIELD" specification, or None if the
    packet does not carry that layer.
    """
    name, _, field = spec.partition(".")
    if not field:
        raise ValueError(f"invalid field {spec!r}, expected LAYER.FIELD")
    layer = pkt.getlayer(name)
    if layer is None:
        return None
    return layer.getfieldval(field)


def matches(pkt, layers, equals):
    for name in layers:
        if not pkt.haslayer(name):
            return False
    for spec, expected in equals:
        value = field_value(pkt, spec)
        if value is None or str(value) != expected:
            return False
    return True


def packet_line(pkt, fields):
    if not fields:
        return pkt.summary()
    return "\t".join(str(field_value(pkt, f)) for f in fields)


def add_match_options(parser):
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=1,
        help="minimum number of matching packets, 0 to expect none (default: 1)",
    )
    parser.add_argument(
        "-l",
        "--layer",
        action="append",
        default=[],
        metavar="LAYER",
        help="only match packets carrying this layer (may be repeated)",
    )
    parser.add_argument(
        "-e",
        "--equal",
        action="append",
        default=[],
        metavar="LAYER.FIELD=VALUE",
        help="only match packets where this field has this value (may be repeated)",
    )
    parser.add_argument(
        "-F",
        "--field",
        action="append",
        default=[],
        metavar="LAYER.FIELD",
        help="print this field instead of the packet summary (may be repeated)",
    )


def parse_args():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    read = sub.add_parser("read", help="match packets from a pcap/pcapng file")
    read.add_argument("file", help="pcap or pcapng file to read")
    add_match_options(read)

    live = sub.add_parser("sniff", help="match packets captured on an interface")
    live.add_argument("iface", help="interface to capture on")
    live.add_argument("-f", "--filter", help="BPF filter expression")
    live.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=5,
        help="stop capturing after this many seconds (default: 5)",
    )
    live.add_argument(
        "-r",
        "--ready",
        help="create this file once the capture is active",
    )
    add_match_options(live)

    args = parser.parse_args()

    equals = []
    for arg in args.equal:
        spec, sep, value = arg.partition("=")
        if not sep:
            parser.error(f"invalid --equal {arg!r}, expected LAYER.FIELD=VALUE")
        equals.append((spec, value))
    args.equal = equals

    return args


def main():
    args = parse_args()
    seen = []
    matched = []

    def handle(pkt):
        seen.append(pkt)
        if matches(pkt, args.layer, args.equal):
            matched.append(pkt)
            print(packet_line(pkt, args.field), flush=True)
        # With --count 0, keep capturing until the timeout: the whole point is
        # to prove that nothing matches.
        return args.count > 0 and len(matched) >= args.count

    def ready():
        if args.ready:
            open(args.ready, "w").close()

    if args.mode == "read":
        # Unlike a live capture, reading a file is cheap: never stop early so
        # that all matching packets are reported, not only the first --count.
        for pkt in rdpcap(args.file):
            handle(pkt)
    else:
        # Match tcpdump -p: the tests only expect traffic addressed to the
        # capturing interface.
        conf.sniff_promisc = 0
        sniff(
            iface=args.iface,
            filter=args.filter,
            timeout=args.timeout,
            store=False,
            started_callback=ready,
            stop_filter=handle,
        )

    if args.count == 0:
        if not matched:
            return 0
        reason = f"{len(matched)} packets matched but none was expected:"
        dump = matched
    else:
        if len(matched) >= args.count:
            return 0
        reason = (
            f"only {len(matched)}/{args.count} packets matched "
            f"out of {len(seen)} examined:"
        )
        dump = seen

    print(reason, file=sys.stderr)
    for pkt in dump[:MAX_DUMP]:
        print(f"    {pkt!r}", file=sys.stderr)
    if len(dump) > MAX_DUMP:
        print(f"    ... and {len(dump) - MAX_DUMP} more", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

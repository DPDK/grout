#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Robin Jarry

. $(dirname $0)/_init.sh

# configure a bunch of stuff
grcli -xe <<EOF
interface add vrf gr-vrf1
interface add vrf gr-vrf2
interface add bond bond0 mode lacp description "foo bar baz"
interface add port p0 devargs net_null0,no-rx=1 rxqs 2 domain bond0
interface add port p1 devargs net_null1,no-rx=1 rxqs 2 domain bond0
interface add vlan v42 parent bond0 vlan-id 42 vrf gr-vrf1
interface add vlan v43 parent bond0 vlan-id 43 vrf gr-vrf2
nexthop add l3 iface v42 id 42 address 1.2.3.4
nexthop add l3 iface v42 id 45
nexthop add l3 iface v42 id 47 address 1.2.3.7
nexthop add l3 iface v43 id 1042 address f00:ba4::1
nexthop add l3 iface v43 id 1047 address f00:ba4::100
nexthop add l3 iface v42 address ba4:f00::1 mac ba:d0:ca:ca:00:02
nexthop add l3 iface v43 address 4.3.2.1 mac ba:d0:ca:ca:00:01
nexthop add blackhole id 666 vrf gr-vrf1
nexthop add reject id 123456 vrf gr-vrf2
address add 10.0.0.1/24 iface v42
address add 10.1.0.1/24 iface v43
route add 0.0.0.0/0 via 10.0.0.2 vrf gr-vrf1
route add 4.5.21.2/27 via id 47 vrf gr-vrf1
route add 172.16.47.0/24 via id 1047 vrf gr-vrf2
interface add ipip tun0 local 10.0.0.1 remote 10.0.0.111 vrf gr-vrf1
address add 2345::1/24 iface v42
address add 2346::1/24 iface v43
route add ::/0 via 2345::2 vrf gr-vrf1
route add 2521:111::4/37 via id 1047 vrf gr-vrf1
route add 2521:112::/64 via id 45 vrf gr-vrf2
route add 2521:113::/64 via id 47 vrf gr-vrf1
EOF

# dump all metrics
curl --fail --noproxy '*' http://localhost:9111/metrics

scrape() {
	curl --fail --silent --globoff --noproxy '*' "http://localhost:9111/metrics$1" |
		sed -En 's/^# TYPE (grout_[a-z0-9_]+) .*/\1/p' | sort -u
}

scrape '?collect[]=nexthop' > $tmp/metrics
[ "$(cat $tmp/metrics)" = grout_nexthop_count ] || fail "collect[]=nexthop returns $(cat $tmp/metrics)"
scrape '?collect[]=rib4&collect[]=rib6' > $tmp/metrics
grep -q '^grout_rib4_' $tmp/metrics || fail "collect[]=rib4 has no rib4 metric"
grep -q '^grout_rib6_' $tmp/metrics || fail "collect[]=rib6 has no rib6 metric"
grep -qv '^grout_[fr]ib[46]_' $tmp/metrics && fail "collect[]=rib4&collect[]=rib6 has other metrics"

curl --fail --silent --noproxy '*' http://localhost:9111/collectors > $tmp/collectors
grep -qx control_queue $tmp/collectors || fail "/collectors does not list control_queue"
grep -vx '[a-z0-9_]\+' $tmp/collectors && fail "/collectors has invalid names"

# prometheus encodes the brackets
scrape '?collect%5B%5D=nexthop' > $tmp/metrics
[ "$(cat $tmp/metrics)" = grout_nexthop_count ] || fail "collect%5B%5D=nexthop returns $(cat $tmp/metrics)"

scrape '?exclude[]=iface&exclude[]=graph' > $tmp/metrics
grep -q '^grout_iface_\|^grout_node_' $tmp/metrics && fail "excluded collectors are returned"
grep -q '^grout_nexthop_count$' $tmp/metrics || fail "exclude[] drops other collectors"

scrape '?collect[]=nexthop&exclude[]=nexthop' > $tmp/metrics
[ -s $tmp/metrics ] && fail "an excluded collector is returned"

curl --silent --globoff --noproxy '*' -o $tmp/body -w '%{http_code}' \
	'http://localhost:9111/metrics?collect[]=nope' > $tmp/code
[ "$(cat $tmp/code)" = 400 ] || fail "unknown collector: HTTP $(cat $tmp/code)"
[ "$(cat $tmp/body)" = "Unknown collector" ] || fail "unknown collector: $(cat $tmp/body)"

curl --silent --globoff --noproxy '*' -o /dev/null -w '%{http_code}' \
	'http://localhost:9111/metrics?collect[]=nexthop&foo' > $tmp/code
[ "$(cat $tmp/code)" = 400 ] || fail "malformed query: HTTP $(cat $tmp/code)"

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Robin Jarry

// clang-format off
#include <gr_api_client_impl.h>
// clang-format on

#include <gr_string.h>

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Prefix length distribution entry: prefix length and its weight in
// parts per thousand. Weights must sum to 1000.
struct prefix_dist {
	uint8_t prefixlen;
	uint16_t weight; // parts per thousand
	uint32_t seq; // per-bucket sequence counter
};

// Real-world IPv4 BGP table prefix length distribution (2026 data).
// Source: CIDR report / bgp.potaroo.net
static struct prefix_dist ipv4_dist[] = {
	{16, 14, 0}, // 1.4%
	{17, 8, 0}, // 0.8%
	{18, 14, 0}, // 1.4%
	{19, 25, 0}, // 2.5%
	{20, 45, 0}, // 4.5%
	{21, 51, 0}, // 5.1%
	{22, 109, 0}, // 10.9%
	{23, 106, 0}, // 10.6%
	{24, 620, 0}, // 62.0%
	{32, 8, 0}, // 0.8% host routes
};

// Real-world IPv6 BGP table prefix length distribution (2026 data).
// Source: bgp.potaroo.net / APNIC
static struct prefix_dist ipv6_dist[] = {
	{32, 130, 0}, // 13.0%
	{36, 40, 0}, // 4.0%
	{40, 95, 0}, // 9.5%
	{44, 105, 0}, // 10.5%
	{48, 500, 0}, // 50.0%
	{128, 10, 0}, // 1.0% host routes
	{46, 50, 0}, // 5.0% misc prefix lengths
	{42, 40, 0}, // 4.0%
	{38, 30, 0}, // 3.0%
};

// Pick a prefix length from the distribution table and return its
// per-bucket sequence number. Uses deterministic round-robin across
// buckets based on route index modulo 1000.
static struct prefix_dist *pick_prefix(addr_family_t af, uint32_t index) {
	uint32_t slot = index % 1000;
	struct prefix_dist *dist;
	uint32_t cumulative = 0;
	unsigned len;

	switch (af) {
	case GR_AF_IP4:
		dist = ipv4_dist;
		len = ARRAY_DIM(ipv4_dist);
		break;
	case GR_AF_IP6:
		dist = ipv6_dist;
		len = ARRAY_DIM(ipv6_dist);
		break;
	default:
		abort();
	}

	for (size_t i = 0; i < len; i++) {
		cumulative += dist[i].weight;
		if (slot < cumulative)
			return &dist[i];
	}

	return &dist[len - 1];
}

// Number of distinct blackhole nexthops to create. Routes are spread
// across these round-robin to prevent DPDK's tbl8 recycling from
// collapsing groups that have a single homogeneous nexthop value.
// Real-world BGP tables have roughly 1 unique nexthop per 10 prefixes.
// 2048 is enough to defeat the optimization without being excessive.
#define NUM_NEXTHOPS 2048

// Nexthops that no route references. Deleting one of them used to walk
// the routing table of every VRF, for both address families, looking for
// routes that cannot exist.
#define NUM_UNUSED 1000
#define UNUSED_NH_ID (NUM_NEXTHOPS + 1)

// Neighbors, each one owning the host route of its own address like the
// ones installed by ARP/NDP learning. Deleting one of them only needs to
// delete that single route.
#define NUM_NEIGH 1000
#define NEIGH_NH_ID (UNUSED_NH_ID + NUM_UNUSED)

static int add_blackhole_nexthops(struct gr_api_client *c, uint32_t first_id, unsigned count) {
	struct gr_nh_add_req req = {
		.exist_ok = false,
		.nh.type = GR_NH_T_BLACKHOLE,
		.nh.origin = GR_NH_ORIGIN_STATIC,
		.nh.vrf_id = GR_VRF_DEFAULT_ID,
	};

	for (unsigned i = 0; i < count; i++) {
		req.nh.nh_id = first_id + i;
		if (gr_api_client_send_recv(c, GR_NH_ADD, sizeof(req), &req, NULL) < 0) {
			perror("GR_NH_ADD");
			return -1;
		}
	}

	return 0;
}

static int del_nexthops(struct gr_api_client *c, uint32_t first_id, unsigned count) {
	struct gr_nh_del_req req = {.missing_ok = false};

	for (unsigned i = 0; i < count; i++) {
		req.nh.nh_id = first_id + i;
		if (gr_api_client_send_recv(c, GR_NH_DEL, sizeof(req), &req, NULL) < 0) {
			perror("GR_NH_DEL");
			return -1;
		}
	}

	return 0;
}

static int inject_ipv4(struct gr_api_client *c, uint32_t count) {
	struct gr_ip4_route_add_req req = {
		.vrf_id = GR_VRF_DEFAULT_ID,
		.exist_ok = false,
		.origin = GR_NH_ORIGIN_STATIC,
	};

	for (uint32_t i = 0; i < count; i++) {
		struct prefix_dist *p = pick_prefix(GR_AF_IP4, i);
		uint32_t seq = p->seq++;

		// Generate a unique prefix for this bucket. Place the
		// sequence number in the high bits of the network portion
		// so that shorter prefixes don't overlap with each other.
		// Start at 1.x.x.x to avoid 0.0.0.0/0.
		uint32_t ip = (seq + 1) << (32 - p->prefixlen);
		req.dest.prefixlen = p->prefixlen;
		req.dest.ip = htonl(ip);
		req.nh_id = (i % NUM_NEXTHOPS) + 1;

		if (gr_api_client_send_recv(c, GR_IP4_ROUTE_ADD, sizeof(req), &req, NULL) < 0) {
			perror("GR_IP4_ROUTE_ADD");
			return -1;
		}
	}

	return 0;
}

static int inject_ipv6(struct gr_api_client *c, uint32_t count) {
	struct gr_ip6_route_add_req req = {
		.vrf_id = GR_VRF_DEFAULT_ID,
		.exist_ok = false,
		.origin = GR_NH_ORIGIN_STATIC,
	};

	for (uint32_t i = 0; i < count; i++) {
		struct prefix_dist *p = pick_prefix(GR_AF_IP6, i);
		uint32_t seq = p->seq++;

		memset(&req.dest.ip, 0, sizeof(req.dest.ip));
		req.dest.prefixlen = p->prefixlen;

		// Use a different /8 base per bucket. Then left-align (seq+1)
		// into the bits between the base and the prefix boundary.
		uint8_t bucket = (uint8_t)(p - ipv6_dist);
		req.dest.ip.a[0] = 0x20 + bucket;

		// Left-align (seq+1) into the network bits after the /8
		// base prefix. For a /N prefix, we need (N-8) unique bits.
		// Place the sequence counter in the top (N-8) bits after
		// byte 0 so each value produces a distinct prefix.
		unsigned net_bits = p->prefixlen > 8 ? p->prefixlen - 8 : 1;
		uint32_t v = seq + 1;

		// Compute which byte within a[1..15] each bit of v maps to.
		// Bit 0 of v should map to bit (net_bits-1) after byte 0.
		unsigned bit_offset = net_bits > 32 ? net_bits - 32 : 0;
		uint32_t shifted = v << (32 - net_bits + bit_offset);
		unsigned start = bit_offset / 8;
		req.dest.ip.a[1 + start] = (shifted >> 24) & 0xff;
		req.dest.ip.a[2 + start] = (shifted >> 16) & 0xff;
		req.dest.ip.a[3 + start] = (shifted >> 8) & 0xff;
		req.dest.ip.a[4 + start] = shifted & 0xff;
		req.nh_id = (i % NUM_NEXTHOPS) + 1;

		if (gr_api_client_send_recv(c, GR_IP6_ROUTE_ADD, sizeof(req), &req, NULL) < 0) {
			perror("GR_IP6_ROUTE_ADD");
			return -1;
		}
	}

	return 0;
}

// Addresses of the simulated neighbors. They are taken from 100.64.0.0/10
// and fd00::/8, which the injected prefixes never use.
static ip4_addr_t neigh_ip4(unsigned n) {
	return htonl(0x64400000 + n);
}

static struct rte_ipv6_addr neigh_ip6(unsigned n) {
	struct rte_ipv6_addr ip = {.a = {[0] = 0xfd}};

	ip.a[12] = (n >> 24) & 0xff;
	ip.a[13] = (n >> 16) & 0xff;
	ip.a[14] = (n >> 8) & 0xff;
	ip.a[15] = n & 0xff;

	return ip;
}

static int add_neigh_route(struct gr_api_client *c, bool ipv6, unsigned n, uint32_t nh_id) {
	if (ipv6) {
		struct gr_ip6_route_add_req req = {
			.vrf_id = GR_VRF_DEFAULT_ID,
			.dest = {.ip = neigh_ip6(n), .prefixlen = 128},
			.nh_id = nh_id,
			.origin = GR_NH_ORIGIN_STATIC,
		};
		if (gr_api_client_send_recv(c, GR_IP6_ROUTE_ADD, sizeof(req), &req, NULL) < 0) {
			perror("GR_IP6_ROUTE_ADD");
			return -1;
		}
	} else {
		struct gr_ip4_route_add_req req = {
			.vrf_id = GR_VRF_DEFAULT_ID,
			.dest = {.ip = neigh_ip4(n), .prefixlen = 32},
			.nh_id = nh_id,
			.origin = GR_NH_ORIGIN_STATIC,
		};
		if (gr_api_client_send_recv(c, GR_IP4_ROUTE_ADD, sizeof(req), &req, NULL) < 0) {
			perror("GR_IP4_ROUTE_ADD");
			return -1;
		}
	}

	return 0;
}

// Create L3 nexthops with a static neighbor on an interface, each one with the host
// route of its own address, as ARP/NDP learning does for every neighbor.
static int add_neighbors(struct gr_api_client *c, bool ipv6, uint16_t iface_id, unsigned count) {
	struct gr_neigh_add_req neigh = {
		.neigh = {.iface_id = iface_id, .flags = GR_NEIGH_F_STATIC},
	};
	struct gr_nexthop_info_l3 *l3;
	struct gr_nh_add_req *req;
	int ret = -1;
	size_t len;

	len = sizeof(*req) + sizeof(*l3);
	req = calloc(1, len);
	if (req == NULL) {
		perror("calloc");
		return -1;
	}
	req->nh.type = GR_NH_T_L3;
	req->nh.origin = GR_NH_ORIGIN_STATIC;
	req->nh.iface_id = iface_id;
	l3 = (struct gr_nexthop_info_l3 *)req->nh.info;
	l3->af = ipv6 ? GR_AF_IP6 : GR_AF_IP4;
	neigh.neigh.af = l3->af;
	neigh.neigh.mac.addr_bytes[0] = 0x02;

	for (unsigned n = 0; n < count; n++) {
		req->nh.nh_id = NEIGH_NH_ID + n;
		if (ipv6)
			l3->ipv6 = neigh_ip6(n);
		else
			l3->ipv4 = neigh_ip4(n);
		neigh.neigh.ipv6 = l3->ipv6; // ipv6 encompasses ipv4
		neigh.neigh.mac.addr_bytes[2] = (n >> 24) & 0xff;
		neigh.neigh.mac.addr_bytes[3] = (n >> 16) & 0xff;
		neigh.neigh.mac.addr_bytes[4] = (n >> 8) & 0xff;
		neigh.neigh.mac.addr_bytes[5] = n & 0xff;

		if (gr_api_client_send_recv(c, GR_NH_ADD, len, req, NULL) < 0) {
			perror("GR_NH_ADD");
			goto out;
		}
		if (gr_api_client_send_recv(c, GR_NEIGH_ADD, sizeof(neigh), &neigh, NULL) < 0) {
			perror("GR_NEIGH_ADD");
			goto out;
		}
		if (add_neigh_route(c, ipv6, n, req->nh.nh_id) < 0)
			goto out;
	}

	ret = 0;
out:
	free(req);
	return ret;
}

static int get_iface_id(struct gr_api_client *c, const char *name, uint16_t *iface_id) {
	struct gr_iface_get_req req = {.iface_id = GR_IFACE_ID_UNDEF};
	const struct gr_iface_get_resp *resp;
	void *resp_ptr = NULL;

	if (gr_strcpy(req.name, sizeof(req.name), name) < 0) {
		perror(name);
		return -1;
	}
	if (gr_api_client_send_recv(c, GR_IFACE_GET, sizeof(req), &req, &resp_ptr) < 0) {
		perror("GR_IFACE_GET");
		return -1;
	}

	resp = resp_ptr;
	*iface_id = resp->iface.id;
	free(resp_ptr);

	return 0;
}

static int del_iface(struct gr_api_client *c, uint16_t iface_id) {
	struct gr_iface_del_req req = {.iface_id = iface_id};

	if (gr_api_client_send_recv(c, GR_IFACE_DEL, sizeof(req), &req, NULL) < 0) {
		perror("GR_IFACE_DEL");
		return -1;
	}

	return 0;
}

static int flush_nexthops(struct gr_api_client *c) {
	struct gr_nh_flush_req req = {.origin = GR_NH_ORIGIN_STATIC};

	if (gr_api_client_send_recv(c, GR_NH_FLUSH, sizeof(req), &req, NULL) < 0) {
		perror("GR_NH_FLUSH");
		return -1;
	}

	return 0;
}

// Number of routes installed in the default VRF.
static int get_used_routes(struct gr_api_client *c, bool ipv6, uint32_t *used) {
	int ret;

	*used = 0;

	if (ipv6) {
		struct gr_ip6_fib_info_list_req req = {GR_VRF_DEFAULT_ID};
		const struct gr_fib6_info *info;

		gr_api_client_stream_foreach (info, ret, c, GR_IP6_FIB_INFO_LIST, sizeof(req), &req)
			*used = info->used_routes;
		if (ret < 0) {
			perror("GR_IP6_FIB_INFO_LIST");
			return -1;
		}
	} else {
		struct gr_ip4_fib_info_list_req req = {GR_VRF_DEFAULT_ID};
		const struct gr_fib4_info *info;

		gr_api_client_stream_foreach (info, ret, c, GR_IP4_FIB_INFO_LIST, sizeof(req), &req)
			*used = info->used_routes;
		if (ret < 0) {
			perror("GR_IP4_FIB_INFO_LIST");
			return -1;
		}
	}

	return 0;
}

// Print how long a phase took, and its rate when it is a batch of
// individual API calls.
static void report(const char *phase, unsigned ops, gr_clock_ns_t start) {
	float duration = (float)(gr_clock_ns() - start) / (float)GR_NS_PER_S;

	printf("%-40s %8.3fs", phase, duration);
	if (ops > 1)
		printf("  %12.1f op/s", (float)ops / duration);
	printf("\n");
}

static void usage(const char *prog) {
	fprintf(stderr, "Usage: %s [-46f] [-s SOCK] [-n COUNT] [-i IFACE]\n", prog);
	fprintf(stderr, "  -4         Inject IPv4 routes (default)\n");
	fprintf(stderr, "  -6         Inject IPv6 routes\n");
	fprintf(stderr, "  -s SOCK    API socket path (default: $GROUT_SOCK_PATH)\n");
	fprintf(stderr, "  -n COUNT   Number of routes to inject (default: 10000)\n");
	fprintf(stderr, "  -i IFACE   Run the neighbor phases on IFACE and delete it\n");
	fprintf(stderr, "  -f         Flush all static nexthops at the end. This still\n");
	fprintf(stderr, "             walks the whole RIB once per nexthop that has\n");
	fprintf(stderr, "             routes, so it takes forever on a full view\n");
}

int main(int argc, char **argv) {
	const char *iface_name = NULL;
	const char *sock_path = NULL;
	struct gr_api_client *c;
	unsigned count = 10000;
	uint32_t installed = 0;
	uint16_t iface_id = 0;
	unsigned dist_count;
	bool flush = false;
	gr_clock_ns_t time;
	bool ipv6 = false;
	int ret;
	int o;

	while ((o = getopt(argc, argv, "46s:n:i:fh")) != -1) {
		switch (o) {
		case '4':
			break;
		case '6':
			ipv6 = true;
			break;
		case 's':
			sock_path = optarg;
			break;
		case 'n':
			count = strtoul(optarg, NULL, 10);
			break;
		case 'i':
			iface_name = optarg;
			break;
		case 'f':
			flush = true;
			break;
		case 'h':
		default:
			usage(argv[0]);
			return o == 'h' ? EXIT_SUCCESS : EXIT_FAILURE;
		}
	}

	c = gr_api_client_connect(sock_path);
	if (c == NULL) {
		perror("gr_api_client_connect");
		return EXIT_FAILURE;
	}

	printf("injecting %u %s routes over %u nexthops\n",
	       count,
	       ipv6 ? "IPv6" : "IPv4",
	       NUM_NEXTHOPS);
	dist_count = ipv6 ? ARRAY_DIM(ipv6_dist) : ARRAY_DIM(ipv4_dist);
	for (unsigned i = 0; i < dist_count; i++) {
		struct prefix_dist *p = ipv6 ? &ipv6_dist[i] : &ipv4_dist[i];
		printf("/%-5hhu  %10u  %10.01f%%\n",
		       p->prefixlen,
		       count * p->weight / 1000,
		       (float)p->weight / 10.0);
	}

	if (add_blackhole_nexthops(c, 1, NUM_NEXTHOPS) < 0)
		goto err;

	time = gr_clock_ns();
	if (ipv6)
		ret = inject_ipv6(c, count);
	else
		ret = inject_ipv4(c, count);
	if (ret < 0)
		goto err;
	report("inject routes", count, time);

	if (get_used_routes(c, ipv6, &installed) < 0)
		goto err;
	if (installed < count) {
		fprintf(stderr, "error: only %u routes where configured\n", installed);
		goto err;
	}

	// The routes above never point to these, their deletion has nothing
	// to look for in the RIB.
	if (add_blackhole_nexthops(c, UNUSED_NH_ID, NUM_UNUSED) < 0)
		goto err;
	time = gr_clock_ns();
	if (del_nexthops(c, UNUSED_NH_ID, NUM_UNUSED) < 0)
		goto err;
	report("delete unused nexthops", NUM_UNUSED, time);

	if (iface_name == NULL)
		goto done;

	if (get_iface_id(c, iface_name, &iface_id) < 0)
		goto err;

	time = gr_clock_ns();
	if (add_neighbors(c, ipv6, iface_id, NUM_NEIGH) < 0)
		goto err;
	report("add neighbors with host routes", NUM_NEIGH, time);

	// Each deletion only has its own host route to remove.
	time = gr_clock_ns();
	if (del_nexthops(c, NEIGH_NH_ID, NUM_NEIGH) < 0)
		goto err;
	report("delete neighbors", NUM_NEIGH, time);

	// Removing the interface deletes the routes of all its nexthops.
	if (add_neighbors(c, ipv6, iface_id, NUM_NEIGH) < 0)
		goto err;
	time = gr_clock_ns();
	if (del_iface(c, iface_id) < 0)
		goto err;
	report("delete interface and its neighbors", 0, time);

done:
	if (flush) {
		time = gr_clock_ns();
		if (flush_nexthops(c) < 0)
			goto err;
		report("flush static nexthops", NUM_NEXTHOPS, time);
	}

	gr_api_client_disconnect(c);
	return EXIT_SUCCESS;
err:
	gr_api_client_disconnect(c);
	return EXIT_FAILURE;
}

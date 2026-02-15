/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder
 */

#ifndef _PKT_FWD_H_
#define _PKT_FWD_H_

#include <stdint.h>
#include <stdbool.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_tcp.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_ring.h>

#include "mac_cache.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Configuration constants */
#define MAX_RX_QUEUES 16
#define MAX_LCORES 128
#define MAX_FLOWS 1048576  /* 1M flows */
#define MAX_SWAP_RULES 256 /* Maximum MAC swap rules */
#define FLOW_TABLE_ENTRIES (MAX_FLOWS * 2)

#define DEFAULT_INPUT_RING_SIZE 8192
#define DEFAULT_OUTPUT_RING_SIZE 32768
#define DEFAULT_MBUF_POOL_SIZE (1024 * 1024 * 1024ULL)  /* 1GB worth of mbufs */
#define MBUF_SIZE 2048
#define DEFAULT_NUM_MBUFS ((DEFAULT_MBUF_POOL_SIZE) / (MBUF_SIZE))

#define SHM_NAME "/pkt_fwd_stats"
#define RX_BURST_SIZE 32
#define TX_BURST_SIZE 64
#define FILTER_THRESHOLD (TX_BURST_SIZE / 2)  /* Push threshold for filter threads */

/* Thread types */
enum thread_type {
	THREAD_TYPE_RX = 0,
	THREAD_TYPE_FILTER,
	THREAD_TYPE_TX,
	THREAD_TYPE_MAX
};

/* Flow key - 5-tuple for flow identification */
struct flow_key {
	uint32_t src_ip;
	uint32_t dst_ip;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t protocol;
	uint8_t _pad[3];
} __rte_aligned(16);

/* MAC swap rule - matches flow and specifies destination MAC */
struct mac_swap_rule {
	struct flow_key key;
	struct flow_key mask;  /* Mask for wildcard matching */
	struct rte_ether_addr dst_mac;
	uint8_t active;  /* 1 if rule is active */
	uint8_t _pad[1];
} __rte_aligned(64);

/* Per-flow statistics */
struct flow_stats {
	uint64_t packets;
	uint64_t bytes;
	uint64_t drops;
	uint64_t creation_time_ns;
	struct flow_key key;
	uint8_t active;
	uint8_t _pad[7];
} __rte_aligned(64);

/* Per-RX-thread statistics */
struct rx_thread_stats {
	uint64_t rx_packets;
	uint64_t rx_bytes;
	uint64_t dropped_packets;  /* Dropped due to ring full */
	uint64_t enqueued_packets;
	uint64_t ring_full_events;
	uint64_t creation_time_ns;
	uint32_t queue_id;
	uint32_t lcore_id;
} __rte_aligned(64);

/* Per-filter-thread statistics */
struct filter_thread_stats {
	uint64_t processed_packets;
	uint64_t processed_bytes;
	uint64_t matched_flows;
	uint64_t no_match_flows;
	uint64_t swapped_packets;
	uint64_t dropped_packets;  /* Dropped due to output ring full */
	uint64_t ring_full_events;
	uint64_t flow_lookups;
	uint64_t flow_hits;
	uint64_t flow_misses;
	uint64_t creation_time_ns;
	uint32_t filter_id;
	uint32_t lcore_id;
} __rte_aligned(64);

/* Per-TX-thread statistics */
struct tx_thread_stats {
	uint64_t tx_packets;
	uint64_t tx_bytes;
	uint64_t dropped_packets;  /* Dropped by NIC */
	uint64_t dequeued_packets;
	uint64_t creation_time_ns;
	uint32_t lcore_id;
	uint32_t _pad;
} __rte_aligned(64);

/* Ring statistics */
struct ring_stats {
	uint64_t capacity;
	uint64_t used;
	uint64_t free;
	char name[RTE_RING_NAMESIZE];
} __rte_aligned(64);

/* DPDK resource statistics */
struct dpdk_stats {
	uint64_t mbuf_allocated;
	uint64_t mbuf_free;
	uint64_t mbuf_total;
	uint64_t creation_time_ns;
	struct ring_stats input_rings[MAX_RX_QUEUES];
	struct ring_stats output_ring;
} __rte_aligned(64);

/* Shared memory layout */
struct pkt_fwd_shm {
	uint32_t magic;
#define PKT_FWD_MAGIC 0x50465744  /* "PFWD" */
	uint32_t version;
#define PKT_FWD_VERSION 2
	
	uint32_t num_rx_queues;
	uint32_t num_flows;
	
	struct rx_thread_stats rx_stats[MAX_RX_QUEUES];
	struct filter_thread_stats filter_stats[MAX_RX_QUEUES];
	struct tx_thread_stats tx_stats;
	struct dpdk_stats dpdk_stats;
	struct flow_stats flow_stats[MAX_FLOWS];
} __rte_aligned(RTE_CACHE_LINE_SIZE);

/* Runtime configuration */
struct pkt_fwd_config {
	/* Port configuration */
	uint16_t port_rx;
	uint16_t port_tx;
	uint16_t num_rx_queues;
	
	/* Ring configuration */
	uint32_t input_ring_size;
	uint32_t output_ring_size;
	uint32_t num_mbufs;
	
	/* Rings */
	struct rte_ring *input_rings[MAX_RX_QUEUES];
	struct rte_ring *output_ring;
	
	/* MAC swap rules */
	struct mac_swap_rule swap_rules[MAX_SWAP_RULES];
	uint32_t num_swap_rules;
	
	/* Flow hash table */
	struct rte_hash *flow_hash;

	/* MAC cache */
	struct mac_cache *mac_cache;

	/* Shared memory */
	struct pkt_fwd_shm *shm;
	int shm_fd;
	
	/* Mbuf pool */
	struct rte_mempool *mbuf_pool;

	/* Maybe unused, need to free */
	char const *flow_filepath;

	/* Runtime flags */
	volatile bool force_quit;
} __rte_aligned(RTE_CACHE_LINE_SIZE);

/* Thread context structures */
struct rx_thread_ctx {
	struct pkt_fwd_config *config;
	uint32_t queue_id;
	uint32_t lcore_id;
	struct rte_ring *output_ring;
};

struct filter_thread_ctx {
	struct pkt_fwd_config *config;
	uint32_t filter_id;
	uint32_t lcore_id;
	struct rte_ring *input_ring;
	struct rte_ring *output_ring;
};

struct tx_thread_ctx {
	struct pkt_fwd_config *config;
	uint32_t lcore_id;
	struct rte_ring *input_ring;
};

/* Function declarations */

/* Shared memory */
int pkt_fwd_shm_init(struct pkt_fwd_config *config);
void pkt_fwd_shm_cleanup(struct pkt_fwd_config *config);

/* Flow table */
int pkt_fwd_flow_init(struct pkt_fwd_config *config);
void pkt_fwd_flow_cleanup(struct pkt_fwd_config *config);
int pkt_fwd_flow_lookup(struct pkt_fwd_config *config,
			const struct flow_key *key,
			struct flow_stats **stats);

/* Rings */
int pkt_fwd_rings_init(struct pkt_fwd_config *config);
void pkt_fwd_rings_cleanup(struct pkt_fwd_config *config);

/* Stats update */
void pkt_fwd_update_dpdk_stats(struct pkt_fwd_config *config);
void pkt_fwd_init_rx_stats(struct pkt_fwd_config *config, uint32_t queue_id,
			   uint32_t lcore_id);
void pkt_fwd_init_filter_stats(struct pkt_fwd_config *config, uint32_t filter_id,
			       uint32_t lcore_id);
void pkt_fwd_init_tx_stats(struct pkt_fwd_config *config, uint32_t lcore_id);

/* Thread main functions */
int rx_thread_main(void *arg);
int filter_thread_main(void *arg);
int tx_thread_main(void *arg);

/* Update flow statistics */
static inline void
pkt_fwd_flow_update(struct flow_stats *stats, uint32_t pkt_len)
{
	__atomic_add_fetch(&stats->packets, 1, __ATOMIC_RELAXED);
	__atomic_add_fetch(&stats->bytes, pkt_len, __ATOMIC_RELAXED);
}

/* Extract flow key from packet */
static inline int
pkt_fwd_extract_flow_key(struct rte_mbuf *m, struct flow_key *key)
{
	struct rte_ether_hdr *eth_hdr;
	struct rte_ipv4_hdr *ipv4_hdr;
	struct rte_tcp_hdr *tcp_hdr;
	struct rte_udp_hdr *udp_hdr;
	uint16_t eth_type;
	uint8_t ip_proto;
	void *l4_hdr;

	eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	eth_type = rte_be_to_cpu_16(eth_hdr->ether_type);

	/* Only process IPv4 */
	if (eth_type != RTE_ETHER_TYPE_IPV4)
		return -1;

	ipv4_hdr = (struct rte_ipv4_hdr *)(eth_hdr + 1);
	ip_proto = ipv4_hdr->next_proto_id;

	key->src_ip = rte_be_to_cpu_32(ipv4_hdr->src_addr);
	key->dst_ip = rte_be_to_cpu_32(ipv4_hdr->dst_addr);
	key->protocol = ip_proto;

	/* Extract L4 ports */
	l4_hdr = (void *)((char *)ipv4_hdr + ((ipv4_hdr->version_ihl & 0x0F) * 4));

	if (ip_proto == IPPROTO_TCP) {
		tcp_hdr = (struct rte_tcp_hdr *)l4_hdr;
		key->src_port = rte_be_to_cpu_16(tcp_hdr->src_port);
		key->dst_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
	} else if (ip_proto == IPPROTO_UDP) {
		udp_hdr = (struct rte_udp_hdr *)l4_hdr;
		key->src_port = rte_be_to_cpu_16(udp_hdr->src_port);
		key->dst_port = rte_be_to_cpu_16(udp_hdr->dst_port);
	} else {
		/* Other protocols - no ports */
		key->src_port = 0;
		key->dst_port = 0;
	}

	return 0;
}

/* Match flow key against rule with mask */
static inline bool
flow_key_match(const struct flow_key *key, const struct mac_swap_rule *rule)
{
	if ((key->src_ip & rule->mask.src_ip) != (rule->key.src_ip & rule->mask.src_ip))
		return false;
	if ((key->dst_ip & rule->mask.dst_ip) != (rule->key.dst_ip & rule->mask.dst_ip))
		return false;
	if (rule->mask.src_port && key->src_port != rule->key.src_port)
		return false;
	if (rule->mask.dst_port && key->dst_port != rule->key.dst_port)
		return false;
	if (rule->mask.protocol && key->protocol != rule->key.protocol)
		return false;
	
	return true;
}

/* Find matching MAC swap rule */
static inline const struct mac_swap_rule *
find_swap_rule(const struct pkt_fwd_config *config, const struct flow_key *key)
{
	for (uint32_t i = 0; i < config->num_swap_rules; i++) {
		const struct mac_swap_rule *rule = &config->swap_rules[i];
		if (rule->active && flow_key_match(key, rule))
			return rule;
	}
	return NULL;
}

/* Perform MAC swap */
static inline void
pkt_fwd_mac_swap(struct rte_mbuf *m, const struct mac_swap_rule *rule)
{
	struct rte_ether_hdr *eth_hdr;

	eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	
	/* src_mac ← dst_mac, dst_mac ← configured dst_mac */
	rte_ether_addr_copy(&eth_hdr->dst_addr, &eth_hdr->src_addr);
	rte_ether_addr_copy(&rule->dst_mac, &eth_hdr->dst_addr);
}

/* Get current timestamp in nanoseconds */
static inline uint64_t
pkt_fwd_get_time_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000UL + (uint64_t)ts.tv_nsec;
}

#ifdef __cplusplus
}
#endif

#endif /* _PKT_FWD_H_ */

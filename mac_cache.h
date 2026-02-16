/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder - MAC Cache v2
 */

#ifndef _MAC_CACHE_H_
#define _MAC_CACHE_H_

#include <stdint.h>
#include <stdbool.h>
#include <rte_ether.h>
#include <rte_hash.h>
#include <rte_ring.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Configuration constants */
#define MAC_CACHE_MAX_STATIC 10000
#define MAC_CACHE_MAX_DYNAMIC 5000
#define MAC_CACHE_ARP_RETRIES 3
#define MAC_CACHE_ARP_RETRY_INTERVAL_MS 1000
#define MAC_CACHE_TTL_RESOLVED_SEC 300
#define MAC_CACHE_MISS_QUEUE_SIZE 8192
#define MAC_CACHE_ARP_QUEUE_SIZE 4096
#define MAC_CACHE_MAX_PENDING_ARPS 4096

#define MAC_CACHE_INVALID_INDEX (-1U)

/* MAC lookup results */
enum mac_lookup_result : uint8_t {
	MAC_FOUND,      /* MAC populated, forward packet */
	MAC_DENIED,     /* Explicitly denied, drop packet */
	MAC_BUSY,       /* ARP pending, drop packet */
};

/* Cache entry state */
enum mac_entry_state : uint8_t {
	MAC_STATE_FREE = 0,     /* Entry not in use */
	MAC_STATE_STATIC,       /* From config, never expires */
	MAC_STATE_DENIED,       /* From config or ARP failure */
	MAC_STATE_PENDING,      /* ARP in flight */
	MAC_STATE_RESOLVED,     /* ARP succeeded, has TTL */
};

/* IP:port key for cache lookup */
struct mac_cache_key {
	uint32_t dst_ip;
	uint16_t dst_port;
	uint16_t _pad;
} __rte_aligned(8);

/* Cache entry - 28B. TODO: trim to 16B */
struct mac_cache_entry {
	struct mac_cache_key key;
	struct rte_ether_addr mac;
	enum mac_entry_state state;
	uint64_t timestamp_ns;  /* Creation or last update time */
	uint32_t next_free;
} __rte_aligned(32);

/* Config rule types */
enum mac_config_type : uint8_t {
	MAC_CONFIG_STATIC = 0,
	MAC_CONFIG_DENIED,
	MAC_CONFIG_DYNAMIC,
};

/* Config rule with wildcard support, 20B */
struct mac_config_rule {
	uint32_t dst_ip;
	uint32_t ip_mask;       /* 0xFFFFFFFF = exact, 0 = wildcard */
	uint16_t dst_port;
	uint16_t port_wildcard; /* 0 = exact match, 1 = wildcard */
	struct rte_ether_addr mac;  /* For STATIC type */
	enum mac_config_type type;
	uint8_t active;
} __rte_aligned(32);

/* Cache miss request (filter thread → cache mgmt thread) */
struct cache_miss_req {
	uint32_t dst_ip;
	uint16_t dst_port;
	uint16_t _pad;
} __rte_aligned(8);

/* ARP request (cache mgmt → ARP resolver) */
struct arp_request {
	uint32_t dst_ip;
	uint32_t _pad;
} __rte_aligned(8);

/* MAC cache configuration */
struct mac_cache_config {
	/* Network configuration */
	uint32_t local_ip;
	uint32_t local_netmask;
	uint32_t gateway_ip;
	struct rte_ether_addr gateway_mac;
	struct rte_ether_addr local_mac;

	/* Limits */

	/* Dynamic entries are for ARP-resolved mappings */
	uint32_t max_dynamic_entries;

	/* Config rules */
	struct mac_config_rule rules[MAC_CACHE_MAX_STATIC];
	uint32_t num_rules;
};

/* Pending ARP entry with freelist */
struct pending_arp {
	uint64_t last_sent_ns;
	uint32_t retry_count;
	uint32_t next_free;  /* Freelist link, or UINT32_MAX if in use */
} __rte_aligned(16);

/* MAC cache runtime state */
struct mac_cache {
	/* Configuration */
	struct mac_cache_config config;
	
	/* Hash table for O(1) cache lookup */
	struct rte_hash *cache_hash;
	struct mac_cache_entry *entries;
	uint32_t num_entries;
	uint32_t max_entries;
	uint32_t freelist_head;

	struct rte_mempool *mem_pool;

	/* Cache miss queue (filter threads → cache mgmt thread) */
	struct rte_ring *miss_queue;
	
	/* ARP request queue (cache mgmt → ARP resolver) */
	struct rte_ring *arp_queue;
	
	/* Pending ARP tracking - parallel arrays at same index */
	struct pending_arp pending_arps[MAC_CACHE_MAX_PENDING_ARPS];
	uint32_t pending_arp_ips[MAC_CACHE_MAX_PENDING_ARPS];  /* IP at index i */
	uint32_t pending_arp_freelist_head;
	uint32_t pending_arp_count;  /* Number of active entries (scan 0..count-1) */
	
	/* Statistics */
	uint64_t lookups;
	uint64_t hits;
	uint64_t misses;
	uint64_t denials;
	uint64_t expired;
	uint64_t arp_requests_sent;
	uint64_t arp_replies_received;
	uint64_t arp_failures;
};

/* Cache management thread context */
struct cache_mgmt_ctx {
	struct mac_cache *cache;
	uint32_t lcore_id;
	volatile bool *force_quit;
};

/* ARP resolver thread context */
struct arp_resolver_ctx {
	struct mac_cache *cache;
	uint16_t port_id;
	uint16_t arp_rx_queue;
	uint32_t lcore_id;
	volatile bool *force_quit;
};

/* Function declarations */

/* Initialize MAC cache from JSON config (pre-populates static entries) */
int mac_cache_init(struct mac_cache *cache, const char *config_file);

/* Cleanup MAC cache */
void mac_cache_cleanup(struct mac_cache *cache);

/* O(1) lookup - called by filter threads (lock-free, fast path) */
enum mac_lookup_result mac_cache_lookup(struct mac_cache *cache,
					uint32_t dst_ip,
					uint16_t dst_port,
					struct rte_ether_addr *mac_out);

/* Remove entry from cache */
int mac_cache_remove(struct mac_cache *cache, uint32_t dst_ip, uint16_t dst_port);

/* Cache management thread main function */
int cache_mgmt_main(void *arg);

/* ARP resolver thread main function */
int arp_resolver_main(void *arg);

/* Setup ARP RX queue with rte_flow rule */
int setup_arp_rx_queue(uint16_t port_id, uint16_t queue_id);

/* Helper: Check if IP is on local subnet */
static inline bool
is_local_subnet(uint32_t ip, uint32_t local_ip, uint32_t netmask)
{
	return ((ip ^ local_ip) & netmask) == 0;
}

/* Helper: Get timestamp in nanoseconds */
static inline uint64_t
get_time_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000UL + (uint64_t)ts.tv_nsec;
}

#ifdef __cplusplus
}
#endif

#endif /* _MAC_CACHE_H_ */

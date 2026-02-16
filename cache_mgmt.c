/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder - Cache Management Thread
 */

#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_log.h>

#include "mac_cache.h"

extern int mac_cache_logtype;
#define MAC_CACHE_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, mac_cache_logtype, \
		"MAC_CACHE: " fmt "\n", ##args)

#define CACHE_MGMT_BURST 32

/* Match IP:port against config rule */
static bool
match_rule(const struct mac_config_rule *rule, uint32_t dst_ip, uint16_t dst_port)
{
	if (rule->ip_mask != 0) {
		if (((dst_ip ^ rule->dst_ip) & rule->ip_mask) != 0)
			return false;
	}

	if (!rule->port_wildcard && rule->dst_port != dst_port)
		return false;

	return true;
}

/* Find matching config rule (first match wins) */
static const struct mac_config_rule *
find_config_rule(const struct mac_cache_config *config, uint32_t dst_ip, uint16_t dst_port)
{
	for (uint32_t i = 0; i < config->num_rules; i++) {
		const struct mac_config_rule *rule = &config->rules[i];
		if (rule->active && match_rule(rule, dst_ip, dst_port))
			return rule;
	}

	return NULL;
}

/* Allocate cache entry from freelist */
static struct mac_cache_entry *
alloc_cache_entry(struct mac_cache *cache)
{
	if (cache->num_entries == cache->max_entries) {
		assert(cache->freelist_head == MAC_CACHE_INVALID_INDEX);
		return NULL;
	}

	assert(cache->freelist_head != MAC_CACHE_INVALID_INDEX);
	uint32_t idx = cache->freelist_head;
	struct mac_cache_entry *entry = &cache->entries[idx];
	++cache->num_entries;
	cache->freelist_head = entry->next_free;
	entry->next_free = MAC_CACHE_INVALID_INDEX;
	return entry;
}

/* Process cache miss request */
static void
process_cache_miss(struct mac_cache *cache, const struct cache_miss_req *req)
{
	struct mac_cache_key key;
	struct mac_cache_entry *entry;

	key.dst_ip = req->dst_ip;
	key.dst_port = req->dst_port;
	key._pad = 0;

	/* Check if entry was created by another miss request */
	int ret = rte_hash_lookup_data(cache->cache_hash, &key, (void **) &entry);
	if (ret >= 0) {
		/* Entry exists */
		if (entry->state == MAC_STATE_RESOLVED) {
			/* Check if expired */
			uint64_t age_ns = get_time_ns() - entry->timestamp_ns;
			if (age_ns > MAC_CACHE_TTL_RESOLVED_SEC * 1000000000UL) {
				/* Re-trigger ARP */
				entry->state = MAC_STATE_PENDING;
				entry->timestamp_ns = get_time_ns();
				
				struct arp_request arp_req;
				arp_req.dst_ip = req->dst_ip;
				arp_req._pad = 0;
				
				rte_ring_sp_enqueue(cache->arp_queue, &arp_req);
			}
		}
		return;  /* Entry already exists */
	}

	/* Entry not in cache - do rule matching */
	const struct mac_config_rule *rule = find_config_rule(&cache->config, req->dst_ip, req->dst_port);
	
	/* Check gateway fallback for off-subnet */
	if (!rule && !is_local_subnet(req->dst_ip, cache->config.local_ip, cache->config.local_netmask)) {
		/* Off-subnet, use gateway */
		entry = alloc_cache_entry(cache);
		if (!entry) {
			MAC_CACHE_LOG(WARNING, "Cache full for gateway entry");
			return;
		}

		entry->key = key;
		rte_ether_addr_copy(&cache->config.gateway_mac, &entry->mac);
		entry->state = MAC_STATE_STATIC;
		entry->timestamp_ns = get_time_ns();

		rte_hash_add_key_data(cache->cache_hash, &key, entry);
		return;
	}

	/* Note: STATIC and DENIED rules should be pre-populated at init.
	 * If we hit them here, it means wildcard rule matched.
	 * Create dynamic entry based on rule type. */
	if (rule && rule->type == MAC_CONFIG_DENIED) {
		/* Wildcard denied rule - create denied entry */
		entry = alloc_cache_entry(cache);
		if (!entry)
			return;

		entry->key = key;
		entry->state = MAC_STATE_DENIED;
		entry->timestamp_ns = get_time_ns();

		rte_hash_add_key_data(cache->cache_hash, &key, entry);
		return;
	}

	if (rule && rule->type == MAC_CONFIG_STATIC) {
		/* Wildcard static rule - create static entry */
		entry = alloc_cache_entry(cache);
		if (!entry) {
			MAC_CACHE_LOG(WARNING, "Cache full for static entry");
			return;
		}
		
		entry->key = key;
		rte_ether_addr_copy(&rule->mac, &entry->mac);
		entry->state = MAC_STATE_STATIC;
		entry->timestamp_ns = get_time_ns();
		
		rte_hash_add_key_data(cache->cache_hash, &key, entry);
		return;
	}

	/* Dynamic or no rule - need ARP */
	entry = alloc_cache_entry(cache);
	if (!entry) {
		MAC_CACHE_LOG(WARNING, "Cache full, cannot add entry");
		return;
	}

	entry->key = key;
	entry->state = MAC_STATE_PENDING;
	entry->timestamp_ns = get_time_ns();

	rte_hash_add_key_data(cache->cache_hash, &key, entry);

	/* Queue ARP request */
	struct arp_request arp_req;
	arp_req.dst_ip = req->dst_ip;
	arp_req._pad = 0;

	if (rte_ring_sp_enqueue(cache->arp_queue, &arp_req) < 0) {
		MAC_CACHE_LOG(WARNING, "ARP queue full");
	}
}

/* Cache management thread main function */
int
cache_mgmt_main(void *arg)
{
	struct cache_mgmt_ctx *ctx = (struct cache_mgmt_ctx *)arg;
	struct mac_cache *cache = ctx->cache;
	struct cache_miss_req reqs[CACHE_MGMT_BURST];

	MAC_CACHE_LOG(INFO, "Cache management thread started on lcore %u", ctx->lcore_id);

	while (!(*ctx->force_quit)) {
		/* Dequeue cache miss requests */
		uint16_t nb_deq = rte_ring_sc_dequeue_burst(cache->miss_queue,
		                                            (void **) reqs,
		                                            CACHE_MGMT_BURST, NULL);
		
		for (uint16_t i = 0; i < nb_deq; i++) {
			process_cache_miss(cache, &reqs[i]);
		}

		/* Small sleep if no work */
		if (nb_deq == 0)
			rte_delay_us(100);
	}

	MAC_CACHE_LOG(INFO, "Cache management thread stopping (lcore %u)",
		      ctx->lcore_id);

	return 0;
}

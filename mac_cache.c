/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder - MAC Cache v2
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>

#include <rte_malloc.h>
#include <rte_log.h>
#include <rte_jhash.h>

#include "mac_cache.h"

RTE_LOG_REGISTER(mac_cache_logtype, mac.cache, INFO);
#define MAC_CACHE_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, mac_cache_logtype, \
		"MAC_CACHE: " fmt "\n", ##args)

/* Parse MAC address from string */
static int
parse_mac(const char *str, struct rte_ether_addr *mac)
{
	unsigned int values[6];
	int i;

	if (sscanf(str, "%x:%x:%x:%x:%x:%x",
		   &values[0], &values[1], &values[2],
		   &values[3], &values[4], &values[5]) != 6) {
		return -1;
	}

	for (i = 0; i < 6; i++)
		mac->addr_bytes[i] = (uint8_t)values[i];

	return 0;
}

/* Parse IP address from string */
static int
parse_ip_with_mask(const char *str, uint32_t *ip, uint32_t *mask)
{
	char buf[64];
	char *slash;
	struct in_addr addr;
	int prefix_len;

	if (strcmp(str, "*") == 0) {
		*ip = 0;
		*mask = 0;
		return 0;
	}

	strncpy(buf, str, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';

	slash = strchr(buf, '/');
	if (slash) {
		*slash = '\0';
		prefix_len = atoi(slash + 1);
		
		if (inet_pton(AF_INET, buf, &addr) != 1)
			return -1;
		
		*ip = ntohl(addr.s_addr);
		*mask = prefix_len ? (~0U << (32 - prefix_len)) : 0;
	} else {
		if (inet_pton(AF_INET, buf, &addr) != 1)
			return -1;
		
		*ip = ntohl(addr.s_addr);
		*mask = 0xFFFFFFFF;
	}

	return 0;
}

/* Simple JSON parser for config file */
static int
parse_config_json(const char *filename, struct mac_cache_config *config)
{
	FILE *f;
	char line[512];
	char section[64] = "";
	enum mac_config_type current_type = MAC_CONFIG_STATIC;

	f = fopen(filename, "r");
	if (!f) {
		MAC_CACHE_LOG(ERR, "Failed to open config file: %s", filename);
		return -1;
	}

	config->num_rules = 0;
	config->max_dynamic_entries = MAC_CACHE_MAX_DYNAMIC;

	while (fgets(line, sizeof(line), f)) {
		char *p = line;
		while (*p && (*p == ' ' || *p == '\t')) p++;
		
		if (*p == '#' || *p == '\0' || *p == '\n')
			continue;

		if (strstr(p, "\"network\"")) {
			strcpy(section, "network");
			continue;
		} else if (strstr(p, "\"limits\"")) {
			strcpy(section, "limits");
			continue;
		} else if (strstr(p, "\"static\"")) {
			strcpy(section, "static");
			current_type = MAC_CONFIG_STATIC;
			continue;
		} else if (strstr(p, "\"denied\"")) {
			strcpy(section, "denied");
			current_type = MAC_CONFIG_DENIED;
			continue;
		} else if (strstr(p, "\"dynamic\"")) {
			strcpy(section, "dynamic");
			current_type = MAC_CONFIG_DYNAMIC;
			continue;
		}

		if (strcmp(section, "network") == 0) {
			if (strstr(p, "\"local_ip\"")) {
				char ip_str[32];
				if (sscanf(p, " \"local_ip\": \"%31[^\"]\"", ip_str) == 1) {
					struct in_addr addr;
					inet_pton(AF_INET, ip_str, &addr);
					config->local_ip = ntohl(addr.s_addr);
				}
			} else if (strstr(p, "\"netmask\"")) {
				char mask_str[32];
				if (sscanf(p, " \"netmask\": \"%31[^\"]\"", mask_str) == 1) {
					struct in_addr addr;
					inet_pton(AF_INET, mask_str, &addr);
					config->local_netmask = ntohl(addr.s_addr);
				}
			} else if (strstr(p, "\"gateway_ip\"")) {
				char ip_str[32];
				if (sscanf(p, " \"gateway_ip\": \"%31[^\"]\"", ip_str) == 1) {
					struct in_addr addr;
					inet_pton(AF_INET, ip_str, &addr);
					config->gateway_ip = ntohl(addr.s_addr);
				}
			} else if (strstr(p, "\"gateway_mac\"")) {
				char mac_str[32];
				if (sscanf(p, " \"gateway_mac\": \"%31[^\"]\"", mac_str) == 1) {
					parse_mac(mac_str, &config->gateway_mac);
				}
			} else if (strstr(p, "\"local_mac\"")) {
				char mac_str[32];
				if (sscanf(p, " \"local_mac\": \"%31[^\"]\"", mac_str) == 1) {
					parse_mac(mac_str, &config->local_mac);
				}
			}
		} else if (strcmp(section, "limits") == 0) {
			if (strstr(p, "\"max_dynamic\"")) {
				sscanf(p, " \"max_dynamic\": %u", &config->max_dynamic_entries);
			}
		} else if (strcmp(section, "static") == 0 || 
			   strcmp(section, "denied") == 0 ||
			   strcmp(section, "dynamic") == 0) {
			char key[64], value[64];
			if (sscanf(p, " \"%63[^\"]\": \"%63[^\"]\"", key, value) == 2) {
				struct mac_config_rule *rule;
				char ip_str[48], port_str[16];
				char *colon;
				
				if (config->num_rules >= MAC_CACHE_MAX_STATIC) {
					MAC_CACHE_LOG(WARNING, "Max rules reached");
					continue;
				}

				rule = &config->rules[config->num_rules];
				memset(rule, 0, sizeof(*rule));
				rule->type = current_type;
				rule->active = 1;

				strncpy(ip_str, key, sizeof(ip_str) - 1);
				colon = strchr(ip_str, ':');
				if (!colon) {
					MAC_CACHE_LOG(WARNING, "Invalid rule format: %s", key);
					continue;
				}

				*colon = '\0';
				strcpy(port_str, colon + 1);

				if (parse_ip_with_mask(ip_str, &rule->dst_ip, &rule->ip_mask) < 0) {
					MAC_CACHE_LOG(WARNING, "Invalid IP: %s", ip_str);
					continue;
				}

				if (strcmp(port_str, "*") == 0) {
					rule->port_wildcard = 1;
					rule->dst_port = 0;
				} else {
					rule->port_wildcard = 0;
					rule->dst_port = (uint16_t)atoi(port_str);
				}

				if (current_type == MAC_CONFIG_STATIC) {
					if (parse_mac(value, &rule->mac) < 0) {
						MAC_CACHE_LOG(WARNING, "Invalid MAC: %s", value);
						continue;
					}
				}

				config->num_rules++;
			}
		}
	}

	fclose(f);
	MAC_CACHE_LOG(INFO, "Loaded %u config rules", config->num_rules);
	return 0;
}

/* Pre-populate static and denied entries in cache */
static int
prepopulate_cache(struct mac_cache *cache)
{
	uint32_t static_count = 0, denied_count = 0;
	assert(cache->freelist_head < cache->max_entries);

	for (uint32_t i = 0; i < cache->config.num_rules; i++) {
		const struct mac_config_rule *rule = &cache->config.rules[i];
		
		/* Only pre-populate exact matches (no wildcards) */
		if (rule->ip_mask != 0xFFFFFFFF || rule->port_wildcard)
			continue;

		if (rule->type != MAC_CONFIG_STATIC && rule->type != MAC_CONFIG_DENIED)
			continue;

		/* Find free entry */
		uint32_t idx = cache->freelist_head;
		assert(idx != MAC_CACHE_INVALID_INDEX);
		assert(cache->entries[idx].state == MAC_STATE_FREE);

		struct mac_cache_entry *entry = &cache->entries[idx];
		cache->freelist_head = entry->next_free;
		entry->next_free = MAC_CACHE_INVALID_INDEX;

		struct mac_cache_key key;
		key.dst_ip = rule->dst_ip;
		key.dst_port = rule->dst_port;
		key._pad = 0;

		entry->key = key;
		entry->timestamp_ns = get_time_ns();

		if (rule->type == MAC_CONFIG_STATIC) {
			rte_ether_addr_copy(&rule->mac, &entry->mac);
			entry->state = MAC_STATE_STATIC;
			static_count++;
		} else {
			entry->state = MAC_STATE_DENIED;
			denied_count++;
		}

		rte_hash_add_key_data(cache->cache_hash, &key, entry);
		cache->num_entries++;
	}

	MAC_CACHE_LOG(INFO, "Pre-populated cache: %u static, %u denied",
		      static_count, denied_count);
	return 0;
}

/* Initialize MAC cache */
int
mac_cache_init(struct mac_cache *cache, const char *config_file)
{
	struct rte_hash_parameters hash_params;
	uint32_t i;
	int ret;

	memset(cache, 0, sizeof(*cache));

	/* Parse config */
	ret = parse_config_json(config_file, &cache->config);
	if (ret < 0)
		return ret;

	/* Determine max entries */
	cache->max_entries = MAC_CACHE_MAX_STATIC + cache->config.max_dynamic_entries;

	/* Allocate entry array */
	cache->entries = rte_zmalloc("mac_cache_entries",
				     cache->max_entries * sizeof(struct mac_cache_entry),
				     RTE_CACHE_LINE_SIZE);
	if (!cache->entries) {
		MAC_CACHE_LOG(ERR, "Failed to allocate cache entries");
		return -ENOMEM;
	}
	cache->freelist_head = 0;
	for (i = 0; i < cache->max_entries; ++i) {
		cache->entries[i].state = MAC_STATE_FREE;
		cache->entries[i].next_free = i + 1;
	}
	cache->entries[cache->max_entries - 1].next_free = MAC_CACHE_INVALID_INDEX;

	/* Create hash table */
	memset(&hash_params, 0, sizeof(hash_params));
	hash_params.name = "mac_cache_hash";
	hash_params.entries = cache->max_entries * 2;
	hash_params.key_len = sizeof(struct mac_cache_key);
	hash_params.hash_func = rte_jhash;
	hash_params.hash_func_init_val = 0;
	hash_params.socket_id = rte_socket_id();
	hash_params.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF;

	cache->cache_hash = rte_hash_create(&hash_params);
	if (!cache->cache_hash) {
		MAC_CACHE_LOG(ERR, "Failed to create cache hash");
		rte_free(cache->entries);
		return -1;
	}

	/* Create miss queue */
	cache->miss_queue = rte_ring_create("cache_miss_queue",
					    MAC_CACHE_MISS_QUEUE_SIZE,
					    rte_socket_id(),
					    RING_F_MP_RTS_ENQ | RING_F_SC_DEQ);
	if (!cache->miss_queue) {
		MAC_CACHE_LOG(ERR, "Failed to create miss queue");
		rte_hash_free(cache->cache_hash);
		rte_free(cache->entries);
		return -1;
	}

	/* Create ARP queue */
	cache->arp_queue = rte_ring_create("arp_queue",
					   MAC_CACHE_ARP_QUEUE_SIZE,
					   rte_socket_id(),
					   RING_F_SP_ENQ | RING_F_SC_DEQ);
	if (!cache->arp_queue) {
		MAC_CACHE_LOG(ERR, "Failed to create ARP queue");
		rte_ring_free(cache->miss_queue);
		rte_hash_free(cache->cache_hash);
		rte_free(cache->entries);
		return -1;
	}

	/* Initialize pending ARP freelist */
	cache->pending_arp_freelist_head = 0;
	for (i = 0; i < MAC_CACHE_MAX_PENDING_ARPS - 1; i++) {
		cache->pending_arps[i].next_free = i + 1;
	}
	cache->pending_arps[MAC_CACHE_MAX_PENDING_ARPS - 1].next_free = UINT32_MAX;
	cache->pending_arp_count = 0;

	/* Pre-populate static and denied entries */
	prepopulate_cache(cache);

	MAC_CACHE_LOG(INFO, "MAC cache initialized: %u max entries", cache->max_entries);

	return 0;
}

/* Cleanup MAC cache */
void
mac_cache_cleanup(struct mac_cache *cache)
{
	if (cache->arp_queue)
		rte_ring_free(cache->arp_queue);
	
	if (cache->miss_queue)
		rte_ring_free(cache->miss_queue);
	
	if (cache->cache_hash)
		rte_hash_free(cache->cache_hash);
	
	if (cache->entries)
		rte_free(cache->entries);

	memset(cache, 0, sizeof(*cache));
	MAC_CACHE_LOG(INFO, "MAC cache cleaned up");
}

/* O(1) lookup - filter thread fast path */
enum mac_lookup_result
mac_cache_lookup(struct mac_cache *cache, uint32_t dst_ip, uint16_t dst_port,
		 struct rte_ether_addr *mac_out)
{
	struct mac_cache_key key;
	struct mac_cache_entry *entry;

	__atomic_add_fetch(&cache->lookups, 1, __ATOMIC_RELAXED);

	key.dst_ip = dst_ip;
	key.dst_port = dst_port;
	key._pad = 0;

	/* O(1) hash lookup */
	int ret = rte_hash_lookup_data(cache->cache_hash, &key, (void **) &entry);
	if (ret < 0) {
		/* Cache miss - queue for cache mgmt thread */
		struct cache_miss_req req;
		req.dst_ip = dst_ip;
		req.dst_port = dst_port;
		req._pad = 0;
		
		rte_ring_mp_enqueue(cache->miss_queue, &req);

		__atomic_add_fetch(&cache->misses, 1, __ATOMIC_RELAXED);
		return MAC_BUSY;
	}

	/* Entry found - check state */
	switch (entry->state) {
	case MAC_STATE_STATIC:
		rte_ether_addr_copy(&entry->mac, mac_out);
		__atomic_add_fetch(&cache->hits, 1, __ATOMIC_RELAXED);
		return MAC_FOUND;

	case MAC_STATE_RESOLVED:
		/* Check TTL */
		{
			uint64_t age_ns = get_time_ns() - entry->timestamp_ns;
			if (age_ns > MAC_CACHE_TTL_RESOLVED_SEC * 1000000000UL) {
				/* Expired - queue for re-resolution */
				struct cache_miss_req req;
				req.dst_ip = dst_ip;
				req.dst_port = dst_port;
				req._pad = 0;

				rte_ring_mp_enqueue(cache->miss_queue, &req);

				__atomic_add_fetch(&cache->expired, 1, __ATOMIC_RELAXED);
				return MAC_BUSY;
			}
			// TODO: if TTL is running out (i.e.: 5s before expiry) send query request
		}
		rte_ether_addr_copy(&entry->mac, mac_out);
		__atomic_add_fetch(&cache->hits, 1, __ATOMIC_RELAXED);
		return MAC_FOUND;

	case MAC_STATE_DENIED:
		__atomic_add_fetch(&cache->denials, 1, __ATOMIC_RELAXED);
		return MAC_DENIED;

	case MAC_STATE_PENDING:
		return MAC_BUSY;

	default:
		return MAC_BUSY;
	}
}

/* Remove entry from cache */
int
mac_cache_remove(struct mac_cache *cache, uint32_t dst_ip, uint16_t dst_port)
{
	struct mac_cache_key key;
	struct mac_cache_entry *entry;
	int ret;

	key.dst_ip = dst_ip;
	key.dst_port = dst_port;
	key._pad = 0;

	ret = rte_hash_lookup_data(cache->cache_hash, &key, (void **)&entry);
	if (ret < 0)
		return -1;

	rte_hash_del_key(cache->cache_hash, &key);
	entry->state = MAC_STATE_FREE;
	cache->num_entries--;
	entry->next_free = cache->freelist_head;
	cache->freelist_head = entry - cache->entries;

	return 0;
}

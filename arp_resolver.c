/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder - ARP Resolver v2
 */

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_arp.h>
#include <rte_mbuf.h>
#include <rte_cycles.h>
#include <rte_log.h>
#include <rte_flow.h>

#include "mac_cache.h"

extern int mac_cache_logtype;
#define MAC_CACHE_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, mac_cache_logtype, \
		"MAC_CACHE: " fmt "\n", ##args)

#define ARP_BURST_SIZE 32

/* Send ARP request */
/* TODO: coalesce ARP request sending (instead of sending them one-by-one) */
static int
send_arp_request(uint16_t port_id, uint32_t src_ip, uint32_t dst_ip,
		 const struct rte_ether_addr *src_mac, struct rte_mbuf *m)
{
	struct rte_ether_hdr *eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

	memset(&eth_hdr->dst_addr, 0xFF, RTE_ETHER_ADDR_LEN);
	rte_ether_addr_copy(src_mac, &eth_hdr->src_addr);
	eth_hdr->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP);

	struct rte_arp_hdr *arp_hdr = (struct rte_arp_hdr *) (eth_hdr + 1);
	arp_hdr->arp_hardware = rte_cpu_to_be_16(RTE_ARP_HRD_ETHER);
	arp_hdr->arp_protocol = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	arp_hdr->arp_hlen = RTE_ETHER_ADDR_LEN;
	arp_hdr->arp_plen = 4;
	arp_hdr->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);

	rte_ether_addr_copy(src_mac, &arp_hdr->arp_data.arp_sha);
	arp_hdr->arp_data.arp_sip = rte_cpu_to_be_32(src_ip);

	memset(&arp_hdr->arp_data.arp_tha, 0, RTE_ETHER_ADDR_LEN);
	arp_hdr->arp_data.arp_tip = rte_cpu_to_be_32(dst_ip);

	m->data_len = sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr);
	m->pkt_len = m->data_len;

	int ret = rte_eth_tx_burst(port_id, 0, &m, 1);
	if (ret < 1) {
		rte_pktmbuf_free(m);
		return -1;
	}

	return 0;
}

/* Update cache with resolved MAC */
static void
update_cache_with_mac(struct mac_cache *cache, uint32_t dst_ip, const struct rte_ether_addr *mac)
{
	uint32_t next = 0;
	const void *k;
	void *data;
	
	/* Find all cache entries with this IP (any port) and update */
	while (rte_hash_iterate(cache->cache_hash, &k, &data, &next) >= 0) {
		struct mac_cache_entry *entry = (struct mac_cache_entry *)data;
		
		if (entry->key.dst_ip == dst_ip && entry->state == MAC_STATE_PENDING) {
			rte_ether_addr_copy(mac, &entry->mac);
			entry->state = MAC_STATE_RESOLVED;
			entry->timestamp_ns = get_time_ns();
		}
	}

	__atomic_add_fetch(&cache->arp_replies_received, 1, __ATOMIC_RELAXED);
}

/* Mark entry as denied after ARP failure */
static void
mark_cache_denied(struct mac_cache *cache, uint32_t dst_ip)
{
	uint32_t next = 0;
	const void *k;
	void *data;

	while (rte_hash_iterate(cache->cache_hash, &k, &data, &next) >= 0) {
		struct mac_cache_entry *entry = (struct mac_cache_entry *)data;
		
		if (entry->key.dst_ip == dst_ip && entry->state == MAC_STATE_PENDING) {
			entry->state = MAC_STATE_DENIED;
			entry->timestamp_ns = get_time_ns();
		}
	}

	__atomic_add_fetch(&cache->arp_failures, 1, __ATOMIC_RELAXED);
}

/* Process ARP reply */
static void
process_arp_reply(struct mac_cache *cache, struct rte_mbuf *m)
{
	struct rte_ether_hdr *eth_hdr = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	struct rte_arp_hdr *arp_hdr = (struct rte_arp_hdr *) (eth_hdr + 1);

	if (rte_be_to_cpu_16(arp_hdr->arp_opcode) != RTE_ARP_OP_REPLY)
		return;

	uint32_t src_ip = rte_be_to_cpu_32(arp_hdr->arp_data.arp_sip);

	/* Update cache */
	update_cache_with_mac(cache, src_ip, &arp_hdr->arp_data.arp_sha);

	/* Remove from pending list - linear scan over parallel IP array */
	for (uint32_t i = 0; i < cache->pending_arp_count; i++) {
		if (cache->pending_arp_ips[i] == src_ip) {
			/* Return to freelist */
			cache->pending_arps[i].next_free = cache->pending_arp_freelist_head;
			cache->pending_arp_freelist_head = i;

			/* Remove from active list - swap with last */
			cache->pending_arp_count--;
			if (i < cache->pending_arp_count) {
				/* Move last entry to this slot */
				cache->pending_arp_ips[i] = cache->pending_arp_ips[cache->pending_arp_count];
				cache->pending_arps[i] = cache->pending_arps[cache->pending_arp_count];
			}
			break;
		}
	}
}

/* Setup ARP RX queue with rte_flow rule */
int
setup_arp_rx_queue(uint16_t port_id, uint16_t queue_id)
{
	struct rte_flow_attr attr = { .ingress = 1 };
	struct rte_flow_item pattern[2];
	struct rte_flow_action action[2];
	struct rte_flow_action_queue queue_action;
	struct rte_flow_item_eth eth_spec, eth_mask;
	struct rte_flow_error error;
	struct rte_flow *flow;

	memset(&eth_spec, 0, sizeof(eth_spec));
	memset(&eth_mask, 0, sizeof(eth_mask));
	eth_spec.type = rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP);
	eth_mask.type = 0xFFFF;

	pattern[0].type = RTE_FLOW_ITEM_TYPE_ETH;
	pattern[0].spec = &eth_spec;
	pattern[0].mask = &eth_mask;
	pattern[0].last = NULL;
	
	pattern[1].type = RTE_FLOW_ITEM_TYPE_END;

	queue_action.index = queue_id;
	
	action[0].type = RTE_FLOW_ACTION_TYPE_QUEUE;
	action[0].conf = &queue_action;
	
	action[1].type = RTE_FLOW_ACTION_TYPE_END;

	if (rte_flow_validate(port_id, &attr, pattern, action, &error) != 0) {
		MAC_CACHE_LOG(ERR, "ARP flow validation failed: %s", error.message);
		return -1;
	}

	flow = rte_flow_create(port_id, &attr, pattern, action, &error);
	if (!flow) {
		MAC_CACHE_LOG(ERR, "ARP flow creation failed: %s", error.message);
		return -1;
	}

	MAC_CACHE_LOG(INFO, "Installed rte_flow: ARP → queue %u", queue_id);
	return 0;
}

static int
alloc_mbufs(struct rte_mbuf **bufs, int start, int count, struct rte_mempool *mp)
{
	for (int i = 0; i < count; i++) {
		bufs[start + i] = rte_pktmbuf_alloc(mp);
		if (!bufs[start + i])
			return i;
	}
	return count;
}

/* ARP resolver main thread */
int
arp_resolver_main(void *arg)
{
	struct arp_resolver_ctx *ctx = (struct arp_resolver_ctx *)arg;
	struct mac_cache *cache = ctx->cache;
	struct rte_mbuf *rx_bufs[ARP_BURST_SIZE];
	struct rte_mbuf *tx_bufs[ARP_BURST_SIZE];
	int tx_mbufs_ready = 0;
	struct arp_request req;
	uint64_t last_retry_ns = 0;
	uint32_t i;

	struct rte_mempool *mp = cache->mem_pool;
	if (!mp) {
		MAC_CACHE_LOG(ERR, "Cannot find mbuf pool for ARP");
		return -1;
	}
	tx_mbufs_ready = alloc_mbufs(tx_bufs, 0, ARP_BURST_SIZE, mp);

	MAC_CACHE_LOG(INFO, "ARP resolver started on lcore %u (queue %u)", ctx->lcore_id, ctx->arp_rx_queue);

	while (!(*ctx->force_quit)) {
		uint64_t now_ns = get_time_ns();

		/* Process ARP replies from dedicated RX queue */
		uint32_t nb_rx = rte_eth_rx_burst(ctx->port_id, ctx->arp_rx_queue, rx_bufs, ARP_BURST_SIZE);

		// TODO: recycle mbufs into tx_bufs
		for (i = 0; i < nb_rx; ++i) {
			process_arp_reply(cache, rx_bufs[i]);
			rte_pktmbuf_free(rx_bufs[i]);
		}

		/* Dequeue new ARP requests */
		while (rte_ring_sc_dequeue(cache->arp_queue, (void **)&req) == 0
			   && tx_mbufs_ready > 0) {
			/* Allocate from freelist */
			if (cache->pending_arp_freelist_head != UINT32_MAX) {
				uint32_t idx = cache->pending_arp_freelist_head;
				struct pending_arp *p = &cache->pending_arps[idx];

				/* Remove from freelist */
				cache->pending_arp_freelist_head = p->next_free;
				p->next_free = UINT32_MAX;  /* Mark as in use */

				/* Add to active list at slot 'count' */
				cache->pending_arp_ips[cache->pending_arp_count] = req.dst_ip;
				p->last_sent_ns = now_ns;
				p->retry_count = 0;
				cache->pending_arp_count++;

				/* Send initial ARP request */
				send_arp_request(ctx->port_id,
						cache->config.local_ip,
						req.dst_ip,
						&cache->config.local_mac,
						tx_bufs[--tx_mbufs_ready]);

				__atomic_add_fetch(&cache->arp_requests_sent, 1,
						   __ATOMIC_RELAXED);
			} else {
				MAC_CACHE_LOG(WARNING, "Pending ARP list full");
			}
		}
		if (ARP_BURST_SIZE != tx_mbufs_ready)
			tx_mbufs_ready += alloc_mbufs(tx_bufs, tx_mbufs_ready, ARP_BURST_SIZE - tx_mbufs_ready, mp);

		/* Retry pending ARPs (every 1 second) - scan parallel arrays */
		if (now_ns - last_retry_ns > MAC_CACHE_ARP_RETRY_INTERVAL_MS * 1000000UL) {
			last_retry_ns = now_ns;

			/* Linear scan over active entries (SIMD-friendly) */
			i = 0;
			while (i < cache->pending_arp_count
				   && tx_mbufs_ready > 0) {
				uint32_t dst_ip = cache->pending_arp_ips[i];
				struct pending_arp *p = &cache->pending_arps[i];
				
				uint64_t age_ns = now_ns - p->last_sent_ns;
				
				if (age_ns > MAC_CACHE_ARP_RETRY_INTERVAL_MS * 1000000UL) {
					p->retry_count++;

					if (p->retry_count >= MAC_CACHE_ARP_RETRIES) {
						/* Max retries - mark as denied */
						mark_cache_denied(cache, dst_ip);
						
						/* Return to freelist */
						p->next_free = cache->pending_arp_freelist_head;
						cache->pending_arp_freelist_head = i;
						
						/* Remove from active list - swap with last */
						cache->pending_arp_count--;
						if (i < cache->pending_arp_count) {
							cache->pending_arp_ips[i] = 
								cache->pending_arp_ips[cache->pending_arp_count];
							cache->pending_arps[i] = 
								cache->pending_arps[cache->pending_arp_count];
						}
						
						MAC_CACHE_LOG(DEBUG, "ARP timeout for IP %u.%u.%u.%u",
							      (dst_ip >> 24) & 0xFF,
							      (dst_ip >> 16) & 0xFF,
							      (dst_ip >> 8) & 0xFF,
							      dst_ip & 0xFF);
						
						/* Don't increment i - check swapped entry */
						continue;
					} else {
						/* Retry */
						send_arp_request(ctx->port_id,
								cache->config.local_ip,
								dst_ip,
								&cache->config.local_mac,
								tx_bufs[--tx_mbufs_ready]);
						
						p->last_sent_ns = now_ns;
						
						__atomic_add_fetch(&cache->arp_requests_sent, 1,
								   __ATOMIC_RELAXED);
					}
				}
				
				i++;
			}
			if (ARP_BURST_SIZE != tx_mbufs_ready)
				tx_mbufs_ready += alloc_mbufs(tx_bufs, tx_mbufs_ready, ARP_BURST_SIZE - tx_mbufs_ready, mp);
		}

		/* Small sleep if no work */
		if (nb_rx == 0)
			rte_delay_us(100);
	}

	MAC_CACHE_LOG(INFO, "ARP resolver stopping (lcore %u)", ctx->lcore_id);
	return 0;
}

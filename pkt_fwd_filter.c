/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder
 */

#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_log.h>

#include "pkt_fwd.h"

extern int pkt_fwd_logtype;
#define PKT_FWD_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, pkt_fwd_logtype, \
		"PKT_FWD: " fmt "\n", ##args)

/* Filter thread main function */
int
filter_thread_main(void *arg)
{
	struct filter_thread_ctx *ctx = (struct filter_thread_ctx *)arg;
	struct pkt_fwd_config *config = ctx->config;
	struct filter_thread_stats *stats;
	struct rte_mbuf *bufs[RX_BURST_SIZE];
	struct rte_mbuf *out_bufs[RX_BURST_SIZE];
	uint16_t nb_deq, nb_out;
	uint16_t i;
	uint64_t processed, processed_bytes, matched, no_match;
	uint64_t swapped;

	stats = &config->shm->filter_stats[ctx->filter_id];

	PKT_FWD_LOG(INFO, "Filter thread %u started on lcore %u (ring %s -> ring %s)",
		    ctx->filter_id, ctx->lcore_id,
		    ctx->input_ring->name, ctx->output_ring->name);

	while (!config->force_quit) {
		/* Dequeue packets from input ring */
		nb_deq = rte_ring_sc_dequeue_burst(ctx->input_ring,
						   (void **)bufs, RX_BURST_SIZE, NULL);
		
		if (unlikely(nb_deq == 0))
			continue;

		processed = nb_deq;
		processed_bytes = 0;
		matched = 0;
		no_match = 0;
		swapped = 0;
		nb_out = 0;

		/* Process each packet */
		for (i = 0; i < nb_deq; i++) {
			struct rte_mbuf *m = bufs[i];
			struct flow_key key;
			struct flow_stats *flow_stats;

			processed_bytes += rte_pktmbuf_pkt_len(m);

			/* Extract flow key */
			int ret = pkt_fwd_extract_flow_key(m, &key);
			if (ret < 0) {
				/* Should not happen - non-IP filtered by rte_flow */
				rte_pktmbuf_free(m);
				continue;
			}

			struct rte_ether_addr dst_mac;
			enum mac_lookup_result result = mac_cache_lookup(config->mac_cache,
			                                                 key.dst_ip, key.dst_port, &dst_mac);
			switch (result) {
				case MAC_FOUND:
				{
					struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
					rte_ether_addr_copy(&eth->dst_addr, &eth->src_addr);
					rte_ether_addr_copy(&dst_mac, &eth->dst_addr);
				}
				matched++;
				swapped++;
				out_bufs[nb_out++] = m;
				break;

				case MAC_DENIED:
				case MAC_BUSY:
				no_match++;
				rte_pktmbuf_free(m);
				break;
			}
			/* Update flow statistics */
			if (pkt_fwd_flow_lookup(config, &key, &flow_stats) >= 0)
				pkt_fwd_flow_update(flow_stats, rte_pktmbuf_pkt_len(m));
		}

		/* Update statistics */
		/* TODO: move to per-cpu section and sync periodically*/
		__atomic_add_fetch(&stats->processed_packets, processed,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->processed_bytes, processed_bytes,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->matched_flows, matched,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->no_match_flows, no_match,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->swapped_packets, swapped,
				   __ATOMIC_RELAXED);

		/* Enqueue processed packets to output ring if threshold met */
		// TODO: only transfer the processed packets if either:
		//   receive was full (nb_deq == RX_BURST_SIZE)
		//   there are more than FILTER_THRESHOLD packets accumulated in out_bufs
		if (nb_out > 0) {
			uint16_t nb_enq = rte_ring_mp_enqueue_burst(ctx->output_ring,
			                                            (void **) out_bufs,
			                                            nb_out, NULL);

			uint64_t dropped = 0;

			/* Handle ring full condition */
			if (unlikely(nb_enq < nb_out)) {
				dropped = nb_out - nb_enq;

				/* Free packets that couldn't be enqueued */
				for (i = nb_enq; i < nb_out; i++)
					rte_pktmbuf_free(out_bufs[i]);

				__atomic_add_fetch(&stats->ring_full_events, 1,
						   __ATOMIC_RELAXED);
				__atomic_add_fetch(&stats->dropped_packets, dropped,
						   __ATOMIC_RELAXED);
			}
		}
	}

	PKT_FWD_LOG(INFO, "Filter thread %u stopping (lcore %u)",
		    ctx->filter_id, ctx->lcore_id);

	return 0;
}

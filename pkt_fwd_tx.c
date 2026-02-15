/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder
 */

#include <rte_ethdev.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_log.h>

#include "pkt_fwd.h"

extern int pkt_fwd_logtype;
#define PKT_FWD_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, pkt_fwd_logtype, \
		"PKT_FWD: " fmt "\n", ##args)

/* TX thread main function */
int
tx_thread_main(void *arg)
{
	struct tx_thread_ctx *ctx = (struct tx_thread_ctx *)arg;
	struct pkt_fwd_config *config = ctx->config;
	struct tx_thread_stats *stats;
	struct rte_mbuf *bufs[TX_BURST_SIZE];
	uint16_t nb_deq, nb_tx;
	uint16_t i;
	uint64_t dequeued, tx_pkts, tx_bytes, dropped;

	stats = &config->shm->tx_stats;

	PKT_FWD_LOG(INFO, "TX thread started on lcore %u (ring %s -> port %u)",
		    ctx->lcore_id, ctx->input_ring->name, config->port_tx);

	while (!config->force_quit) {
		/* Dequeue packets from output ring */
		nb_deq = rte_ring_sc_dequeue_burst(ctx->input_ring,
						   (void **)bufs, TX_BURST_SIZE, NULL);
		
		if (unlikely(nb_deq == 0))
			continue;

		dequeued = nb_deq;
		tx_bytes = 0;

		/* Calculate total bytes */
		for (i = 0; i < nb_deq; i++)
			tx_bytes += rte_pktmbuf_pkt_len(bufs[i]);

		/* Transmit packets to NIC */
		nb_tx = rte_eth_tx_burst(config->port_tx, 0, bufs, nb_deq);
		
		tx_pkts = nb_tx;
		dropped = 0;

		/* Handle transmission failures */
		if (unlikely(nb_tx < nb_deq)) {
			dropped = nb_deq - nb_tx;
			
			/* Free unsent packets */
			for (i = nb_tx; i < nb_deq; i++)
				rte_pktmbuf_free(bufs[i]);
		}

		/* Update statistics */
		__atomic_add_fetch(&stats->dequeued_packets, dequeued,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->tx_packets, tx_pkts,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->tx_bytes, tx_bytes,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->dropped_packets, dropped,
				   __ATOMIC_RELAXED);
	}

	PKT_FWD_LOG(INFO, "TX thread stopping (lcore %u)", ctx->lcore_id);

	return 0;
}

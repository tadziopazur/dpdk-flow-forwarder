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

/* RX thread main function */
int
rx_thread_main(void *arg)
{
	struct rx_thread_ctx *ctx = (struct rx_thread_ctx *)arg;
	struct pkt_fwd_config *config = ctx->config;
	struct rx_thread_stats *stats;
	struct rte_mbuf *bufs[RX_BURST_SIZE];
	uint16_t nb_rx, nb_enq;
	uint64_t rx_pkts, rx_bytes, dropped, enqueued;
	uint16_t i;

	stats = &config->shm->rx_stats[ctx->queue_id];

	PKT_FWD_LOG(INFO, "RX thread %u started on lcore %u (queue %u -> ring %s)",
		    ctx->queue_id, ctx->lcore_id, ctx->queue_id,
		    ctx->output_ring->name);

	while (!config->force_quit) {
		/* Receive burst of packets from NIC */
		nb_rx = rte_eth_rx_burst(config->port_rx, ctx->queue_id,
					 bufs, RX_BURST_SIZE);
		
		if (unlikely(nb_rx == 0))
			continue;

		rx_pkts = nb_rx;
		rx_bytes = 0;

		/* Calculate total bytes */
		for (i = 0; i < nb_rx; i++)
			rx_bytes += rte_pktmbuf_pkt_len(bufs[i]);

		/* Enqueue packets to input ring */
		nb_enq = rte_ring_sp_enqueue_burst(ctx->output_ring,
						   (void **)bufs, nb_rx, NULL);
		
		enqueued = nb_enq;
		dropped = 0;

		/* Handle ring full condition */
		if (unlikely(nb_enq < nb_rx)) {
			dropped = nb_rx - nb_enq;
			
			/* Free packets that couldn't be enqueued */
			for (i = nb_enq; i < nb_rx; i++)
				rte_pktmbuf_free(bufs[i]);
			
			__atomic_add_fetch(&stats->ring_full_events, 1,
					   __ATOMIC_RELAXED);
		}

		/* Update statistics */
		__atomic_add_fetch(&stats->rx_packets, rx_pkts, __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->rx_bytes, rx_bytes, __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->enqueued_packets, enqueued,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&stats->dropped_packets, dropped,
				   __ATOMIC_RELAXED);
	}

	PKT_FWD_LOG(INFO, "RX thread %u stopping (lcore %u)",
		    ctx->queue_id, ctx->lcore_id);

	return 0;
}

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

struct local_tx_stats {
	uint64_t dequeued;
	uint64_t tx_pkts;
	uint64_t tx_bytes;
	uint64_t dropped;
};

static void update_stats(struct tx_thread_stats *stats, struct local_tx_stats *local) {
	/* Update statistics */
	__atomic_add_fetch(&stats->dequeued_packets, local->dequeued, __ATOMIC_RELAXED);
	__atomic_add_fetch(&stats->tx_packets, local->tx_pkts, __ATOMIC_RELAXED);
	__atomic_add_fetch(&stats->tx_bytes, local->tx_bytes, __ATOMIC_RELAXED);
	__atomic_add_fetch(&stats->dropped_packets, local->dropped, __ATOMIC_RELAXED);
	local->dequeued = 0;
	local->tx_pkts = 0;
	local->tx_bytes = 0;
	local->dropped = 0;
}

/* TX thread main function */
int
tx_thread_main(void *arg)
{
	struct tx_thread_ctx *ctx = (struct tx_thread_ctx *)arg;
	struct pkt_fwd_config *config = ctx->config;
	struct tx_thread_stats *stats;
	struct rte_mbuf *bufs[TX_BURST_SIZE * 2];
	struct local_tx_stats local = {0};
	unsigned nb_have = 0;
	int count = 0;

	stats = &config->shm->tx_stats;

	PKT_FWD_LOG(INFO, "TX thread started on lcore %u (ring %s -> port %u)",
		    ctx->lcore_id, ctx->input_ring->name, config->port_tx);

	while (!config->force_quit) {
		/* Dequeue packets from output ring */
		int nb_deq = rte_ring_sc_dequeue_burst(ctx->input_ring,
						   (void **)bufs + nb_have, TX_BURST_SIZE, NULL);

		if (unlikely(nb_deq == 0) && local.dequeued > 0) {
			update_stats(stats, &local);
			continue;
		}

		local.dequeued += nb_deq;
		nb_have += nb_deq;
		if (nb_have < TX_BURST_SIZE)
			continue;

		/* Calculate total bytes */
//		for (int i = 0; i < nb_deq; i++)
//			local.tx_bytes += rte_pktmbuf_pkt_len(bufs[i]);

		rte_eth_tx_done_cleanup(config->port_tx, 0, 0);
		/* Transmit packets to NIC */
		int nb_tx = rte_eth_tx_burst(config->port_tx, 0, bufs, TX_BURST_SIZE);
#if 0
		unsigned burst = TX_BURST_SIZE / 4;
		int nb_tx0 = rte_eth_tx_burst(config->port_tx, 0, bufs + 0 * burst, burst);
		rte_eth_tx_done_cleanup(config->port_tx, 0, 0);
		int nb_tx1 = rte_eth_tx_burst(config->port_tx, 0, bufs + 1 * burst, burst);
		rte_eth_tx_done_cleanup(config->port_tx, 0, 0);
		int nb_tx2 = rte_eth_tx_burst(config->port_tx, 0, bufs + 2 * burst, burst);
		rte_eth_tx_done_cleanup(config->port_tx, 0, 0);
		int nb_tx3 = rte_eth_tx_burst(config->port_tx, 0, bufs + 3 * burst, burst);
		int nb_tx = nb_tx0 + nb_tx1 + nb_tx2 + nb_tx3;
		if (nb_tx != TX_BURST_SIZE) {
			int j = TX_BURST_SIZE - burst + nb_tx3;
			for (int i = burst; i > nb_tx2; --i)
				bufs[--j] = bufs[2 * burst + i];
			for (int i = burst; i > nb_tx1; --i)
				bufs[--j] = bufs[1 * burst + i];
			for (int i = burst; i > nb_tx0; --i)
				bufs[--j] = bufs[0 * burst + i];
			assert(nb_tx == j);
		}
#endif

		local.tx_pkts += nb_tx;

		/* Handle transmission failures */
		if (unlikely(nb_tx < TX_BURST_SIZE)) {
			if (nb_tx > 0 && ++count < 10) {
				//unsigned used_txd = rte_eth_tx_queue_count(config->port_tx, 0);
				unsigned free_mbuffs = rte_mempool_avail_count(config->mbuf_pool);
				printf("%d, %ld so far, %ld this round. %d mbuffs free; drop %ld\n",
				       	nb_tx, stats->tx_packets, local.tx_pkts, free_mbuffs, stats->dropped_packets);
			}

			local.dropped += nb_have - nb_tx;

			/* Free unsent packets */
			for (unsigned i = nb_tx; i < nb_have; i++)
				rte_pktmbuf_free(bufs[i]);
			nb_have = 0;
		} else {
			nb_have -= TX_BURST_SIZE;
			for (unsigned i = 0; i < nb_have; i++)
				bufs[i] = bufs[i + TX_BURST_SIZE];
		}

		if (local.tx_pkts > 1000) {
			update_stats(stats, &local);
		}
	}

	PKT_FWD_LOG(INFO, "TX thread stopping (lcore %u)", ctx->lcore_id);

	return 0;
}

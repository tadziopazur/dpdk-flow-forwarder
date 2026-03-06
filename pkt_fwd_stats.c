/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder
 */

#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_mempool.h>

#include "pkt_fwd.h"

RTE_LOG_REGISTER(pkt_fwd_logtype, pkt.fwd, INFO);
#define PKT_FWD_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, pkt_fwd_logtype, \
		"PKT_FWD: " fmt "\n", ##args)

/* Calculate SHM size dynamically */
static size_t
get_shm_size(void)
{
	return sizeof(struct pkt_fwd_shm);
}

/* Initialize shared memory */
int
pkt_fwd_shm_init(struct pkt_fwd_config *config)
{
	int fd;
	void *addr;
	struct pkt_fwd_shm *shm;
	size_t shm_size = get_shm_size();

	/* Create or open shared memory object */
	fd = shm_open(SHM_NAME, O_CREAT | O_RDWR, 0666);
	if (fd < 0) {
		PKT_FWD_LOG(ERR, "Failed to create shared memory: %s",
			    strerror(errno));
		return -1;
	}

	/* Set size of shared memory */
	if (ftruncate(fd, shm_size) < 0) {
		PKT_FWD_LOG(ERR, "Failed to set shared memory size: %s",
			    strerror(errno));
		close(fd);
		shm_unlink(SHM_NAME);
		return -1;
	} else {
		PKT_FWD_LOG(ERR, "Stats SHM file %s set to size %d *0x%x)",
			    SHM_NAME, (int)shm_size, (int)shm_size);
	}

	/* Map shared memory */
	addr = mmap(NULL, shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (addr == MAP_FAILED) {
		PKT_FWD_LOG(ERR, "Failed to map shared memory: %s",
			    strerror(errno));
		close(fd);
		shm_unlink(SHM_NAME);
		return -1;
	} else {
		PKT_FWD_LOG(ERR, "Stats SHM segment mapped at %p (%d)",
			    addr, (int)shm_size);
	}

	/* Initialize shared memory structure */
	shm = (struct pkt_fwd_shm *)addr;
	memset(shm, 0, shm_size);
	shm->magic = PKT_FWD_MAGIC;
	shm->version = PKT_FWD_VERSION;
	shm->num_rx_queues = config->num_rx_queues;
	shm->num_flows = 0;

	config->shm = shm;
	config->shm_fd = fd;

	PKT_FWD_LOG(INFO, "Shared memory initialized at %p, size %zu bytes",
		    addr, shm_size);

	return 0;
}

/* Cleanup shared memory */
void
pkt_fwd_shm_cleanup(struct pkt_fwd_config *config)
{
	size_t shm_size = get_shm_size();

	if (config->shm) {
		munmap(config->shm, shm_size);
		config->shm = NULL;
	}

	if (config->shm_fd >= 0) {
		close(config->shm_fd);
		config->shm_fd = -1;
	}

	shm_unlink(SHM_NAME);
	PKT_FWD_LOG(INFO, "Shared memory cleaned up");
}

/* Initialize flow hash table */
int
pkt_fwd_flow_init(struct pkt_fwd_config *config)
{
	struct rte_hash_parameters hash_params = {
		.name = "flow_table",
		.entries = FLOW_TABLE_ENTRIES,
		.key_len = sizeof(struct flow_key),
		.hash_func = rte_jhash,
		.hash_func_init_val = 0,
		.socket_id = rte_socket_id(),
		.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF,
	};

	config->flow_hash = rte_hash_create(&hash_params);
	if (!config->flow_hash) {
		PKT_FWD_LOG(ERR, "Failed to create flow hash table");
		return -1;
	}

	PKT_FWD_LOG(INFO, "Flow hash table created with %u entries",
		    FLOW_TABLE_ENTRIES);

	return 0;
}

/* Cleanup flow hash table */
void
pkt_fwd_flow_cleanup(struct pkt_fwd_config *config)
{
	if (config->flow_hash) {
		rte_hash_free(config->flow_hash);
		config->flow_hash = NULL;
		PKT_FWD_LOG(INFO, "Flow hash table freed");
	}
}

/* Lookup or create flow entry */
int
pkt_fwd_flow_lookup(struct pkt_fwd_config *config,
		    const struct flow_key *key,
		    struct flow_stats **stats)
{
	int ret;
	uint32_t flow_idx;
	struct flow_stats *flow;

	/* Try to find existing flow */
	ret = rte_hash_lookup_data(config->flow_hash, key, (void **)&flow);
	if (ret >= 0) {
		/* Flow found */
		*stats = flow;
		return 0;
	}

	/* Flow not found - create new entry */
	for (flow_idx = 0; flow_idx < MAX_FLOWS; flow_idx++) {
		flow = &config->shm->flow_stats[flow_idx];

		/* Try to claim this slot atomically */
		uint8_t expected = 0;
		if (__atomic_compare_exchange_n(&flow->active, &expected, 1,
						false, __ATOMIC_ACQUIRE,
						__ATOMIC_RELAXED)) {
			/* Successfully claimed slot */
			memset(flow, 0, sizeof(*flow));
			flow->active = 1;
			flow->key = *key;
			flow->creation_time_ns = pkt_fwd_get_time_ns();

			/* Add to hash table */
			ret = rte_hash_add_key_data(config->flow_hash, key, flow);
			if (ret < 0) {
				/* Failed to add to hash - release slot */
				flow->active = 0;
				PKT_FWD_LOG(WARNING, "Failed to add flow to hash table");
				return -1;
			}

			/* Update flow count */
			__atomic_add_fetch(&config->shm->num_flows, 1, __ATOMIC_RELAXED);

			*stats = flow;
			return 0;
		}
	}

	/* No free slots */
	PKT_FWD_LOG(WARNING, "Flow table full, cannot create new flow");
	return -1;
}

/* Initialize rings */
int
pkt_fwd_rings_init(struct pkt_fwd_config *config)
{
	char ring_name[RTE_RING_NAMESIZE];
	unsigned int i;

	/* Create input rings (one per RX queue) - SPSC */
	for (i = 0; i < config->num_rx_queues; i++) {
		snprintf(ring_name, sizeof(ring_name), "input_ring_%u", i);
		config->input_rings[i] = rte_ring_create(ring_name,
			config->input_ring_size,
			rte_socket_id(),
			RING_F_SP_ENQ | RING_F_SC_DEQ);
		
		if (!config->input_rings[i]) {
			PKT_FWD_LOG(ERR, "Failed to create input ring %u", i);
			return -1;
		}
		
		PKT_FWD_LOG(INFO, "Created input ring %u: %s (size=%u)",
			    i, ring_name, config->input_ring_size);
	}

	/* Create output ring - MPSC */
	config->output_ring = rte_ring_create("output_ring",
		config->output_ring_size,
		rte_socket_id(),
		RING_F_SC_DEQ);  /* Multiple producers, single consumer */
	
	if (!config->output_ring) {
		PKT_FWD_LOG(ERR, "Failed to create output ring");
		return -1;
	}
	
	PKT_FWD_LOG(INFO, "Created output ring (size=%u)",
		    config->output_ring_size);

	return 0;
}

/* Cleanup rings */
void
pkt_fwd_rings_cleanup(struct pkt_fwd_config *config)
{
	unsigned int i;

	for (i = 0; i < config->num_rx_queues; i++) {
		if (config->input_rings[i]) {
			rte_ring_free(config->input_rings[i]);
			config->input_rings[i] = NULL;
		}
	}

	if (config->output_ring) {
		rte_ring_free(config->output_ring);
		config->output_ring = NULL;
	}

	PKT_FWD_LOG(INFO, "Rings cleaned up");
}

/* Update DPDK resource statistics */
void
pkt_fwd_update_dpdk_stats(struct pkt_fwd_config *config)
{
	struct dpdk_stats *stats = &config->shm->dpdk_stats;
	unsigned int i;

	if (config->mbuf_pool) {
		stats->mbuf_total = config->mbuf_pool->size;
		stats->mbuf_allocated = rte_mempool_in_use_count(config->mbuf_pool);
		stats->mbuf_free = rte_mempool_avail_count(config->mbuf_pool);
	}

	/* Update ring stats */
	for (i = 0; i < config->num_rx_queues; i++) {
		if (config->input_rings[i]) {
			struct ring_stats *rs = &stats->input_rings[i];
			rs->capacity = rte_ring_get_capacity(config->input_rings[i]);
			rs->used = rte_ring_count(config->input_rings[i]);
			rs->free = rte_ring_free_count(config->input_rings[i]);
			strncpy(rs->name, config->input_rings[i]->name, RTE_RING_NAMESIZE - 1);
		}
	}

	if (config->output_ring) {
		struct ring_stats *rs = &stats->output_ring;
		rs->capacity = rte_ring_get_capacity(config->output_ring);
		rs->used = rte_ring_count(config->output_ring);
		rs->free = rte_ring_free_count(config->output_ring);
		strncpy(rs->name, config->output_ring->name, RTE_RING_NAMESIZE - 1);
	}

	stats->creation_time_ns = pkt_fwd_get_time_ns();
}

/* Initialize RX thread statistics */
void
pkt_fwd_init_rx_stats(struct pkt_fwd_config *config, uint32_t queue_id,
		      uint32_t lcore_id)
{
	struct rx_thread_stats *stats;

	if (queue_id >= MAX_RX_QUEUES) {
		PKT_FWD_LOG(ERR, "Invalid queue ID %u", queue_id);
		return;
	}

	stats = &config->shm->rx_stats[queue_id];
	memset(stats, 0, sizeof(*stats));
	stats->queue_id = queue_id;
	stats->lcore_id = lcore_id;
	stats->creation_time_ns = pkt_fwd_get_time_ns();

	PKT_FWD_LOG(INFO, "Initialized RX stats for queue %u on lcore %u",
		    queue_id, lcore_id);
}

/* Initialize filter thread statistics */
void
pkt_fwd_init_filter_stats(struct pkt_fwd_config *config, uint32_t filter_id,
			  uint32_t lcore_id)
{
	struct filter_thread_stats *stats;

	if (filter_id >= MAX_RX_QUEUES) {
		PKT_FWD_LOG(ERR, "Invalid filter ID %u", filter_id);
		return;
	}

	stats = &config->shm->filter_stats[filter_id];
	memset(stats, 0, sizeof(*stats));
	stats->filter_id = filter_id;
	stats->lcore_id = lcore_id;
	stats->creation_time_ns = pkt_fwd_get_time_ns();

	PKT_FWD_LOG(INFO, "Initialized filter stats for filter %u on lcore %u",
		    filter_id, lcore_id);
}

/* Initialize TX thread statistics */
void
pkt_fwd_init_tx_stats(struct pkt_fwd_config *config, uint32_t lcore_id)
{
	struct tx_thread_stats *stats = &config->shm->tx_stats;

	memset(stats, 0, sizeof(*stats));
	stats->lcore_id = lcore_id;
	stats->creation_time_ns = pkt_fwd_get_time_ns();

	PKT_FWD_LOG(INFO, "Initialized TX stats on lcore %u", lcore_id);
}

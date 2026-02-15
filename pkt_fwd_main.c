/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder
 */

#include <signal.h>
#include <getopt.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_flow.h>
#include <rte_malloc.h>
#include <unistd.h>

#include "pkt_fwd.h"

#define RX_RING_SIZE 1024
#define RX_ARP_RING_SIZE 64
#define TX_RING_SIZE 1024
#define TX_ARP_RING_SIZE 32
#define MBUF_CACHE_SIZE 250

#define TX_SEND_QUEUE 0
#define TX_ARP_QUEUE  1

extern int pkt_fwd_logtype;
#define PKT_FWD_LOG(level, fmt, args...) \
	rte_log(RTE_LOG_ ## level, pkt_fwd_logtype, \
		"PKT_FWD: " fmt "\n", ##args)

/* Global configuration */
static struct pkt_fwd_config g_config = {
	.shm_fd = -1,
	.num_rx_queues = 4,  /* Default to 4 RX queues */
	.input_ring_size = DEFAULT_INPUT_RING_SIZE,
	.output_ring_size = DEFAULT_OUTPUT_RING_SIZE,
	.num_mbufs = DEFAULT_NUM_MBUFS,
};

/* Thread contexts - allocated dynamically based on num_rx_queues */
static struct rx_thread_ctx *rx_contexts = NULL;
static struct filter_thread_ctx *filter_contexts = NULL;
static struct tx_thread_ctx tx_context;

/* Configure RSS for IP 4-tuple hashing */
static int
configure_rss(struct rte_eth_conf *port_conf, struct rte_eth_dev_info const *dev_info, uint16_t num_queues)
{
	int ret = 0;

	ret = rte_eth_dev_info_get(port, &dev_info);
	if (ret != 0) {
		PKT_FWD_LOG(ERR, "Error getting device info: %s",
			    strerror(-ret));
		return ret;
	}

	/* Configure RSS */
	uint64_t rx_req_offloads = RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP;

	/* Verify RSS support */
	if ((dev_info->flow_type_rss_offloads & rx_req_offloads) != rx_req_offloads) {
		PKT_FWD_LOG(WARNING, "Device does not support all requested RSS hash types");
		rx_req_offloads &= dev_info->flow_type_rss_offloads;
		ret = -1;
	}
	port_conf->rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
	port_conf->rx_adv_conf.rss_conf.rss_key_len = 0;
	port_conf->rx_adv_conf.rss_conf.rss_key = NULL;
	port_conf->rx_adv_conf.rss_conf.rss_hf = rx_req_offloads;

	PKT_FWD_LOG(INFO, "Configured RSS with hash types: 0x%llx", (unsigned long long)rx_req_offloads);

	return ret;
}

/* Create rte_flow rule to filter only IP packets */
static int
install_ip_filter(uint16_t port, uint16_t num_queues, int use_rss)
{
	struct rte_flow_attr attr = {
		.ingress = 1,
	};
	struct rte_flow_item pattern[2];
	struct rte_flow_action action[2];
	struct rte_flow_item_eth eth_spec;
	struct rte_flow_item_eth eth_mask;
	struct rte_flow_error error;
	struct rte_flow *flow;
	uint16_t queues[MAX_RX_QUEUES];
	uint16_t i;

	/* Setup queue array for RSS */
	for (i = 0; i < num_queues; i++)
		queues[i] = i;

	/* Match IPv4 packets */
	memset(&eth_spec, 0, sizeof(eth_spec));
	memset(&eth_mask, 0, sizeof(eth_mask));
	eth_spec.type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	eth_mask.type = 0xFFFF;

	pattern[0].type = RTE_FLOW_ITEM_TYPE_ETH;
	pattern[0].spec = &eth_spec;
	pattern[0].mask = &eth_mask;
	pattern[0].last = NULL;

	pattern[1].type = RTE_FLOW_ITEM_TYPE_END;

	if (use_rss) {
		assert(num_queues > 1);
		/* Action: RSS to queues */
		struct rte_flow_action_rss rss_action = {0};
		rss_action.types = RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP;
		rss_action.queue_num = num_queues;
		rss_action.queue = queues;

		action[0].type = RTE_FLOW_ACTION_TYPE_RSS;
		action[0].conf = &rss_action;
	} else {
		assert(num_queues == 1);
		struct rte_flow_action_queue queue_action = { .index =  0 };
		action[0].type = RTE_FLOW_ACTION_TYPE_QUEUE;
		action[0].conf = &queue_action;
	}

	action[1].type = RTE_FLOW_ACTION_TYPE_END;

	/* Validate flow rule */
	if (rte_flow_validate(port, &attr, pattern, action, &error) != 0) {
		PKT_FWD_LOG(ERR, "Flow validation failed: %s", error.message);
		return -1;
	}

	/* Create flow rule */
	flow = rte_flow_create(port, &attr, pattern, action, &error);
	if (!flow) {
		PKT_FWD_LOG(ERR, "Flow creation failed: %s", error.message);
		return -1;
	}

	PKT_FWD_LOG(INFO, "Installed rte_flow rule: IPv4 packets -> RSS to %u queues",
		    num_queues);

	return 0;
}

static int
port_init_common(uint16_t port, struct rte_eth_conf *port_conf, struct rte_eth_dev_info *dev_info)
{
	if (!rte_eth_dev_is_valid_port(port))
		return -1;
	memset(port_conf, 0, sizeof(*port_conf));

	int ret = rte_eth_dev_info_get(port, dev_info);
	if (ret != 0) {
		PKT_FWD_LOG(ERR, "Error getting device info: %s", strerror(-ret));
		return ret;
	}
	return ret;
}

/* Port initialization */
static int
ingress_port_init(uint16_t port, struct rte_mempool *mbuf_pool, uint16_t num_rx_queues, int use_rss)
{
	struct rte_eth_conf port_conf;
	struct rte_eth_dev_info dev_info;
	int ret;
	uint16_t q;
	uint16_t total_rx_queues = num_rx_queues + 1;  // +1 for ARP
	uint16_t arp_queue_id = num_rx_queues;

	ret = port_init_common(port, &port_conf, &dev_info);
	if (ret < 0)
		return ret;

	if (use_rss) {
		configure_rss(&port_conf, &dev_info, num_rx_queues);
	}

	/* Configure the Ethernet device */
	ret = rte_eth_dev_configure(port, total_rx_queues, 0, &port_conf);
	if (ret != 0) {
		PKT_FWD_LOG(ERR, "Failed to configure RX port %u: %s", port, strerror(-ret));
		return ret;
	}

	/* Allocate and set up RX queues */
	for (q = 0; q < num_rx_queues; q++) {
		ret = rte_eth_rx_queue_setup(port, q, RX_RING_SIZE,
				rte_eth_dev_socket_id(port), NULL, mbuf_pool);
		if (ret < 0) {
			PKT_FWD_LOG(ERR, "Failed to setup RX queue %u: %s", q, strerror(-ret));
			return ret;
		}
	}
	// Setup ARP queue
	ret = rte_eth_rx_queue_setup(port, arp_queue_id, RX_ARP_RING_SIZE,
								  rte_eth_dev_socket_id(port), NULL, mbuf_pool);
	if (ret < 0) {
		PKT_FWD_LOG(ERR, "Failed to setup eth ARP queue %d: %s", arp_queue_id, strerror(-ret));
		return ret;
	}

	/* Start the Ethernet port */
	ret = rte_eth_dev_start(port);
	if (ret < 0) {
		PKT_FWD_LOG(ERR, "Failed to start (RX) port %u: %s", port, strerror(-ret));
		return ret;
	}

	// Is it really meant to be called after the prot is started?
	ret = setup_arp_rx_queue(port, arp_queue_id);
	if (ret < 0) {
		PKT_FWD_LOG(ERR, "Failed to setup ARP rx queue %d on port %d: %s",
			arp_queue_id, port, strerror(-ret));
		return ret;
	}

	/* Enable promiscuous mode */
	ret = rte_eth_promiscuous_enable(port);
	if (ret != 0) {
		PKT_FWD_LOG(WARNING, "Failed to enable promiscuous mode: %s", strerror(-ret));
	}

	/* Install rte_flow rule to filter IP packets */
	ret = install_ip_filter(port, num_rx_queues, use_rss);
	if (ret != 0) {
		PKT_FWD_LOG(WARNING, "Failed to install IP filter, continuing anyway");
	}

	PKT_FWD_LOG(INFO, "Port %u initialized with %u RX queues and RSS %s",
				port, num_rx_queues, use_rss == 1 ? "enabled" : "disabled");

	return 0;
}

static int
egress_port_init(uint16_t port, struct rte_mempool *mbuf_pool, uint16_t num_tx_queues)
{
	struct rte_eth_conf port_conf;
	struct rte_eth_dev_info dev_info;
	struct rte_eth_txconf txconf;
	int ret;
	uint16_t q;

	ret = port_init_common(port, &port_conf, &dev_info);
	if (ret < 0)
		return ret;

	/* Configure the Ethernet device */
	ret = rte_eth_dev_configure(port, 0, num_tx_queues, &port_conf);
	if (ret != 0) {
		PKT_FWD_LOG(ERR, "Failed to configure TX port %u: %s", port, strerror(-ret));
		return ret;
	}

	/* Allocate and set up TX queue */
	txconf = dev_info.default_txconf;
	txconf.offloads = port_conf.txmode.offloads;
	ret = rte_eth_tx_queue_setup(port, TX_SEND_QUEUE, TX_RING_SIZE,
			rte_eth_dev_socket_id(port), &txconf);
	if (ret < 0) {
		PKT_FWD_LOG(ERR, "Failed to setup TX queue %d port %d: %s", TX_SEND_QUEUE, port, strerror(-ret));
		return ret;
	}

	/* Start the Ethernet port */
	ret = rte_eth_dev_start(port);
	if (ret < 0) {
		PKT_FWD_LOG(ERR, "Failed to start (TX) port %u: %s", port, strerror(-ret));
		return ret;
	}

	ret = rte_eth_tx_queue_setup(port, TX_ARP_QUEUE, TX_ARP_RING_SIZE,
			rte_eth_dev_socket_id(port), &txconf);
	if (ret < 0) {
		PKT_FWD_LOG(ERR, "Failed to setup ARP rx queue %d on port %d: %s",
			TX_ARP_QUEUE, port, strerror(-ret));
		return ret;
	}

	/* Enable promiscuous mode */
	// ret = rte_eth_promiscuous_enable(port);
	// if (ret != 0) {
	// 	PKT_FWD_LOG(WARNING, "Failed to enable promiscuous mode: %s",
	// 		    strerror(-ret));
	// }

	PKT_FWD_LOG(INFO, "Port %u initialized with two TX queues (main, ARP)", port);

	return 0;
}

/* Signal handler */
static void
signal_handler(int signum)
{
	if (signum == SIGINT || signum == SIGTERM) {
		printf("\n\nSignal %d received, preparing to exit...\n", signum);
		g_config.force_quit = true;
	}
}

/* Print usage */
static void
print_usage(const char *prgname)
{
	printf("Usage: %s [EAL options] -- [APP options]\n"
	       "APP options:\n"
	       "  -q, --queues NUM     Number of RX queues (2/4/8/16, default: 4)\n"
	       "  -i, --input-ring NUM Input ring size (default: 8192)\n"
	       "  -o, --output-ring NUM Output ring size (default: 32768)\n"
	       "  -m, --mbufs NUM      Number of mbufs (default: ~500K for 1GB)\n"
	       "  -f, --flow_file      File path describing flows (ip:port,ip:port,proto,MAC)\n"
	       "  -h, --help           Show this help\n",
	       prgname);
}

/* Parse application arguments */
static int
parse_args(int argc, char **argv)
{
	int opt, option_index;
	char *prgname = argv[0];
	static struct option lgopts[] = {
		{"queues",      required_argument, NULL, 'q'},
		{"input_ring",  required_argument, NULL, 'i'},
		{"output_ring", required_argument, NULL, 'o'},
		{"mbufs",       required_argument, NULL, 'm'},
		{"flow_file",   required_argument, (int const *)"flows.csv", 'f'},
		{"help",        no_argument, NULL, 'h'},
		{NULL, 0, NULL, 0}
	};

	while ((opt = getopt_long(argc, argv, "q:i:o:m:f:h",
				  lgopts, &option_index)) != EOF) {
		switch (opt) {
		case 'q':
			g_config.num_rx_queues = atoi(optarg);
			if (g_config.num_rx_queues == 0 ||
			    g_config.num_rx_queues > MAX_RX_QUEUES) {
				printf("Invalid number of queues: %u\n",
				       g_config.num_rx_queues);
				return -1;
			}
			break;
		case 'i':
			g_config.input_ring_size = atoi(optarg);
			if (!rte_is_power_of_2(g_config.input_ring_size)) {
				printf("Input ring size must be power of 2\n");
				return -1;
			}
			break;
		case 'o':
			g_config.output_ring_size = atoi(optarg);
			if (!rte_is_power_of_2(g_config.output_ring_size)) {
				printf("Output ring size must be power of 2\n");
				return -1;
			}
			break;
		case 'm':
			g_config.num_mbufs = atoi(optarg);
			break;
		case 'f':
			g_config.flow_filepath = strdup(optarg);
			break;
		case 'h':
			print_usage(prgname);
			return -1;
		default:
			print_usage(prgname);
			return -1;
		}
	}

	return 0;
}

/* Initialize MAC swap rules (example configuration) */
static void
init_swap_rules(void)
{
	struct mac_swap_rule *rule;

	/* Rule 1: Match all TCP traffic -> specific MAC */
	rule = &g_config.swap_rules[0];
	memset(rule, 0, sizeof(*rule));
	rule->active = 1;
	rule->key.protocol = IPPROTO_TCP;
	rule->mask.protocol = 0xFF;
	/* Wildcard src/dst IP and ports */
	rule->mask.src_ip = 0;
	rule->mask.dst_ip = 0;
	rule->mask.src_port = 0;
	rule->mask.dst_port = 0;
	/* Set destination MAC */
	memset(&rule->dst_mac, 0xAA, RTE_ETHER_ADDR_LEN);
	g_config.num_swap_rules = 1;

	/* Example: Rule 2 for UDP traffic */
	rule = &g_config.swap_rules[1];
	memset(rule, 0, sizeof(*rule));
	rule->active = 1;
	rule->key.protocol = IPPROTO_UDP;
	rule->mask.protocol = 0xFF;
	/* Wildcard src/dst IP and ports */
	rule->mask.src_ip = 0;
	rule->mask.dst_ip = 0;
	rule->mask.src_port = 0;
	rule->mask.dst_port = 0;
	memset(&rule->dst_mac, 0xBB, RTE_ETHER_ADDR_LEN);
	g_config.num_swap_rules = 2;

	PKT_FWD_LOG(INFO, "Configured %u MAC swap rules", g_config.num_swap_rules);
}

/* Main function */
int
main(int argc, char *argv[])
{
	unsigned int nb_ports;
	unsigned int lcore_id, next_lcore;
	uint16_t i;
	int ret;

	/* Initialize EAL */
	ret = rte_eal_init(argc, argv);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");

	argc -= ret;
	argv += ret;

	/* Parse application arguments */
	ret = parse_args(argc, argv);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "Invalid arguments\n");

	/* Setup signal handlers */
	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);

	/* Check that there are at least 2 ports */
	nb_ports = rte_eth_dev_count_avail();
	if (nb_ports < 2)
		rte_exit(EXIT_FAILURE, "Error: need at least 2 ports\n");

	/* Configure ports */
	g_config.port_rx = 0;
	g_config.port_tx = 1;

	PKT_FWD_LOG(INFO, "Starting packet forwarder:");
	PKT_FWD_LOG(INFO, "  RX Port: %u, TX Port: %u", g_config.port_rx, g_config.port_tx);
	PKT_FWD_LOG(INFO, "  RX Queues: %u", g_config.num_rx_queues);
	PKT_FWD_LOG(INFO, "  Input ring size: %u", g_config.input_ring_size);
	PKT_FWD_LOG(INFO, "  Output ring size: %u", g_config.output_ring_size);
	PKT_FWD_LOG(INFO, "  Mbuf count: %u", g_config.num_mbufs);

	g_config.mac_cache = rte_zmalloc("mac_cache", sizeof(struct mac_cache), 0);
	if (!g_config.mac_cache)
		rte_exit(EXIT_FAILURE, "Cannot allocate MAC cache\n");
	if (mac_cache_init(g_config.mac_cache, "mac_config.json") < 0)
		rte_exit(EXIT_FAILURE, "Cannot initialize MAC cache\n");

	/* Create mbuf pool */
	g_config.mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL",
		g_config.num_mbufs, MBUF_CACHE_SIZE, 0,
		RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());

	if (g_config.mbuf_pool == NULL)
		rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

	/* Initialize shared memory */
	if (pkt_fwd_shm_init(&g_config) < 0)
		rte_exit(EXIT_FAILURE, "Cannot initialize shared memory\n");

	/* Initialize flow hash table */
	if (pkt_fwd_flow_init(&g_config) < 0)
		rte_exit(EXIT_FAILURE, "Cannot initialize flow table\n");

	/* Initialize rings */
	if (pkt_fwd_rings_init(&g_config) < 0)
		rte_exit(EXIT_FAILURE, "Cannot initialize rings\n");

	/* Initialize MAC swap rules */
	init_swap_rules();

	/* Initialize RX port */
	if (ingress_port_init(g_config.port_rx, g_config.mbuf_pool, g_config.num_rx_queues, 1) != 0)
		rte_exit(EXIT_FAILURE, "Cannot init RX port %u\n", g_config.port_rx);

	/* Initialize TX port */
	if (egress_port_init(g_config.port_tx, g_config.mbuf_pool, 2, 0) != 0)
		rte_exit(EXIT_FAILURE, "Cannot init TX port %u\n", g_config.port_tx);

	/* Allocate thread contexts */
	rx_contexts = calloc(g_config.num_rx_queues, sizeof(struct rx_thread_ctx));
	filter_contexts = calloc(g_config.num_rx_queues, sizeof(struct filter_thread_ctx));
	
	if (!rx_contexts || !filter_contexts)
		rte_exit(EXIT_FAILURE, "Cannot allocate thread contexts\n");

	/* Launch threads */
	next_lcore = rte_get_next_lcore(-1, 1, 0);

	/* Launch RX threads */
	for (i = 0; i < g_config.num_rx_queues; i++) {
		if (next_lcore == RTE_MAX_LCORE)
			rte_exit(EXIT_FAILURE, "Not enough lcores\n");

		rx_contexts[i].config = &g_config;
		rx_contexts[i].queue_id = i;
		rx_contexts[i].lcore_id = next_lcore;
		rx_contexts[i].output_ring = g_config.input_rings[i];

		pkt_fwd_init_rx_stats(&g_config, i, next_lcore);

		if (rte_eal_remote_launch(rx_thread_main, &rx_contexts[i], next_lcore) < 0)
			rte_exit(EXIT_FAILURE, "Failed to launch rx thread on lcore %d\n", next_lcore);
		next_lcore = rte_get_next_lcore(next_lcore, 1, 0);
	}

	/* Launch filter threads */
	for (i = 0; i < g_config.num_rx_queues; i++) {
		if (next_lcore == RTE_MAX_LCORE)
			rte_exit(EXIT_FAILURE, "Not enough lcores\n");

		filter_contexts[i].config = &g_config;
		filter_contexts[i].filter_id = i;
		filter_contexts[i].lcore_id = next_lcore;
		filter_contexts[i].input_ring = g_config.input_rings[i];
		filter_contexts[i].output_ring = g_config.output_ring;

		pkt_fwd_init_filter_stats(&g_config, i, next_lcore);

		if (rte_eal_remote_launch(filter_thread_main, &filter_contexts[i], next_lcore) < 0)
			rte_exit(EXIT_FAILURE, "Failed to launch filter thread on lcore %d\n", next_lcore);
		next_lcore = rte_get_next_lcore(next_lcore, 1, 0);
	}

	/* Launch TX thread */
	if (next_lcore == RTE_MAX_LCORE)
		rte_exit(EXIT_FAILURE, "Not enough lcores\n");

	tx_context.config = &g_config;
	tx_context.lcore_id = next_lcore;
	tx_context.input_ring = g_config.output_ring;

	pkt_fwd_init_tx_stats(&g_config, next_lcore);

	if (rte_eal_remote_launch(tx_thread_main, &tx_context, next_lcore) < 0)
		rte_exit(EXIT_FAILURE, "Failed to launch tx thread on lcore %d\n", next_lcore);
	next_lcore = rte_get_next_lcore(next_lcore, 1, 0);

	if (next_lcore == RTE_MAX_LCORE)
		rte_exit(EXIT_FAILURE, "Not enough lcores\n");

	static struct cache_mgmt_ctx cache_mgmt_ctx;
	cache_mgmt_ctx.cache = g_config.mac_cache;
	cache_mgmt_ctx.lcore_id = next_lcore;
	cache_mgmt_ctx.force_quit = &g_config.force_quit;

	if (rte_eal_remote_launch(cache_mgmt_main, &cache_mgmt_ctx, next_lcore) < 0)
		rte_exit(EXIT_FAILURE, "Failed to launch cache mgmt thread on lcore %d\n", next_lcore);
	next_lcore = rte_get_next_lcore(next_lcore, 1, 0);

	if (next_lcore == RTE_MAX_LCORE)
		rte_exit(EXIT_FAILURE, "Not enough lcores\n");

	static struct arp_resolver_ctx arp_ctx;
	arp_ctx.cache = g_config.mac_cache;
	arp_ctx.port_id = g_config.port_rx;
	arp_ctx.arp_rx_queue = g_config.num_rx_queues;
	arp_ctx.lcore_id = next_lcore;
	arp_ctx.force_quit = &g_config.force_quit;
	if (rte_eal_remote_launch(arp_resolver_main, &arp_ctx, next_lcore) < 0)
		rte_exit(EXIT_FAILURE, "Failed to launch arp resolver thread on lcore %d\n", next_lcore);

	/* Main thread: periodically update stats */
	while (!g_config.force_quit) {
		sleep(1);
		pkt_fwd_update_dpdk_stats(&g_config);
	}

	/* Wait for all lcores to finish */
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		if (rte_eal_wait_lcore(lcore_id) < 0)
			break;
	}

	/* Update final stats */
	pkt_fwd_update_dpdk_stats(&g_config);

	/* Cleanup */
	PKT_FWD_LOG(INFO, "Cleaning up...");

	ret = rte_eth_dev_stop(g_config.port_rx);
	if (ret != 0)
		PKT_FWD_LOG(WARNING, "Failed to stop RX port: %s", strerror(-ret));
	rte_eth_dev_close(g_config.port_rx);

	ret = rte_eth_dev_stop(g_config.port_tx);
	if (ret != 0)
		PKT_FWD_LOG(WARNING, "Failed to stop TX port: %s", strerror(-ret));
	rte_eth_dev_close(g_config.port_tx);

	if (g_config.mac_cache) {
		mac_cache_cleanup(g_config.mac_cache);
		rte_free(g_config.mac_cache);
	}
	pkt_fwd_rings_cleanup(&g_config);
	pkt_fwd_flow_cleanup(&g_config);
	pkt_fwd_shm_cleanup(&g_config);

	free(rx_contexts);
	free(filter_contexts);

	rte_eal_cleanup();

	printf("Bye...\n");
	return 0;
}

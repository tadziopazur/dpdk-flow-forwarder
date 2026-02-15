/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 DPDK Packet Forwarder Reporter
 */

#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <algorithm>
#include <cstring>
#include <cstdint>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <chrono>
#include <thread>

extern "C" {
#include "pkt_fwd.h"
}

static bool keep_running = true;

void signal_handler(int signum)
{
	if (signum == SIGINT || signum == SIGTERM) {
		keep_running = false;
	}
}

class StatsReporter {
private:
	int shm_fd;
	struct pkt_fwd_shm *shm;
	bool continuous_mode;
	int interval_ms;

	std::string format_bytes(uint64_t bytes)
	{
		const char* units[] = {"B", "KB", "MB", "GB", "TB"};
		int unit_idx = 0;
		double value = static_cast<double>(bytes);

		while (value >= 1024.0 && unit_idx < 4) {
			value /= 1024.0;
			unit_idx++;
		}

		std::ostringstream oss;
		oss << std::fixed << std::setprecision(2) << value << " " << units[unit_idx];
		return oss.str();
	}

	void print_header()
	{
		std::cout << "\n========================================\n";
		std::cout << "  DPDK Packet Forwarder Statistics\n";
		std::cout << "========================================\n\n";
	}

	void print_rx_stats()
	{
		std::cout << "--- RX Thread Statistics ---\n\n";
		
		std::cout << std::left << std::setw(8) << "Queue"
			  << std::setw(8) << "Lcore"
			  << std::right << std::setw(15) << "RX Packets"
			  << std::setw(15) << "RX Bytes"
			  << std::setw(15) << "Enqueued"
			  << std::setw(12) << "Dropped"
			  << std::setw(12) << "Ring Full"
			  << "\n";
		
		std::cout << std::string(95, '-') << "\n";

		for (uint32_t i = 0; i < shm->num_rx_queues; i++) {
			const auto& stats = shm->rx_stats[i];
			
			if (stats.creation_time_ns == 0)
				continue;

			std::cout << std::left << std::setw(8) << stats.queue_id
				  << std::setw(8) << stats.lcore_id
				  << std::right << std::setw(15) << stats.rx_packets
				  << std::setw(15) << format_bytes(stats.rx_bytes)
				  << std::setw(15) << stats.enqueued_packets
				  << std::setw(12) << stats.dropped_packets
				  << std::setw(12) << stats.ring_full_events
				  << "\n";
		}
		std::cout << "\n";
	}

	void print_filter_stats()
	{
		std::cout << "--- Filter Thread Statistics ---\n\n";
		
		std::cout << std::left << std::setw(8) << "Filter"
			  << std::setw(8) << "Lcore"
			  << std::right << std::setw(15) << "Processed"
			  << std::setw(15) << "Proc Bytes"
			  << std::setw(12) << "Matched"
			  << std::setw(12) << "No Match"
			  << std::setw(12) << "Swapped"
			  << std::setw(12) << "Dropped"
			  << std::setw(12) << "Ring Full"
			  << "\n";
		
		std::cout << std::string(115, '-') << "\n";

		for (uint32_t i = 0; i < shm->num_rx_queues; i++) {
			const auto& stats = shm->filter_stats[i];
			
			if (stats.creation_time_ns == 0)
				continue;

			std::cout << std::left << std::setw(8) << stats.filter_id
				  << std::setw(8) << stats.lcore_id
				  << std::right << std::setw(15) << stats.processed_packets
				  << std::setw(15) << format_bytes(stats.processed_bytes)
				  << std::setw(12) << stats.matched_flows
				  << std::setw(12) << stats.no_match_flows
				  << std::setw(12) << stats.swapped_packets
				  << std::setw(12) << stats.dropped_packets
				  << std::setw(12) << stats.ring_full_events
				  << "\n";
		}
		std::cout << "\n";
	}

	void print_tx_stats()
	{
		std::cout << "--- TX Thread Statistics ---\n\n";
		
		const auto& stats = shm->tx_stats;
		
		if (stats.creation_time_ns == 0)
			return;

		std::cout << "Lcore:     " << stats.lcore_id << "\n";
		std::cout << "Dequeued:  " << stats.dequeued_packets << "\n";
		std::cout << "TX Pkts:   " << stats.tx_packets << "\n";
		std::cout << "TX Bytes:  " << format_bytes(stats.tx_bytes) << "\n";
		std::cout << "Dropped:   " << stats.dropped_packets << "\n";
		std::cout << "\n";
	}

	void print_flow_stats()
	{
		std::cout << "--- Top 20 Active Flows ---\n\n";
		
		std::cout << std::left << std::setw(20) << "Source IP:Port"
			  << std::setw(20) << "Dest IP:Port"
			  << std::setw(10) << "Protocol"
			  << std::right << std::setw(15) << "Packets"
			  << std::setw(15) << "Bytes"
			  << "\n";
		
		std::cout << std::string(95, '-') << "\n";

		std::vector<const struct flow_stats*> active_flows;
		for (uint32_t i = 0; i < MAX_FLOWS && i < shm->num_flows; i++) {
			if (shm->flow_stats[i].active && shm->flow_stats[i].packets > 0)
				active_flows.push_back(&shm->flow_stats[i]);
		}

		std::sort(active_flows.begin(), active_flows.end(),
			  [](const struct flow_stats* a, const struct flow_stats* b) {
				  return a->packets > b->packets;
			  });

		int count = 0;
		for (const auto* flow : active_flows) {
			if (count++ >= 20)
				break;

			char src_buf[32], dst_buf[32];
			uint32_t src_ip = flow->key.src_ip;
			uint32_t dst_ip = flow->key.dst_ip;
			
			snprintf(src_buf, sizeof(src_buf), "%u.%u.%u.%u:%u",
				 (src_ip >> 24) & 0xFF, (src_ip >> 16) & 0xFF,
				 (src_ip >> 8) & 0xFF, src_ip & 0xFF,
				 flow->key.src_port);
			
			snprintf(dst_buf, sizeof(dst_buf), "%u.%u.%u.%u:%u",
				 (dst_ip >> 24) & 0xFF, (dst_ip >> 16) & 0xFF,
				 (dst_ip >> 8) & 0xFF, dst_ip & 0xFF,
				 flow->key.dst_port);

			const char* proto_str = "OTHER";
			if (flow->key.protocol == IPPROTO_TCP)
				proto_str = "TCP";
			else if (flow->key.protocol == IPPROTO_UDP)
				proto_str = "UDP";
			else if (flow->key.protocol == IPPROTO_ICMP)
				proto_str = "ICMP";

			std::cout << std::left << std::setw(20) << src_buf
				  << std::setw(20) << dst_buf
				  << std::setw(10) << proto_str
				  << std::right << std::setw(15) << flow->packets
				  << std::setw(15) << format_bytes(flow->bytes)
				  << "\n";
		}
		
		std::cout << "\nTotal active flows: " << active_flows.size() << "\n\n";
	}

	void print_ring_stats()
	{
		std::cout << "--- Ring Statistics ---\n\n";
		
		const auto& dpdk = shm->dpdk_stats;
		
		std::cout << std::left << std::setw(20) << "Ring Name"
			  << std::right << std::setw(12) << "Capacity"
			  << std::setw(12) << "Used"
			  << std::setw(12) << "Free"
			  << std::setw(12) << "Usage %"
			  << "\n";
		
		std::cout << std::string(70, '-') << "\n";

		for (uint32_t i = 0; i < shm->num_rx_queues; i++) {
			const auto& rs = dpdk.input_rings[i];
			if (rs.capacity == 0)
				continue;
			
			double usage = (rs.used * 100.0) / rs.capacity;
			
			std::cout << std::left << std::setw(20) << rs.name
				  << std::right << std::setw(12) << rs.capacity
				  << std::setw(12) << rs.used
				  << std::setw(12) << rs.free
				  << std::setw(11) << std::fixed << std::setprecision(1)
				  << usage << "%"
				  << "\n";
		}

		const auto& ors = dpdk.output_ring;
		if (ors.capacity > 0) {
			double usage = (ors.used * 100.0) / ors.capacity;
			
			std::cout << std::left << std::setw(20) << ors.name
				  << std::right << std::setw(12) << ors.capacity
				  << std::setw(12) << ors.used
				  << std::setw(12) << ors.free
				  << std::setw(11) << std::fixed << std::setprecision(1)
				  << usage << "%"
				  << "\n";
		}
		
		std::cout << "\n";
	}

	void print_dpdk_stats()
	{
		std::cout << "--- DPDK Resource Statistics ---\n\n";
		
		const auto& stats = shm->dpdk_stats;
		
		std::cout << "Mbuf Pool:\n";
		std::cout << "  Total:     " << stats.mbuf_total << "\n";
		std::cout << "  Allocated: " << stats.mbuf_allocated << "\n";
		std::cout << "  Free:      " << stats.mbuf_free << "\n";
		
		if (stats.mbuf_total > 0) {
			double usage = (stats.mbuf_allocated * 100.0) / stats.mbuf_total;
			std::cout << "  Usage:     " << std::fixed << std::setprecision(2)
				  << usage << "%\n";
		}
		
		std::cout << "\n";
	}

	void print_summary()
	{
		uint64_t total_rx = 0, total_tx = 0;
		uint64_t total_rx_bytes = 0, total_tx_bytes = 0;
		uint64_t total_drops = 0;

		for (uint32_t i = 0; i < shm->num_rx_queues; i++) {
			const auto& rx_stats = shm->rx_stats[i];
			const auto& filter_stats = shm->filter_stats[i];
			
			if (rx_stats.creation_time_ns > 0) {
				total_rx += rx_stats.rx_packets;
				total_rx_bytes += rx_stats.rx_bytes;
				total_drops += rx_stats.dropped_packets;
			}
			
			if (filter_stats.creation_time_ns > 0) {
				total_drops += filter_stats.dropped_packets;
			}
		}

		const auto& tx_stats = shm->tx_stats;
		if (tx_stats.creation_time_ns > 0) {
			total_tx = tx_stats.tx_packets;
			total_tx_bytes = tx_stats.tx_bytes;
			total_drops += tx_stats.dropped_packets;
		}

		std::cout << "--- Summary ---\n\n";
		std::cout << "RX Queues:        " << shm->num_rx_queues << "\n";
		std::cout << "Total RX Packets: " << total_rx << " (" 
			  << format_bytes(total_rx_bytes) << ")\n";
		std::cout << "Total TX Packets: " << total_tx << " (" 
			  << format_bytes(total_tx_bytes) << ")\n";
		std::cout << "Total Dropped:    " << total_drops << "\n";
		std::cout << "Active Flows:     " << shm->num_flows << "\n";
		std::cout << "\n";
	}

public:
	StatsReporter(bool continuous, int interval_ms) 
		: shm_fd(-1), shm(nullptr), 
		  continuous_mode(continuous), interval_ms(interval_ms)
	{
	}

	~StatsReporter()
	{
		close();
	}

	bool open()
	{
		size_t shm_size = sizeof(struct pkt_fwd_shm);
		
		shm_fd = shm_open(SHM_NAME, O_RDONLY, 0);
		if (shm_fd < 0) {
			std::cerr << "Failed to open shared memory: " 
				  << strerror(errno) << "\n";
			std::cerr << "Make sure the packet forwarder is running.\n";
			return false;
		}

		void* addr = mmap(NULL, shm_size, PROT_READ, MAP_SHARED, shm_fd, 0);
		if (addr == MAP_FAILED) {
			std::cerr << "Failed to map shared memory: " 
				  << strerror(errno) << "\n";
			::close(shm_fd);
			return false;
		}

		shm = static_cast<struct pkt_fwd_shm*>(addr);

		if (shm->magic != PKT_FWD_MAGIC) {
			std::cerr << "Invalid shared memory magic number\n";
			close();
			return false;
		}

		if (shm->version != PKT_FWD_VERSION) {
			std::cerr << "Shared memory version mismatch\n";
			close();
			return false;
		}

		return true;
	}

	void close()
	{
		if (shm) {
			size_t shm_size = sizeof(struct pkt_fwd_shm);
			munmap(shm, shm_size);
			shm = nullptr;
		}

		if (shm_fd >= 0) {
			::close(shm_fd);
			shm_fd = -1;
		}
	}

	void run()
	{
		do {
			if (continuous_mode) {
				std::cout << "\033[2J\033[1;1H";
			}

			print_header();
			print_summary();
			print_rx_stats();
			print_filter_stats();
			print_tx_stats();
			print_flow_stats();
			print_ring_stats();
			print_dpdk_stats();

			if (continuous_mode) {
				std::cout << "Press Ctrl+C to exit...\n";
				std::this_thread::sleep_for(
					std::chrono::milliseconds(interval_ms));
			}
		} while (continuous_mode && keep_running);
	}
};

void print_usage(const char* prog_name)
{
	std::cout << "Usage: " << prog_name << " [OPTIONS]\n\n";
	std::cout << "Options:\n";
	std::cout << "  -c             Continuous mode (refresh display)\n";
	std::cout << "  -i <interval>  Update interval in ms (default: 1000)\n";
	std::cout << "  -h             Show this help message\n";
	std::cout << "\n";
}

int main(int argc, char* argv[])
{
	bool continuous = false;
	int interval_ms = 1000;
	int opt;

	while ((opt = getopt(argc, argv, "ci:h")) != -1) {
		switch (opt) {
		case 'c':
			continuous = true;
			break;
		case 'i':
			interval_ms = atoi(optarg);
			if (interval_ms < 100) {
				std::cerr << "Interval too small, using 100ms\n";
				interval_ms = 100;
			}
			break;
		case 'h':
			print_usage(argv[0]);
			return 0;
		default:
			print_usage(argv[0]);
			return 1;
		}
	}

	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);

	StatsReporter reporter(continuous, interval_ms);
	
	if (!reporter.open()) {
		return 1;
	}

	reporter.run();

	return 0;
}

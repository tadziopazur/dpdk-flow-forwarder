# DPDK Multi-Threaded Packet Forwarder with Flow Tracking

High-performance packet forwarding application using DPDK 25.11 with multi-threaded pipeline architecture, hardware flow filtering, MAC address swapping, and comprehensive statistics reporting.

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        NIC RX (Port 0)                           │
│                    RSS: IP 4-tuple hashing                       │
│               rte_flow: Filter only IPv4 packets                 │
└────────┬───────────┬───────────┬──────────────┬──────────────────┘
         │           │           │              │
         │ RXQ0      │ RXQ1      │ RXQ2         │ RXQ3
         ▼           ▼           ▼              ▼
    ┌────────┐  ┌────────┐  ┌────────┐    ┌────────┐
    │RX Thd 0│  │RX Thd 1│  │RX Thd 2│ .. │RX Thd N│
    └────┬───┘  └────┬───┘  └────┬───┘    └────┬───┘
         │           │           │              │
         ▼           ▼           ▼              ▼
    ┌────────┐  ┌────────┐  ┌────────┐    ┌────────┐
    │ Ring 0 │  │ Ring 1 │  │ Ring 2 │ .. │ Ring N │  (SPSC, 8K)
    └────┬───┘  └────┬───┘  └────┬───┘    └────┬───┘
         │           │           │              │
         ▼           ▼           ▼              ▼
    ┌────────┐  ┌────────┐  ┌────────┐    ┌────────┐
    │Filter 0│  │Filter 1│  │Filter 2│ .. │Filter N│
    │ - Flow │  │ - Flow │  │ - Flow │    │ - Flow │
    │ - MAC  │  │ - MAC  │  │ - MAC  │    │ - MAC  │
    │ - Swap │  │ - Swap │  │ - Swap │    │ - Swap │
    └────┬───┘  └────┬───┘  └────┬───┘    └────┬───┘
         │           │           │              │
         └───────────┴───────────┴──────────────┘
                         │
                         ▼
                    ┌────────┐
                    │Out Ring│  (MPSC, 32K)
                    └────┬───┘
                         │
                         ▼
                    ┌────────┐
                    │TX Thd  │
                    └────┬───┘
                         │
                         ▼
              ┌──────────────────┐
              │  NIC TX (Port 1) │
              └──────────────────┘
```

### Thread Model

**Total Threads**: `2N + 1` (where N = number of RX queues)

1. **RX Threads** (N threads, one per RX queue)
   - Receive packets from NIC using `rte_eth_rx_burst()`
   - Enqueue to corresponding input ring (SPSC)
   - Track: RX packets/bytes, ring full events, drops

2. **Filter Threads** (N threads, one per input ring)
   - Dequeue packets from input ring
   - Extract 5-tuple flow key
   - Lookup/create flow entry in hash table
   - Match against MAC swap rules
   - Perform MAC address swap if matched
   - Enqueue to output ring (MPSC) when threshold met
   - Track: processed, matched, no-match, swapped, ring full, drops

3. **TX Thread** (1 thread)
   - Dequeue packets from output ring
   - Transmit to NIC using `rte_eth_tx_burst()`
   - Track: TX packets/bytes, drops

### Key Features

✅ **Hardware RSS**: Distribute packets across RX queues based on IP 4-tuple  
✅ **rte_flow IP Filter**: Drop non-IPv4 packets in hardware before RXQ  
✅ **Lock-free Rings**: SPSC (input) and MPSC (output) for zero-copy forwarding  
✅ **5-tuple Flow Tracking**: Per-flow statistics with atomic updates  
✅ **Rule-based MAC Swap**: Multiple static rules with wildcard matching  
✅ **Batched Processing**: Threshold-based batching in filter threads  
✅ **Shared Memory Stats**: External reporter tool for real-time monitoring  
✅ **Per-thread Statistics**: Separate counters for RX/filter/TX threads  

## Data Structures

### Flow Key (5-tuple)
```c
struct flow_key {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
};
```

### MAC Swap Rule
```c
struct mac_swap_rule {
    struct flow_key key;   // Match criteria
    struct flow_key mask;  // Wildcard mask (0 = match any)
    struct rte_ether_addr dst_mac;  // New destination MAC
    uint8_t active;
};
```

**Rule Matching Logic**:
- AND each field with mask
- Compare with rule key
- First matching rule is applied
- Action: `src_mac ← original_dst_mac`, `dst_mac ← rule.dst_mac`

### Statistics Tables

**RX Thread Stats**: `rx_packets`, `rx_bytes`, `enqueued`, `dropped`, `ring_full_events`

**Filter Thread Stats**: `processed`, `matched_flows`, `no_match_flows`, `swapped`, `dropped`, `flow_lookups`, `flow_hits`, `flow_misses`, `ring_full_events`

**TX Thread Stats**: `dequeued`, `tx_packets`, `tx_bytes`, `dropped`

**Flow Stats**: Per 5-tuple packet/byte counters with creation timestamp

**Ring Stats**: Real-time occupancy (capacity, used, free) for all rings

## Requirements

- Ubuntu 24.04 LTS
- DPDK 25.11 (or 24.11/26.03)
- Meson + Ninja build system
- GCC 11+ or Clang 14+
- DPDK-compatible NICs (Intel, Mellanox, etc.)
- Hugepages configured
- Sufficient CPU cores (at least `2N + 2` lcores recommended)

## Building

### Setup DPDK

```bash
# Install dependencies
sudo apt-get update
sudo apt-get install -y meson ninja-build pkg-config \
    libnuma-dev python3-pyelftools libpcap-dev

# Build DPDK (if not installed)
git clone https://github.com/DPDK/dpdk.git
cd dpdk
git checkout v25.11
meson setup build
cd build
ninja
sudo ninja install
sudo ldconfig
```

### Configure Hugepages

```bash
# 1GB hugepages (adjust based on --mbufs setting)
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages

# Persistent
echo "vm.nr_hugepages=1024" | sudo tee -a /etc/sysctl.conf
```

### Bind NICs to DPDK

```bash
# Install tools
sudo apt-get install dpdk-dev

# Check NICs
dpdk-devbind.py --status

# Bind to DPDK driver
sudo modprobe vfio-pci
sudo dpdk-devbind.py --bind=vfio-pci 0000:01:00.0 0000:01:00.1
```

### Build Application

```bash
cd pkt_fwd
meson setup build
cd build
ninja

# Binaries:
# - pkt_fwd          (main forwarder)
# - pkt_fwd_reporter (stats viewer)
```

## Usage

### Running the Forwarder

**Basic Usage** (4 RX queues, default settings):
```bash
sudo ./build/pkt_fwd -l 0-8 -a 0000:01:00.0 -a 0000:01:00.1
```

**Custom Configuration**:
```bash
# 8 RX queues, custom ring sizes, 2GB mbuf pool
sudo ./build/pkt_fwd -l 0-16 -a 0000:01:00.0 -a 0000:01:00.1 -- \
    --queues 8 \
    --input-ring 16384 \
    --output-ring 65536 \
    --mbufs 1000000

# 2 RX queues, minimal setup
sudo ./build/pkt_fwd -l 0-4 -a 0000:01:00.0 -a 0000:01:00.1 -- \
    --queues 2
```

**Application Arguments**:
- `--queues NUM` : Number of RX queues (2/4/8/16, default: 4)
- `--input-ring NUM` : Input ring size, power of 2 (default: 8192)
- `--output-ring NUM` : Output ring size, power of 2 (default: 32768)
- `--mbufs NUM` : Number of mbufs (default: ~500K for 1GB)

**Lcore Requirements**:
- Minimum: `2 * num_queues + 2` (e.g., 4 queues → 10 lcores)
- Recommended: Add 1-2 extra lcores for better performance

### Viewing Statistics

```bash
# One-time snapshot
./build/pkt_fwd_reporter

# Continuous monitoring (1 second refresh)
./build/pkt_fwd_reporter -c

# Fast refresh (250ms)
./build/pkt_fwd_reporter -c -i 250
```

### Sample Output

```
========================================
  DPDK Packet Forwarder Statistics
========================================

--- Summary ---

RX Queues:        4
Total RX Packets: 15234567 (14.53 GB)
Total TX Packets: 15234550 (14.53 GB)
Total Dropped:    17
Active Flows:     4521

--- RX Thread Statistics ---

Queue   Lcore      RX Packets        RX Bytes       Enqueued     Dropped  Ring Full
-----------------------------------------------------------------------------------------------
0       1            3825432      3.65 GB          3825427           5          0
1       2            3801245      3.62 GB          3801240           5          0
2       3            3780123      3.60 GB          3780120           3          0
3       4            3827767      3.65 GB          3827763           4          0

--- Filter Thread Statistics ---

Filter  Lcore      Processed    Proc Bytes     Matched   No Match    Swapped     Dropped  Ring Full
-----------------------------------------------------------------------------------------------------
0       5            3825427      3.65 GB       3825427          0    3825427           0          0
1       6            3801240      3.62 GB       3801240          0    3801240           0          0
2       7            3780120      3.60 GB       3780120          0    3780120           0          0
3       8            3827763      3.65 GB       3827763          0    3827763           0          0

--- TX Thread Statistics ---

Lcore:     9
Dequeued:  15234550
TX Pkts:   15234550
TX Bytes:  14.53 GB
Dropped:   0

--- Top 20 Active Flows ---

Source IP:Port      Dest IP:Port        Protocol       Packets          Bytes
-----------------------------------------------------------------------------------------------
10.0.1.5:443        10.0.2.10:52341     TCP            524288      512.00 MB
192.168.1.1:80      192.168.2.5:44521   TCP            312456      298.50 MB
...

--- Ring Statistics ---

Ring Name                Capacity        Used        Free     Usage %
----------------------------------------------------------------------
input_ring_0                 8192         156        8036        1.9%
input_ring_1                 8192         142        8050        1.7%
input_ring_2                 8192         168        8024        2.1%
input_ring_3                 8192         151        8041        1.8%
output_ring                 32768         324       32444        1.0%

--- DPDK Resource Statistics ---

Mbuf Pool:
  Total:     524287
  Allocated: 10240
  Free:      514047
  Usage:     1.95%
```

## Configuration

### MAC Swap Rules

Edit `pkt_fwd_main.c` in `init_swap_rules()`:

```c
static void
init_swap_rules(void)
{
    struct mac_swap_rule *rule;

    /* Rule 1: Match all TCP traffic */
    rule = &g_config.swap_rules[0];
    memset(rule, 0, sizeof(*rule));
    rule->active = 1;
    rule->key.protocol = IPPROTO_TCP;
    rule->mask.protocol = 0xFF;
    /* Wildcard IPs/ports (mask = 0 means match any) */
    rule->mask.src_ip = 0;
    rule->mask.dst_ip = 0;
    rule->mask.src_port = 0;
    rule->mask.dst_port = 0;
    /* Destination MAC */
    uint8_t mac1[] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    memcpy(&rule->dst_mac, mac1, 6);

    /* Rule 2: Match specific destination IP + UDP */
    rule = &g_config.swap_rules[1];
    memset(rule, 0, sizeof(*rule));
    rule->active = 1;
    rule->key.dst_ip = 0x0A000001;  // 10.0.0.1
    rule->mask.dst_ip = 0xFFFFFFFF; // Exact match
    rule->key.protocol = IPPROTO_UDP;
    rule->mask.protocol = 0xFF;
    rule->mask.src_ip = 0;          // Wildcard source
    rule->mask.src_port = 0;
    rule->mask.dst_port = 0;
    uint8_t mac2[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    memcpy(&rule->dst_mac, mac2, 6);

    /* Rule 3: Match subnet 192.168.1.0/24 */
    rule = &g_config.swap_rules[2];
    memset(rule, 0, sizeof(*rule));
    rule->active = 1;
    rule->key.src_ip = 0xC0A80100;      // 192.168.1.0
    rule->mask.src_ip = 0xFFFFFF00;     // /24 mask
    rule->mask.protocol = 0;            // Any protocol
    uint8_t mac3[] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE};
    memcpy(&rule->dst_mac, mac3, 6);

    g_config.num_swap_rules = 3;
}
```

**Rule Matching**:
- Rules are evaluated in order (0, 1, 2, ...)
- First matching rule is applied
- mask = 0xFFFFFFFF → exact match
- mask = 0x00000000 → wildcard (match any)
- mask = 0xFFFFFF00 → subnet match (/24)

### Tuning Parameters

**In `pkt_fwd.h`**:
```c
#define MAX_RX_QUEUES 16          // Max RX queues supported
#define MAX_FLOWS 1048576         // Max tracked flows (1M)
#define FILTER_THRESHOLD 16       // Batch size for filter->output ring
```

**In `pkt_fwd_main.c`**:
```c
#define RX_RING_SIZE 1024         // NIC RX queue depth
#define TX_RING_SIZE 1024         // NIC TX queue depth
#define MBUF_CACHE_SIZE 250       // Per-lcore mbuf cache
```

## Performance Optimization

### RSS Configuration
- Uses IP 4-tuple (src IP, dst IP, src port, dst port)
- DPDK default hash key
- Customize in `configure_rss()` if needed

### Ring Sizing
- **Input rings** (SPSC): 8K default, increase if RX threads see ring_full_events
- **Output ring** (MPSC): 32K default, handles N filter threads → 1 TX thread
- All ring sizes must be power of 2

### Batching
- `BURST_SIZE = 32`: Packets per RX/TX burst
- `FILTER_THRESHOLD = 16`: Filter threads push when ≥16 packets accumulated
- Adjust based on packet size and latency requirements

### Memory
- Default: ~500K mbufs (1GB pool)
- Increase `--mbufs` for high packet rate or larger queues
- Monitor mbuf usage in reporter

### Multi-core
- Pin threads to separate physical cores for best performance
- Avoid SMT siblings for data-plane threads
- Example: Use `--lcores='(0-8)@(0,2,4,6,8,10,12,14,16)'` for NUMA-aware pinning

## Debugging

### Enable Debug Logging
```bash
sudo ./build/pkt_fwd -l 0-8 -a 0000:01:00.0 -a 0000:01:00.1 \
    --log-level=pkt.fwd:debug
```

### Check Shared Memory
```bash
ls -lh /dev/shm/pkt_fwd_stats
```

### Verify rte_flow Rules
Add to `install_ip_filter()`:
```c
rte_flow_dump(port, flow, stdout, NULL);
```

### Monitor Ring Occupancy
Watch for high usage% in reporter - indicates bottleneck

### Check Drop Counters
- `rx_stats.dropped` → Input ring full (increase `--input-ring`)
- `filter_stats.dropped` → Output ring full (increase `--output-ring`)
- `tx_stats.dropped` → NIC TX queue full (check link speed)
- `filter_stats.no_match` → Packets with no matching MAC swap rule

## Troubleshooting

**Problem**: `Not enough lcores` error  
**Solution**: Increase `-l` parameter, need at least `2N + 2` lcores

**Problem**: High `ring_full_events` in RX stats  
**Solution**: Increase `--input-ring` size or optimize filter threads

**Problem**: Many `no_match_flows` in filter stats  
**Solution**: Add more MAC swap rules to cover your traffic

**Problem**: Low throughput  
**Solution**: 
- Increase number of RX queues (`--queues`)
- Check NIC supports RSS on your traffic type
- Verify rte_flow rule is installed (`rte_flow_dump()`)
- Monitor ring occupancy (should be <50%)

**Problem**: Mbuf pool exhausted  
**Solution**: Increase `--mbufs` parameter

## Known Limitations

1. **IPv4 Only**: Non-IPv4 packets dropped by rte_flow
2. **Static MAC Swap Rules**: Configured at startup, no dynamic updates
3. **Fixed Flow Table**: MAX_FLOWS compiled in (1M default)
4. **No Flow Aging**: Flows persist until application restart

## Future Enhancements

- [ ] Dynamic rule management (add/delete via control interface)
- [ ] IPv6 support
- [ ] Flow aging/expiration with LRU eviction
- [ ] Hardware flow offload using rte_flow actions
- [ ] VLAN tag handling
- [ ] Packet reordering guarantees
- [ ] gRPC/REST API for stats and control
- [ ] Per-rule statistics
- [ ] Prometheus metrics export

## Performance Expectations

**Theoretical Maximum** (depends on NIC, CPU, packet size):
- **Small packets** (64B): ~10-15 Mpps per core
- **Large packets** (1500B): ~5-8 Gbps per core
- **Scaling**: Near-linear with number of RX queues (up to NIC limit)

**Bottlenecks**:
- Filter thread: Hash lookup + rule matching
- TX thread: Single thread servicing output ring
- Ring occupancy: Monitor to identify pipeline congestion

## License

BSD-3-Clause (matching DPDK license)

## References

- [DPDK Documentation](https://doc.dpdk.org)
- [DPDK rte_flow Guide](https://doc.dpdk.org/guides/prog_guide/rte_flow.html)
- [RSS Configuration](https://doc.dpdk.org/guides/prog_guide/poll_mode_drv.html#rss)
- [Ring Library](https://doc.dpdk.org/guides/prog_guide/ring_lib.html)
- [L3 Forwarding Example](https://doc.dpdk.org/guides/sample_app_ug/l3_forward.html)

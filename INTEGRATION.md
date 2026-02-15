# MAC Cache v2 - Integration Guide

## Improvements Over v1

### 1. **O(1) Lookup in Filter Threads**
- Filter threads only do hash lookup (fast path)
- No rule matching in fast path
- Cache miss → queue to cache mgmt thread

### 2. **Pre-populated Static Entries**
- Static/denied entries added to cache at init
- No lazy creation for known destinations
- Immediate MAC_FOUND on first lookup
- **Wildcard rules handled dynamically**: Only exact-match rules pre-populated

### 3. **TTL Expiry Handling**
- Expired entries trigger re-ARP automatically
- Cache mgmt thread handles re-resolution
- No permanent MAC_BUSY state

### 4. **O(active) ARP Processing with Parallel Arrays**
- Freelist for pending ARP slots (O(1) alloc/free)
- **Parallel IP array**: `pending_arp_ips[i]` at same index as `pending_arps[i]`
- **Linear scanning**: No indirection, SIMD-friendly
- Scales to active ARPs, not max capacity

### 5. **Efficient Cache Entry Management**
- Simple linear search for free entries (rarely removed)
- Swap-with-last when removing entries
- No complex freelist needed (entries are long-lived)

## Architecture

```
┌──────────────────────────────────────────────────┐
│            Filter Thread (Fast Path)             │
│  mac_cache_lookup() → O(1) hash only             │
│  ├─ Hit (STATIC/RESOLVED) → MAC_FOUND            │
│  ├─ Hit (DENIED) → MAC_DENIED                    │
│  ├─ Hit (PENDING) → MAC_BUSY                     │
│  └─ Miss → queue to miss_queue → MAC_BUSY        │
└────────────────────┬─────────────────────────────┘
                     │
                     ▼
              ┌─────────────┐
              │ Miss Queue  │ (MP/SC)
              └──────┬──────┘
                     │
                     ▼
┌──────────────────────────────────────────────────┐
│         Cache Management Thread                  │
│  - Dequeue miss requests                         │
│  - Do O(n) rule matching                         │
│  - Create cache entries:                         │
│    * STATIC → add with MAC                       │
│    * DENIED → add as denied                      │
│    * DYNAMIC → add as PENDING, queue ARP         │
│  - Gateway fallback for off-subnet               │
│  - Handle TTL expiry → re-queue ARP              │
└────────────────────┬─────────────────────────────┘
                     │
                     ▼
              ┌─────────────┐
              │  ARP Queue  │ (SP/SC)
              └──────┬──────┘
                     │
                     ▼
┌──────────────────────────────────────────────────┐
│            ARP Resolver Thread                   │
│  - Freelist allocation for pending slots        │
│  - Compact IP vector (only active entries)       │
│  - O(active) retry scanning                      │
│  - Process replies → update cache                │
│  - On timeout → mark DENIED                      │
└──────────────────────────────────────────────────┘
```

## Thread Summary

**3 Threads Total:**

1. **Filter Threads** (N, existing)
   - Call `mac_cache_lookup()` - O(1) hash only
   - Never block

2. **Cache Management Thread** (+1 new)
   - Process cache misses
   - Rule matching O(n)
   - TTL management
   - Queue ARP requests

3. **ARP Resolver Thread** (+1 new)
   - Send/receive ARP
   - Freelist management
   - O(active) scanning

## Data Structures

### Cache Entry Management

Cache entries use simple linear search (not freelist):
- **Why**: Entries are long-lived (static/resolved stay in cache)
- **Removal**: Rare (only via explicit purge API)
- **Performance**: O(n) search amortized over entry lifetime (~seconds to minutes)

### Pending ARP with Parallel Arrays

**Old design (v1)**: Index indirection
```c
pending_arp_active[i] → idx → pending_arps[idx]
// Two memory accesses per lookup
```

**New design (v2)**: Parallel arrays
```c
pending_arp_ips[i]    // IP at index i
pending_arps[i]       // Full data at same index
// Single memory access, linear scan, SIMD-friendly
```

**Benefits**:
- Better cache locality (IPs packed together)
- SIMD vectorization possible
- Simple swap-with-last for removal

**Freelist**:
```c
freelist_head → idx → pending_arps[idx].next_free → ...
```

**Operations**:
- Allocate: Pop from freelist, add at `ips[count]` and `arps[count]`, increment count
- Remove: Return to freelist, swap `[i]` with `[count-1]`, decrement count
- Scan: Linear over `ips[0..count-1]` (max 16KB for 4K active)

## Integration Steps

### 1. Add to pkt_fwd.h

```c
#include "mac_cache.h"

struct pkt_fwd_config {
    // ... existing ...
    struct mac_cache *mac_cache;
};
```

### 2. Update Filter Thread

In `pkt_fwd_filter.c`:

```c
// Replace rule lookup with:
struct rte_ether_addr dst_mac;
enum mac_lookup_result result;

result = mac_cache_lookup(config->mac_cache, 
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
```

### 3. Initialize in Main

```c
// In main(), after EAL init:

g_config.mac_cache = rte_zmalloc("mac_cache", 
                                  sizeof(struct mac_cache), 0);
if (!g_config.mac_cache)
    rte_exit(EXIT_FAILURE, "Cannot allocate MAC cache\n");

if (mac_cache_init(g_config.mac_cache, "mac_config.json") < 0)
    rte_exit(EXIT_FAILURE, "Cannot initialize MAC cache\n");
```

### 4. Setup ARP RX Queue

```c
// In port_init(), add +1 queue for ARP:

uint16_t total_rx_queues = num_rx_queues + 1;  // +1 for ARP
uint16_t arp_queue_id = num_rx_queues;

ret = rte_eth_dev_configure(port, total_rx_queues, 1, &port_conf);

// Setup data queues (0..num_rx_queues-1)
for (q = 0; q < num_rx_queues; q++) {
    // ... existing ...
}

// Setup ARP queue
ret = rte_eth_rx_queue_setup(port, arp_queue_id, RX_RING_SIZE,
                              rte_eth_dev_socket_id(port), NULL, mbuf_pool);

// After port start:
setup_arp_rx_queue(port, arp_queue_id);
```

### 5. Launch Cache Management Thread

```c
// After launching filter threads:

static struct cache_mgmt_ctx cache_mgmt_ctx;

if (next_lcore == RTE_MAX_LCORE)
    rte_exit(EXIT_FAILURE, "Not enough lcores\n");

cache_mgmt_ctx.cache = g_config.mac_cache;
cache_mgmt_ctx.lcore_id = next_lcore;
cache_mgmt_ctx.force_quit = &g_config.force_quit;

rte_eal_remote_launch(cache_mgmt_main, &cache_mgmt_ctx, next_lcore);
next_lcore = rte_get_next_lcore(next_lcore, 1, 0);
```

### 6. Launch ARP Resolver Thread

```c
static struct arp_resolver_ctx arp_ctx;

if (next_lcore == RTE_MAX_LCORE)
    rte_exit(EXIT_FAILURE, "Not enough lcores\n");

arp_ctx.cache = g_config.mac_cache;
arp_ctx.port_id = g_config.port_rx;
arp_ctx.arp_rx_queue = g_config.num_rx_queues;
arp_ctx.lcore_id = next_lcore;
arp_ctx.force_quit = &g_config.force_quit;

rte_eal_remote_launch(arp_resolver_main, &arp_ctx, next_lcore);
```

### 7. Update Build

```python
# meson.build

pkt_fwd_sources = [
    # ... existing ...
    'mac_cache.c',
    'cache_mgmt.c',
    'arp_resolver.c',
]
```

### 8. Cleanup

```c
if (g_config.mac_cache) {
    mac_cache_cleanup(g_config.mac_cache);
    rte_free(g_config.mac_cache);
}
```

## Lcore Requirements

**Before MAC cache**: `2N + 1` lcores  
**With MAC cache**: `2N + 3` lcores

- N RX threads
- N Filter threads
- 1 TX thread
- **+1 Cache mgmt thread**
- **+1 ARP resolver thread**

Example: 4 RX queues → need 11 lcores minimum

## Performance Characteristics

### Filter Thread (Fast Path)
- **Cache hit**: ~10-20ns (hash lookup)
- **Cache miss**: ~100ns (hash lookup + queue enqueue)
- **No blocking**: Always O(1)

### Cache Management Thread
- **Rule matching**: O(num_rules) per miss
- **Typical**: <1μs for 100 rules
- **Runs async**: Doesn't block filter threads

### ARP Resolver
- **Reply processing**: O(active_arps)
- **Retry scanning**: O(active_arps), max ~10μs for 1K active
- **Freelist allocation**: O(1)

## Statistics

Access via `cache->` fields:

- `lookups` - Total lookups
- `hits` - Cache hits (MAC_FOUND)
- `misses` - Cache misses (new entries)
- `denials` - Denied lookups
- `expired` - TTL-expired lookups
- `arp_requests_sent` - ARP packets sent
- `arp_replies_received` - ARP replies processed
- `arp_failures` - ARP timeouts

## Configuration (mac_config.json)

```json
{
  "network": {
    "local_ip": "10.0.1.100",
    "netmask": "255.255.255.0",
    "gateway_ip": "10.0.1.1",
    "gateway_mac": "aa:bb:cc:dd:ee:ff",
    "local_mac": "00:11:22:33:44:55"
  },

  "limits": {
    "max_dynamic": 5000
  },

  "static": {
    "10.0.1.5:80": "11:22:33:44:55:66",
    "10.0.1.10:22": "aa:bb:cc:dd:ee:00"
  },

  "denied": {
    "10.0.99.0/24:*": "deny"
  },

  "dynamic": {
    "*:*": "arp"
  }
}
```

### Rule Priority

1. Exact matches from `static` (pre-populated)
2. Exact matches from `denied` (pre-populated)
3. First-match-wins from all sections for dynamic lookups
4. Gateway fallback for off-subnet
5. ARP for on-subnet with no match

## Troubleshooting

**High `misses` count**:
- Normal on startup (cache warming)
- Check if static entries cover common destinations

**High `expired` count**:
- Dynamic entries re-resolving (normal)
- Consider making frequently-used destinations static

**High `arp_failures` count**:
- Network issues (ARP not reaching destination)
- Incorrect subnet configuration
- Firewall blocking ARP

**Cache full warnings**:
- Increase `max_dynamic` in config
- Add more static entries for known destinations

## Example Usage

```bash
# Build
meson setup build
ninja -C build

# Run (need 2N+3 lcores)
sudo ./build/pkt_fwd -l 0-10 -a 0000:01:00.0 -a 0000:01:00.1 -- \
    --queues 4

# Expected lcore assignment:
# 0: main
# 1-4: RX threads (queues 0-3)
# 5-8: Filter threads
# 9: TX thread
# 10: Cache mgmt thread
# 11: ARP resolver thread  ← NEED ONE MORE!

# Correct usage:
sudo ./build/pkt_fwd -l 0-11 -a 0000:01:00.0 -a 0000:01:00.1 -- \
    --queues 4
```

## API Summary

```c
/* O(1) lookup - filter thread fast path */
enum mac_lookup_result mac_cache_lookup(
    struct mac_cache *cache,
    uint32_t dst_ip,
    uint16_t dst_port,
    struct rte_ether_addr *mac_out);

/* Purge entry */
int mac_cache_remove(
    struct mac_cache *cache,
    uint32_t dst_ip,
    uint16_t dst_port);

/* Thread main functions */
int cache_mgmt_main(void *arg);
int arp_resolver_main(void *arg);
```

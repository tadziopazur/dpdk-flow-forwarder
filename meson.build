project('pkt_fwd', 'c', 'cpp',
    version: '2.0.0',
    default_options: [
        'buildtype=release',
        'c_std=gnu11',
        'cpp_std=c++14',
        'warning_level=2'
    ]
)

# Find DPDK dependency
dpdk = dependency('libdpdk', required: true)

# Common includes
inc = include_directories('.')

# Core packet forwarder application (C)
pkt_fwd_sources = [
    'pkt_fwd_main.c',
    'pkt_fwd_stats.c',
    'pkt_fwd_rx.c',
    'pkt_fwd_filter.c',
    'pkt_fwd_tx.c',
    'mac_cache.c',
    'cache_mgmt.c',
    'arp_resolver.c',
]

pkt_fwd = executable('pkt_fwd',
    pkt_fwd_sources,
    dependencies: dpdk,
    include_directories: inc,
    install: true
)

# Statistics reporter tool (C++)
pkt_fwd_reporter = executable('pkt_fwd_reporter',
    'pkt_fwd_reporter.cpp',
    include_directories: inc,
    install: true,
    link_args: ['-lrt']
)

# Summary
summary({
    'C Compiler': meson.get_compiler('c').get_id(),
    'C++ Compiler': meson.get_compiler('cpp').get_id(),
    'DPDK Version': dpdk.version(),
}, section: 'Build Configuration')

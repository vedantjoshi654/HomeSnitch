/* Shared constants and fixed-width structs for HomeSnitch's TC datapath.
 * Layouts are shared between BPF C and Go (via bpf2go); keep fields naturally
 * aligned and avoid bitfields.
 */
#ifndef HOMESNITCH_COMMON_H
#define HOMESNITCH_COMMON_H

/* Policy bitmask flags stored in policy_map. */
#define FLAG_DROP_ALL       (1U << 0) /* Full internet + LAN quarantine */
#define FLAG_DROP_WAN       (1U << 1) /* Local-Only / Camera Lockdown (RFC1918 allowed) */
#define FLAG_LOG_LATERAL    (1U << 2) /* Emit ringbuf events on LAN-to-LAN SYN probes */
#define FLAG_FLAG_EXT_DNS   (1U << 3) /* Emit ringbuf alert if device sends port 53 to non-host IP */
#define FLAG_EXTERNAL_MARK  (1U << 4) /* (reserved userspace marker; not enforced in kernel) */

/* Ring buffer event types. */
#define EVT_LATERAL_PROBE   1
#define EVT_EXTERNAL_DNS    2
#define EVT_BLOCKED_WAN     3

/* config_map indices. */
#define CFG_HOST_IP         0
#define CFG_LAN_BASE        1
#define CFG_LAN_MASK        2
#define CFG_HTTP_PORT       3 /* host byte order */

/* stats_map per-CPU counter indices. */
#define STAT_PACKETS_TOTAL      0
#define STAT_BYTES_TOTAL        1
#define STAT_DROPPED_QUARANTINE 2
#define STAT_DROPPED_WAN        3
#define STAT_LATERAL_EVENTS     4
#define STAT_EXT_DNS_EVENTS     5
#define STAT_RINGBUF_DROPS      6
#define STAT_MAX                8

struct flow_key {
    __u32 src_ip;   /* Network byte order */
    __u32 dst_ip;   /* Network byte order */
    __u16 dst_port; /* Host byte order */
    __u8  proto;    /* IPPROTO_TCP (6) or IPPROTO_UDP (17) */
    __u8  dir;      /* 0 = ingress, 1 = egress */
};

struct flow_stats {
    __u64 packets;
    __u64 bytes;
    __u64 last_seen_ns;
};

struct device_policy {
    __u32 flags;
    __u32 reserved;
};

struct ring_event {
    __u64 ts_ns;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 dst_port;
    __u8  proto;
    __u8  event_type;
};

#endif /* HOMESNITCH_COMMON_H */

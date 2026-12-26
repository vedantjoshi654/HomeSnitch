// SPDX-License-Identifier: GPL-2.0
// HomeSnitch eBPF TC classifier: per-flow counters, per-device policy
// enforcement, and a ring buffer of security events.
//
// Safety notes:
//  - Non-IPv4 frames (ARP, IPv6, VLAN control) always pass with TC_ACT_OK.
//  - Traffic to/from the HomeSnitch host itself is never dropped or flagged.
//  - DHCP is never dropped by FLAG_DROP_ALL.
//  - Every packet access is bounds-checked against skb->data_end.
// vmlinux.h already declares an unrelated kfunc struct flow_stats; rename the
// kernel tag while parsing the generated header so our userspace-visible
// UAPI struct in common.h keeps the layout required by the specification.
#define flow_stats __vmlinux_flow_stats
#include "vmlinux.h"
#undef flow_stats
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "headers/common.h"

#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif
#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif
#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_stats);
} traffic_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct device_policy);
} policy_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} doh_ip_map SEC(".maps");

static __always_inline void bump_stat(__u32 idx, __u64 delta) {
    __u64 *val = bpf_map_lookup_elem(&stats_map, &idx);
    if (val)
        *val += delta;
}

static __always_inline int is_private_ipv4(__u32 ip_be) {
    __u32 ip = bpf_ntohl(ip_be);
    if ((ip & 0xFF000000U) == 0x0A000000U) return 1; /* 10.0.0.0/8 */
    if ((ip & 0xFFF00000U) == 0xAC100000U) return 1; /* 172.16.0.0/12 */
    if ((ip & 0xFFFF0000U) == 0xC0A80000U) return 1; /* 192.168.0.0/16 */
    if ((ip & 0xFFFF0000U) == 0xA9FE0000U) return 1; /* 169.254.0.0/16 */
    if ((ip & 0xF0000000U) == 0xE0000000U) return 1; /* 224.0.0.0/4 multicast */
    if (ip == 0xFFFFFFFFU) return 1;                 /* limited broadcast */
    return 0;
}

static __always_inline int is_non_unicast_ipv4(__u32 ip_be) {
    __u32 ip = bpf_ntohl(ip_be);
    if ((ip & 0xF0000000U) == 0xE0000000U) return 1; /* multicast */
    if (ip == 0xFFFFFFFFU) return 1;                 /* broadcast */
    if (ip == 0U) return 1;
    return 0;
}

static __always_inline void emit_event(__u8 event_type, __u32 src_ip, __u32 dst_ip,
                                       __u16 dst_port, __u8 proto) {
    struct ring_event *ev;
    ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        bump_stat(STAT_RINGBUF_DROPS, 1);
        return;
    }
    ev->ts_ns = bpf_ktime_get_ns();
    ev->src_ip = src_ip;
    ev->dst_ip = dst_ip;
    ev->dst_port = dst_port;
    ev->proto = proto;
    ev->event_type = event_type;
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline int process_packet(struct __sk_buff *skb, __u8 dir) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_OK;
    if (iph->ihl < 5)
        return TC_ACT_OK;

    __u32 ihl = (__u32)iph->ihl * 4U;
    if (ihl > 60U)
        return TC_ACT_OK;
    void *l4 = (void *)((char *)iph + ihl);
    if (l4 > data_end)
        return TC_ACT_OK;

    __u8 proto = iph->protocol;
    __u32 src_ip = iph->saddr;
    __u32 dst_ip = iph->daddr;
    __u16 sport = 0;
    __u16 dport = 0;
    __u8 tcp_syn_only = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_OK;
        sport = bpf_ntohs(tcp->source);
        dport = bpf_ntohs(tcp->dest);
        tcp_syn_only = (tcp->syn && !tcp->ack) ? 1 : 0;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return TC_ACT_OK;
        sport = bpf_ntohs(udp->source);
        dport = bpf_ntohs(udp->dest);
    } else {
        /* ICMP and other protocols are counted but never policy-dropped. */
        sport = 0;
        dport = 0;
    }

    /* Identify which endpoint is the LAN device. dst_port is always stored as
     * the remote service port: the destination port when the LAN device is the
     * sender, the source port when the LAN device is the receiver. If no LAN
     * subnet is configured, fall back to the TC hook direction (egress = host
     * sending out; ingress = host receiving). */
    __u32 base_cfg = CFG_LAN_BASE, mask_cfg = CFG_LAN_MASK;
    __u32 *lan_base = bpf_map_lookup_elem(&config_map, &base_cfg);
    __u32 *lan_mask = bpf_map_lookup_elem(&config_map, &mask_cfg);
    __u32 mask = (lan_base && lan_mask) ? *lan_mask : 0;
    int src_local = 0;
    if (mask != 0) {
        /* base/mask are stored in native u32 form, matching the raw network
         * order bytes of the IP header fields. */
        if ((src_ip & mask) == (*lan_base & mask))
            src_local = 1;
        else if ((dst_ip & mask) != (*lan_base & mask))
            src_local = (dir == 1); /* neither endpoint on LAN */
    } else {
        src_local = (dir == 1);
    }
    __u16 remote_port = (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
                            ? (src_local ? dport : sport)
                            : 0;

    /* Per-flow counters. */
    struct flow_key key = {};
    key.src_ip = src_ip;
    key.dst_ip = dst_ip;
    key.dst_port = remote_port;
    key.proto = proto;
    key.dir = dir;

    __u64 now = bpf_ktime_get_ns();
    __u32 pkt_len = skb->len;
    bump_stat(STAT_PACKETS_TOTAL, 1);
    bump_stat(STAT_BYTES_TOTAL, pkt_len);
    struct flow_stats *st = bpf_map_lookup_elem(&traffic_map, &key);
    if (st) {
        __sync_fetch_and_add(&st->packets, 1);
        __sync_fetch_and_add(&st->bytes, pkt_len);
        st->last_seen_ns = now;
    } else {
        struct flow_stats init = {};
        init.packets = 1;
        init.bytes = pkt_len;
        init.last_seen_ns = now;
        bpf_map_update_elem(&traffic_map, &key, &init, BPF_NOEXIST);
    }

    __u32 cfg0 = CFG_HOST_IP;
    __u32 *host_ip = bpf_map_lookup_elem(&config_map, &cfg0);
    __u32 host = host_ip ? *host_ip : 0U;

    /* Host self-protection: management/DNS traffic to or from HomeSnitch is
     * never dropped or flagged by device policy. */
    if (host != 0U && (src_ip == host || dst_ip == host))
        return TC_ACT_OK;

    /* Only TCP/UDP flows carry a meaningful policy action. */
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
        return TC_ACT_OK;

    /* DHCP is essential for the LAN and is never blocked by FLAG_DROP_ALL. */
    int is_dhcp = (proto == IPPROTO_UDP) &&
                  (sport == 67 || sport == 68 || dport == 67 || dport == 68);

    struct device_policy *pol_src = bpf_map_lookup_elem(&policy_map, &src_ip);
    struct device_policy *pol_dst = bpf_map_lookup_elem(&policy_map, &dst_ip);
    __u32 src_flags = pol_src ? pol_src->flags : 0U;
    __u32 dst_flags = pol_dst ? pol_dst->flags : 0U;

    if (((src_flags | dst_flags) & FLAG_DROP_ALL) && !is_dhcp) {
        bump_stat(STAT_DROPPED_QUARANTINE, 1);
        return TC_ACT_SHOT;
    }

    if ((src_flags & FLAG_DROP_WAN) && !is_private_ipv4(dst_ip)) {
        bump_stat(STAT_DROPPED_WAN, 1);
        emit_event(EVT_BLOCKED_WAN, src_ip, dst_ip, dport, proto);
        return TC_ACT_SHOT;
    }
    if ((dst_flags & FLAG_DROP_WAN) && !is_private_ipv4(src_ip)) {
        bump_stat(STAT_DROPPED_WAN, 1);
        emit_event(EVT_BLOCKED_WAN, dst_ip, src_ip, sport, proto);
        return TC_ACT_SHOT;
    }

    if (src_flags & FLAG_FLAG_EXT_DNS) {
        if (dport == 53 || dport == 853) {
            bump_stat(STAT_EXT_DNS_EVENTS, 1);
            emit_event(EVT_EXTERNAL_DNS, src_ip, dst_ip, dport, proto);
        } else if (dport == 443 && bpf_map_lookup_elem(&doh_ip_map, &dst_ip)) {
            bump_stat(STAT_EXT_DNS_EVENTS, 1);
            emit_event(EVT_EXTERNAL_DNS, src_ip, dst_ip, dport, proto);
        }
    }

    if (src_flags & FLAG_LOG_LATERAL) {
        int is_probe = (proto == IPPROTO_TCP && tcp_syn_only) ||
                       (proto == IPPROTO_UDP && !is_dhcp && dport != 5353 && dport != 1900 && dport != 53);
        if (is_probe && src_ip != dst_ip && is_private_ipv4(dst_ip) &&
            !is_non_unicast_ipv4(dst_ip) && !is_non_unicast_ipv4(src_ip)) {
            bump_stat(STAT_LATERAL_EVENTS, 1);
            emit_event(EVT_LATERAL_PROBE, src_ip, dst_ip, dport, proto);
        }
    }

    return TC_ACT_OK;
}

SEC("tc")
int tc_ingress(struct __sk_buff *skb) {
    return process_packet(skb, 0);
}

SEC("tc")
int tc_egress(struct __sk_buff *skb) {
    return process_packet(skb, 1);
}

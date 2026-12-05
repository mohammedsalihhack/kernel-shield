//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define KS_ETH_P_IP     0x0800
#define KS_IPPROTO_ICMP 1
#define KS_IPPROTO_TCP  6
#define KS_IPPROTO_UDP  17

#define MODE_OBSERVE 0
#define MODE_ALERT   1
#define MODE_ENFORCE 2

#define XDP_ACT_OBSERVED 0
#define XDP_ACT_DROPPED  1

#define XDP_REASON_DENYLIST  1
#define XDP_REASON_RATELIMIT 2
#define XDP_REASON_PROTOCOL  3

#define ONE_SEC_NS 1000000000ULL

// 16 bytes, 0 padding
struct ks_xdp_config {
    __u32 mode;
    __u32 pps_limit;
    __u32 block_icmp;
    __u32 _pad;
};

// 16 bytes, 0 padding
struct ks_rate_state {
    __u64 window_start_ns;
    __u32 pkt_count;
    __u32 alerted_in_window;
};

// 32 bytes, 0 padding
struct ks_xdp_event {
    __u64 timestamp_ns;
    __u8  src_ip[4];
    __u8  dst_ip[4];
    __u16 src_port;
    __u16 dst_port;
    __u8  protocol;
    __u8  action;
    __u8  reason;
    __u8  _pad;
    __u32 pps_observed;
    __u32 _pad2;
};

// Per-CPU XDP counters (index 0: rx_total, 1: passed, 2: drop_denylist, 3: drop_ratelimit, 4: drop_protocol, 5: ringbuf_drops)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 6);
} ks_xdp_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct ks_xdp_config);
    __uint(max_entries, 1);
} ks_xdp_cfg SEC(".maps");

// IPv4 denylist (key = __u32 network byte order IPv4 address)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 4096);
} ks_xdp_blocked_ips SEC(".maps");

// Per-source-IP sliding 1-second packet rate tracker
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32);
    __type(value, struct ks_rate_state);
    __uint(max_entries, 16384);
} ks_xdp_rate_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} xdp_events SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&ks_xdp_stats, &idx);
    if (cnt) {
        (*cnt)++;
    }
}

static __always_inline void emit_xdp_event(
    __u64 now, __u32 saddr, __u32 daddr,
    __u16 sport, __u16 dport, __u8 proto,
    __u8 action, __u8 reason, __u32 pps)
{
    struct ks_xdp_event *e = bpf_ringbuf_reserve(&xdp_events, sizeof(*e), 0);
    if (!e) {
        inc_stat(5);
        return;
    }

    e->timestamp_ns = now;
    __builtin_memcpy(e->src_ip, &saddr, 4);
    __builtin_memcpy(e->dst_ip, &daddr, 4);
    e->src_port     = sport;
    e->dst_port     = dport;
    e->protocol     = proto;
    e->action       = action;
    e->reason       = reason;
    e->_pad         = 0;
    e->pps_observed = pps;
    e->_pad2        = 0;

    bpf_ringbuf_submit(e, 0);
}

SEC("xdp")
int ks_xdp_prog(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    inc_stat(0); // total rx

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        inc_stat(1);
        return XDP_PASS;
    }

    if (eth->h_proto != __builtin_bswap16(KS_ETH_P_IP)) {
        inc_stat(1);
        return XDP_PASS;
    }

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        inc_stat(1);
        return XDP_PASS;
    }

    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    if (ihl_bytes < sizeof(struct iphdr) || (void *)iph + ihl_bytes > data_end) {
        inc_stat(1);
        return XDP_PASS;
    }

    __u16 sport = 0, dport = 0;
    void *l4 = (void *)iph + ihl_bytes;
    if (iph->protocol == KS_IPPROTO_TCP) {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) <= data_end) {
            sport = __builtin_bswap16(tcph->source);
            dport = __builtin_bswap16(tcph->dest);
        }
    } else if (iph->protocol == KS_IPPROTO_UDP) {
        struct udphdr *udph = l4;
        if ((void *)(udph + 1) <= data_end) {
            sport = __builtin_bswap16(udph->source);
            dport = __builtin_bswap16(udph->dest);
        }
    }

    __u32 cfg_key = 0;
    struct ks_xdp_config *cfg = bpf_map_lookup_elem(&ks_xdp_cfg, &cfg_key);
    __u32 mode       = cfg ? cfg->mode : MODE_OBSERVE;
    __u32 pps_limit  = (cfg && cfg->pps_limit > 0) ? cfg->pps_limit : 25;
    __u32 block_icmp = cfg ? cfg->block_icmp : 0;

    __u32 saddr = iph->saddr;
    __u32 daddr = iph->daddr;
    __u64 now   = bpf_ktime_get_ns();

    // Update 1-second source IP packet rate window
    __u32 cur_pps = 1;
    bool should_alert_rate = false;
    bool should_alert_deny = false;

    struct ks_rate_state *rs = bpf_map_lookup_elem(&ks_xdp_rate_map, &saddr);
    if (!rs) {
        struct ks_rate_state init_rs = {
            .window_start_ns = now,
            .pkt_count = 1,
            .alerted_in_window = 0,
        };
        bpf_map_update_elem(&ks_xdp_rate_map, &saddr, &init_rs, BPF_ANY);
        should_alert_deny = true;
    } else {
        if (now - rs->window_start_ns >= ONE_SEC_NS) {
            rs->window_start_ns = now;
            rs->pkt_count = 1;
            rs->alerted_in_window = 0;
            cur_pps = 1;
            should_alert_deny = true;
        } else {
            rs->pkt_count++;
            cur_pps = rs->pkt_count;
            if (cur_pps > pps_limit && rs->alerted_in_window == 0) {
                rs->alerted_in_window = 1;
                should_alert_rate = true;
            }
        }
    }

    // Check 1: Explicit IP Denylist
    if (bpf_map_lookup_elem(&ks_xdp_blocked_ips, &saddr)) {
        if (mode == MODE_ENFORCE) {
            inc_stat(2);
            if (should_alert_deny) {
                emit_xdp_event(now, saddr, daddr, sport, dport, iph->protocol, XDP_ACT_DROPPED, XDP_REASON_DENYLIST, cur_pps);
            }
            return XDP_DROP;
        }
        if (should_alert_deny) {
            emit_xdp_event(now, saddr, daddr, sport, dport, iph->protocol, XDP_ACT_OBSERVED, XDP_REASON_DENYLIST, cur_pps);
        }
        inc_stat(1);
        return XDP_PASS;
    }

    // Check 2: Protocol Filter (optional ICMP block)
    if (block_icmp && iph->protocol == KS_IPPROTO_ICMP) {
        if (mode == MODE_ENFORCE) {
            inc_stat(4);
            if (should_alert_deny) {
                emit_xdp_event(now, saddr, daddr, sport, dport, iph->protocol, XDP_ACT_DROPPED, XDP_REASON_PROTOCOL, cur_pps);
            }
            return XDP_DROP;
        }
        if (should_alert_deny) {
            emit_xdp_event(now, saddr, daddr, sport, dport, iph->protocol, XDP_ACT_OBSERVED, XDP_REASON_PROTOCOL, cur_pps);
        }
        inc_stat(1);
        return XDP_PASS;
    }

    // Check 3: Per-Source-IP Rate Limiter (DDoS Flood Mitigation)
    if (cur_pps > pps_limit) {
        if (mode == MODE_ENFORCE) {
            inc_stat(3);
            if (should_alert_rate) {
                emit_xdp_event(now, saddr, daddr, sport, dport, iph->protocol, XDP_ACT_DROPPED, XDP_REASON_RATELIMIT, cur_pps);
            }
            return XDP_DROP;
        }
        if (should_alert_rate) {
            emit_xdp_event(now, saddr, daddr, sport, dport, iph->protocol, XDP_ACT_OBSERVED, XDP_REASON_RATELIMIT, cur_pps);
        }
    }

    inc_stat(1);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

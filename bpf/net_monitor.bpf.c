//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

#define KS_AF_INET  2
#define KS_AF_INET6 10

// Fixed-width C struct: 56 bytes total, 0 implicit padding
struct ks_net_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 uid;
    __u16 family;
    __u8  dport[2];
    __u8  dst_ip[16];
    __u8  comm[TASK_COMM_LEN];
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} net_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} net_dropped_events SEC(".maps");

static __always_inline void record_net_drop(void)
{
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&net_dropped_events, &key);
    if (cnt) {
        (*cnt)++;
    }
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
    const void *uservaddr = (const void *)ctx->args[1];
    __s32 addrlen = (__s32)ctx->args[2];

    if (!uservaddr || addrlen < 16) {
        return 0;
    }

    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uservaddr) < 0) {
        return 0;
    }

    if (family != KS_AF_INET && family != KS_AF_INET6) {
        return 0;
    }

    struct ks_net_event *e = bpf_ringbuf_reserve(&net_events, sizeof(*e), 0);
    if (!e) {
        record_net_drop();
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid          = (__u32)(pid_tgid >> 32);
    e->uid          = (__u32)uid_gid;
    e->family       = family;
    e->_pad         = 0;
    __builtin_memset(e->dst_ip, 0, sizeof(e->dst_ip));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (family == KS_AF_INET) {
        // sockaddr_in: family(2), sin_port(2), sin_addr(4)
        bpf_probe_read_user(&e->dport, 2, uservaddr + 2);
        bpf_probe_read_user(&e->dst_ip, 4, uservaddr + 4);
    } else {
        // sockaddr_in6: family(2), sin6_port(2), flowinfo(4), sin6_addr(16)
        if (addrlen < 28) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }
        bpf_probe_read_user(&e->dport, 2, uservaddr + 2);
        bpf_probe_read_user(&e->dst_ip, 16, uservaddr + 8);
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

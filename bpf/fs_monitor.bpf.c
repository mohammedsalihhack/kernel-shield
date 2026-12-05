//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

#define FS_PATH_LEN 128

#define FS_OP_OPEN_WRITE 1
#define FS_OP_UNLINK     2
#define FS_OP_RENAME     3

// Linux x86_64 openat write/modify flags: O_WRONLY(0x1) | O_RDWR(0x2) | O_CREAT(0x40) | O_TRUNC(0x200)
#define FS_WRITE_FLAGS 0x243

// Fixed-width C struct: 296 bytes total, 0 padding
struct ks_fs_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 uid;
    __u32 op_type;
    __u32 flags;
    __u8 comm[TASK_COMM_LEN];
    __u8 path[FS_PATH_LEN];
    __u8 new_path[FS_PATH_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} fs_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} fs_dropped_events SEC(".maps");

static __always_inline void record_fs_drop(void)
{
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&fs_dropped_events, &key);
    if (cnt) {
        (*cnt)++;
    }
}

static __always_inline void fill_common(struct ks_fs_event *e, __u32 op_type, __u32 flags)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid          = (__u32)(pid_tgid >> 32);
    e->uid          = (__u32)uid_gid;
    e->op_type      = op_type;
    e->flags        = flags;
    e->path[0]      = '\0';
    e->new_path[0]  = '\0';
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    __u32 flags = (__u32)ctx->args[2];
    if ((flags & FS_WRITE_FLAGS) == 0) {
        return 0;
    }

    struct ks_fs_event *e = bpf_ringbuf_reserve(&fs_events, sizeof(*e), 0);
    if (!e) {
        record_fs_drop();
        return 0;
    }

    fill_common(e, FS_OP_OPEN_WRITE, flags);
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const void *)ctx->args[1]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    struct ks_fs_event *e = bpf_ringbuf_reserve(&fs_events, sizeof(*e), 0);
    if (!e) {
        record_fs_drop();
        return 0;
    }

    fill_common(e, FS_OP_UNLINK, (__u32)ctx->args[2]);
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const void *)ctx->args[1]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx)
{
    struct ks_fs_event *e = bpf_ringbuf_reserve(&fs_events, sizeof(*e), 0);
    if (!e) {
        record_fs_drop();
        return 0;
    }

    fill_common(e, FS_OP_RENAME, (__u32)ctx->args[4]);
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const void *)ctx->args[1]);
    bpf_probe_read_user_str(&e->new_path, sizeof(e->new_path), (const void *)ctx->args[3]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_rename")
int handle_rename(struct trace_event_raw_sys_enter *ctx)
{
    struct ks_fs_event *e = bpf_ringbuf_reserve(&fs_events, sizeof(*e), 0);
    if (!e) {
        record_fs_drop();
        return 0;
    }

    fill_common(e, FS_OP_RENAME, 0);
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const void *)ctx->args[0]);
    bpf_probe_read_user_str(&e->new_path, sizeof(e->new_path), (const void *)ctx->args[1]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

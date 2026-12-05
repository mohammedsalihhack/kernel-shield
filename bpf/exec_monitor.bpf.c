//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

#define EXE_NAME_LEN 64

#define EVENT_EXEC 1
#define EVENT_FORK 2
#define EVENT_EXIT 3

// Fixed-width C struct: 128 bytes total, 0 padding
struct ks_proc_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 event_type;
    __s32 exit_code;
    __u8 comm[TASK_COMM_LEN];
    __u8 parent_comm[TASK_COMM_LEN];
    __u8 exe_name[EXE_NAME_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} dropped_events SEC(".maps");

static __always_inline void record_drop(void)
{
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&dropped_events, &key);
    if (cnt) {
        (*cnt)++;
    }
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(void *ctx)
{
    struct ks_proc_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        record_drop();
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid          = (__u32)(pid_tgid >> 32);
    e->ppid         = BPF_CORE_READ(task, real_parent, tgid);
    e->uid          = (__u32)uid_gid;
    e->gid          = (__u32)(uid_gid >> 32);
    e->event_type   = EVENT_EXEC;
    e->exit_code    = 0;

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    BPF_CORE_READ_STR_INTO(&e->parent_comm, task, real_parent, comm);

    e->exe_name[0] = '\0';
    const unsigned char *dname = BPF_CORE_READ(task, mm, exe_file, f_path.dentry, d_name.name);
    if (dname) {
        bpf_probe_read_kernel_str(&e->exe_name, sizeof(e->exe_name), dname);
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    struct ks_proc_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        record_drop();
        return 0;
    }

    __u64 uid_gid = bpf_get_current_uid_gid();

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid          = (__u32)ctx->child_pid;
    e->ppid         = (__u32)ctx->parent_pid;
    e->uid          = (__u32)uid_gid;
    e->gid          = (__u32)(uid_gid >> 32);
    e->event_type   = EVENT_FORK;
    e->exit_code    = 0;

    bpf_get_current_comm(&e->parent_comm, sizeof(e->parent_comm));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->exe_name[0] = '\0';

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 tid = (__u32)pid_tgid;

    // Only emit main process exit, skip worker thread exits
    if (pid != tid) {
        return 0;
    }

    struct ks_proc_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        record_drop();
        return 0;
    }

    __u64 uid_gid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid          = pid;
    e->ppid         = BPF_CORE_READ(task, real_parent, tgid);
    e->uid          = (__u32)uid_gid;
    e->gid          = (__u32)(uid_gid >> 32);
    e->event_type   = EVENT_EXIT;
    e->exit_code    = BPF_CORE_READ(task, exit_code) >> 8;

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    BPF_CORE_READ_STR_INTO(&e->parent_comm, task, real_parent, comm);
    e->exe_name[0] = '\0';

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

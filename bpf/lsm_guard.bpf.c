//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

#define KS_EPERM 1

#define MODE_OBSERVE 0
#define MODE_ALERT   1
#define MODE_ENFORCE 2

#define HOOK_FILE_OPEN  1
#define HOOK_BPRM_CHECK 2

#define ACTION_OBSERVED 0
#define ACTION_BLOCKED  1

// Linux x86_64 write/create/truncate flags
#define FS_WRITE_FLAGS 0x243

struct ks_inode_key {
    __u32 dev;
    __u32 _pad;
    __u64 ino;
};

struct ks_lsm_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 uid;
    __u32 hook_type;
    __u32 action;
    __u64 ino;
    __u8  comm[TASK_COMM_LEN];
    __u8  target[64];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} ks_lsm_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct ks_inode_key);
    __type(value, __u32);
    __uint(max_entries, 256);
} ks_protected_inodes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, char[TASK_COMM_LEN]);
    __type(value, __u32);
    __uint(max_entries, 256);
} ks_blocked_execs SEC(".maps");

// Dynamically quarantined PIDs blocked from opening any file for writing
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1024);
} ks_quarantined_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} lsm_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} lsm_dropped_events SEC(".maps");

static __always_inline __u32 get_lsm_mode(void)
{
    __u32 key = 0;
    __u32 *mode = bpf_map_lookup_elem(&ks_lsm_config, &key);
    if (!mode) {
        return MODE_OBSERVE;
    }
    return *mode;
}

static __always_inline void emit_lsm_event(__u32 hook_type, __u32 action, __u64 ino, const unsigned char *dname)
{
    struct ks_lsm_event *e = bpf_ringbuf_reserve(&lsm_events, sizeof(*e), 0);
    if (!e) {
        __u32 key = 0;
        __u64 *cnt = bpf_map_lookup_elem(&lsm_dropped_events, &key);
        if (cnt) {
            (*cnt)++;
        }
        return;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    e->timestamp_ns = bpf_ktime_get_ns();
    e->pid          = (__u32)(pid_tgid >> 32);
    e->uid          = (__u32)uid_gid;
    e->hook_type    = hook_type;
    e->action       = action;
    e->ino          = ino;
    e->target[0]    = '\0';
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (dname) {
        bpf_probe_read_kernel_str(&e->target, sizeof(e->target), dname);
    }

    bpf_ringbuf_submit(e, 0);
}

SEC("lsm/file_open")
int BPF_PROG(ks_file_open, struct file *file, int ret)
{
    if (ret != 0 || !file) {
        return ret;
    }

    unsigned int flags = BPF_CORE_READ(file, f_flags);
    if ((flags & FS_WRITE_FLAGS) == 0) {
        return 0;
    }

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry) {
        return 0;
    }

    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    __u64 target_ino = inode ? BPF_CORE_READ(inode, i_ino) : 0;
    const unsigned char *dname = BPF_CORE_READ(dentry, d_name.name);

    // 1. Check if current PID is under active kernel write quarantine
    __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (bpf_map_lookup_elem(&ks_quarantined_pids, &cur_pid)) {
        if (get_lsm_mode() == MODE_ENFORCE) {
            emit_lsm_event(HOOK_FILE_OPEN, ACTION_BLOCKED, target_ino, dname);
            return -KS_EPERM;
        }
        emit_lsm_event(HOOK_FILE_OPEN, ACTION_OBSERVED, target_ino, dname);
        return 0;
    }

    // 2. Check protected inode or protected parent directory inode
    struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
    struct inode *pinode = parent ? BPF_CORE_READ(parent, d_inode) : NULL;

    bool matched = false;
    if (inode) {
        struct ks_inode_key ikey = {
            .dev = BPF_CORE_READ(inode, i_sb, s_dev),
            ._pad = 0,
            .ino = target_ino,
        };
        if (bpf_map_lookup_elem(&ks_protected_inodes, &ikey)) {
            matched = true;
        }
    }

    if (!matched && pinode) {
        struct ks_inode_key pkey = {
            .dev = BPF_CORE_READ(pinode, i_sb, s_dev),
            ._pad = 0,
            .ino = BPF_CORE_READ(pinode, i_ino),
        };
        if (bpf_map_lookup_elem(&ks_protected_inodes, &pkey)) {
            matched = true;
        }
    }

    if (!matched) {
        return 0;
    }

    if (get_lsm_mode() == MODE_ENFORCE) {
        emit_lsm_event(HOOK_FILE_OPEN, ACTION_BLOCKED, target_ino, dname);
        return -KS_EPERM;
    }

    emit_lsm_event(HOOK_FILE_OPEN, ACTION_OBSERVED, target_ino, dname);
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(ks_bprm_check_security, struct linux_binprm *bprm, int ret)
{
    if (ret != 0 || !bprm) {
        return ret;
    }

    struct file *file = BPF_CORE_READ(bprm, file);
    if (!file) {
        return 0;
    }

    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry) {
        return 0;
    }

    const unsigned char *dname = BPF_CORE_READ(dentry, d_name.name);
    if (!dname) {
        return 0;
    }

    char name_key[TASK_COMM_LEN] = {};
    bpf_probe_read_kernel_str(&name_key, sizeof(name_key), dname);

    bool matched = false;
    if (bpf_map_lookup_elem(&ks_blocked_execs, &name_key)) {
        matched = true;
    }

    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    __u64 target_ino = inode ? BPF_CORE_READ(inode, i_ino) : 0;

    if (!matched) {
        struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
        struct inode *pinode = parent ? BPF_CORE_READ(parent, d_inode) : NULL;
        if (pinode) {
            struct ks_inode_key pkey = {
                .dev = BPF_CORE_READ(pinode, i_sb, s_dev),
                ._pad = 0,
                .ino = BPF_CORE_READ(pinode, i_ino),
            };
            if (bpf_map_lookup_elem(&ks_protected_inodes, &pkey)) {
                matched = true;
            }
        }
    }

    if (!matched) {
        return 0;
    }

    if (get_lsm_mode() == MODE_ENFORCE) {
        emit_lsm_event(HOOK_BPRM_CHECK, ACTION_BLOCKED, target_ino, dname);
        return -KS_EPERM;
    }

    emit_lsm_event(HOOK_BPRM_CHECK, ACTION_OBSERVED, target_ino, dname);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

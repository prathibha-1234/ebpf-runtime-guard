//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "monitor.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// child tgid -> parent tgid. Populated by sched_process_fork so short-lived
// processes still get a correct parent even if /proc is unavailable/unmapped.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u32);
} ppid_map SEC(".maps");

// /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
struct trace_event_raw_sys_enter_execve {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    const char *filename;
    const char *const *argv;
    const char *const *envp;
};

// /sys/kernel/debug/tracing/events/syscalls/sys_enter_connect/format
struct trace_event_raw_sys_enter_connect {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    long fd;
    void *uservaddr;
    long addrlen;
};

// /sys/kernel/debug/tracing/events/syscalls/sys_enter_openat/format
struct trace_event_raw_sys_enter_openat {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    long dirfd;
    const char *filename;
    long flags;
    unsigned long mode;
};

// /sys/kernel/debug/tracing/events/sched/sched_process_fork/format
struct fork_ctx {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    char parent_comm[TASK_COMM_LEN];
    int parent_pid;
    char child_comm[TASK_COMM_LEN];
    int child_pid;
};

// /sys/kernel/debug/tracing/events/sched/sched_process_exit/format
struct exit_ctx {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    char comm[TASK_COMM_LEN];
    int pid;
    int prio;
    int success;
};

// minimal sockaddr_in / sockaddr_in6 definitions to avoid vmlinux.h dependency
struct sockaddr_in_min {
    __u16 sin_family;
    __u16 sin_port;
    __u32 sin_addr;
    char pad[8];
};

struct sockaddr_in6_min {
    __u16 sin6_family;
    __u16 sin6_port;
    __u32 sin6_flowinfo;
    __u32 sin6_addr[4];
    __u32 sin6_scope_id;
};

#define AF_INET 2
#define AF_INET6 10

static __always_inline void fill_common(struct event *e, __u32 type) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 current_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 *mapped_ppid = NULL;

    e->event_type = type;
    e->pid = current_pid;

    // 1) Kernel fork map (works even when /proc is unmapped or process exits fast)
    mapped_ppid = (__u32 *)bpf_map_lookup_elem(&ppid_map, &current_pid);
    e->ppid = mapped_ppid ? *mapped_ppid : 0;

    // 2) CO-RE task_struct fallback (processes that existed before agent start)
    if (e->ppid == 0 && task) {
        e->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
    }

    e->uid = (__u32)bpf_get_current_uid_gid();
    e->gid = (__u32)(bpf_get_current_uid_gid() >> 32);
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->retval = 0;
    e->dst_port = 0;
    e->dst_addr4 = 0;
    e->dst_family = DST_FAMILY_NONE;
    __builtin_memset(e->dst_addr6, 0, sizeof(e->dst_addr6));
    e->open_flags = 0;
    e->reserved = 0;
    __builtin_memset(e->comm, 0, sizeof(e->comm));
    __builtin_memset(e->filename, 0, sizeof(e->filename));
    __builtin_memset(e->args, 0, sizeof(e->args));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

SEC("tp/sched/sched_process_fork")
int handle_fork(struct fork_ctx *ctx) {
    __u32 child = (__u32)ctx->child_pid;
    __u32 parent = (__u32)ctx->parent_pid;
    if (child == 0 || parent == 0)
        return 0;
    bpf_map_update_elem(&ppid_map, &child, &parent, BPF_ANY);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int handle_exit(struct exit_ctx *ctx) {
    __u32 pid = (__u32)ctx->pid;
    if (pid != 0)
        bpf_map_delete_elem(&ppid_map, &pid);
    return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter_execve *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_common(e, EVENT_EXEC);
    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), ctx->filename);

    // Fixed-size slots keep the BPF verifier happy (no variable pointer arithmetic).
    const char *argp = NULL;

    bpf_probe_read_user(&argp, sizeof(argp), &ctx->argv[0]);
    if (argp) bpf_probe_read_user_str(&e->args[0], 32, argp);

    argp = NULL;
    bpf_probe_read_user(&argp, sizeof(argp), &ctx->argv[1]);
    if (argp) bpf_probe_read_user_str(&e->args[32], 32, argp);

    argp = NULL;
    bpf_probe_read_user(&argp, sizeof(argp), &ctx->argv[2]);
    if (argp) bpf_probe_read_user_str(&e->args[64], 32, argp);

    argp = NULL;
    bpf_probe_read_user(&argp, sizeof(argp), &ctx->argv[3]);
    if (argp) bpf_probe_read_user_str(&e->args[96], 32, argp);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter_connect *ctx) {
    struct event *e;
    __u16 family = 0;

    bpf_probe_read_user(&family, sizeof(family), ctx->uservaddr);
    if (family != AF_INET && family != AF_INET6) {
        return 0; // ignore unix sockets etc.
    }

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_common(e, EVENT_CONNECT);
    e->dst_family = family;

    if (family == AF_INET) {
        struct sockaddr_in_min addr = {};
        bpf_probe_read_user(&addr, sizeof(addr), ctx->uservaddr);
        e->dst_port = bpf_ntohs(addr.sin_port);
        e->dst_addr4 = addr.sin_addr;
    } else {
        struct sockaddr_in6_min addr6 = {};
        bpf_probe_read_user(&addr6, sizeof(addr6), ctx->uservaddr);
        e->dst_port = bpf_ntohs(addr6.sin6_port);
        // addr6 is on the BPF stack; use a plain copy, not a user-memory read.
        __builtin_memcpy(e->dst_addr6, addr6.sin6_addr, sizeof(e->dst_addr6));
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter_openat *ctx) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    fill_common(e, EVENT_OPEN);
    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), ctx->filename);
    e->open_flags = (__u32)ctx->flags;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

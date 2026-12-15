#ifndef MONITOR_H
#define MONITOR_H

// vmlinux.h (generated at build time) provides BPF_MAP_TYPE_* and kernel types.
// Do not include <linux/bpf.h> here to avoid type redefinitions in CO-RE builds.

// Keep field order/sizes in sync with internal/events/events.go.
// Shared between all BPF programs and the Go decoder.

#define TASK_COMM_LEN 16
#define MAX_PATH_LEN 256
#define MAX_META_LEN 128

enum event_type {
    EVENT_EXEC = 1,
    EVENT_CONNECT = 2,
    EVENT_OPEN = 3,
};

#define DST_FAMILY_NONE 0
#define DST_FAMILY_IPV4 2
#define DST_FAMILY_IPV6 10

struct event {
    __u32 pid;                  // tgid (userspace PID)
    __u32 ppid;                 // parent tgid (fork map -> CO-RE -> /proc)
    __u32 uid;
    __u32 gid;
    __u32 event_type;
    __u32 retval;               // reserved for future return-value tracing
    __u64 cgroup_id;
    char comm[TASK_COMM_LEN];
    char filename[MAX_PATH_LEN]; // exec path or openat path
    char args[MAX_META_LEN];     // exec args (fixed 32-byte slots)
    __u32 dst_port;              // connect
    __u32 dst_addr4;             // connect, raw IPv4 bytes (network order)
    __u32 dst_family;            // DST_FAMILY_IPV4 / DST_FAMILY_IPV6
    __u8  dst_addr6[16];         // connect, raw IPv6 bytes
    __u32 open_flags;            // openat flags
    __u32 reserved;
};

#endif

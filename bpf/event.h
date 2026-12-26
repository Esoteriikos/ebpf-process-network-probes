/* Event layout shared by the eBPF programs and the Go reader.
 * Keep this struct 8-byte aligned and fixed size: the ring buffer reserves
 * sizeof(struct event) for every event, and the Go side parses by offset.
 */
#ifndef PNP_EVENT_H
#define PNP_EVENT_H

#define TASK_COMM_LEN 16
#define ARGV_MAX 256

enum ev_type {
	EV_NONE = 0,
	EV_EXEC = 1,
	EV_EXIT = 2,
	EV_FORK = 3,
	EV_TCP_CONNECT = 4,
	EV_TCP_ACCEPT = 5,
	EV_UDP_SEND = 6,
	EV_TYPE_COUNT = 7,
};

struct event {
	__u64 ts_ns;      /* bpf_ktime_get_ns, monotonic since boot */
	__u32 type;       /* enum ev_type */
	__u32 pid;        /* tgid in the root pid namespace */
	__u32 ppid;       /* parent tgid */
	__u32 uid;
	__u32 exit_code;  /* EV_EXIT: raw wait status (code << 8 | signal); else 0 */
	__u32 bytes;      /* EV_UDP_SEND: datagram length; else 0 */
	__u32 argv_len;   /* EV_EXEC: full argv length; argv holds the first ARGV_MAX bytes */
	__u16 family;     /* AF_INET or AF_INET6 for network events */
	__u16 sport;      /* host byte order */
	__u16 dport;      /* host byte order */
	__u16 _pad0;
	__u32 _pad1;
	__u8 saddr[16];   /* IPv4 uses the first 4 bytes */
	__u8 daddr[16];
	char comm[TASK_COMM_LEN];
	char argv[ARGV_MAX];
};

/* internal/event/event.go parses by these offsets. */
_Static_assert(sizeof(struct event) == 352, "event size");
_Static_assert(__builtin_offsetof(struct event, family) == 36, "family offset");
_Static_assert(__builtin_offsetof(struct event, saddr) == 48, "saddr offset");
_Static_assert(__builtin_offsetof(struct event, comm) == 80, "comm offset");
_Static_assert(__builtin_offsetof(struct event, argv) == 96, "argv offset");

/* counters map layout: index type = submitted, index EV_TYPE_COUNT + type = dropped */
#define COUNTER_SUBMITTED(t) (t)
#define COUNTER_DROPPED(t) (EV_TYPE_COUNT + (t))
#define COUNTER_SLOTS (2 * EV_TYPE_COUNT)

#endif

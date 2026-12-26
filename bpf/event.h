/* Event layout shared by the eBPF programs and the Go reader, which parses by
 * offset. Every record starts with struct event. An exec record is followed
 * by an argv block; its size is what is left of the ring buffer record.
 */
#ifndef PNP_EVENT_H
#define PNP_EVENT_H

#define TASK_COMM_LEN 16
#define ARGV_FULL 1024 /* argv block when there is room */
#define ARGV_SHORT 128 /* argv block when the ring buffer is filling up */
#define ARGV_FIXED 256 /* every record in the fixed-size layout */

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
	__u32 argv_len;   /* EV_EXEC: full argv length; the record may hold less */
	__u16 family;     /* AF_INET or AF_INET6 for network events */
	__u16 sport;      /* host byte order */
	__u16 dport;      /* host byte order */
	__u16 _pad0;
	__u32 _pad1;
	__u8 saddr[16];   /* IPv4 uses the first 4 bytes */
	__u8 daddr[16];
	char comm[TASK_COMM_LEN];
};

/* internal/event/event.go parses by these offsets. */
_Static_assert(sizeof(struct event) == 96, "event size");
_Static_assert(__builtin_offsetof(struct event, family) == 36, "family offset");
_Static_assert(__builtin_offsetof(struct event, saddr) == 48, "saddr offset");
_Static_assert(__builtin_offsetof(struct event, comm) == 80, "comm offset");

/* What an event is worth when not everything fits. */
enum ev_class {
	CLASS_HIGH, /* exec, tcp_connect: what ran, and who it talked to */
	CLASS_MID,  /* exit, tcp_accept */
	CLASS_LOW,  /* fork, udp_send: frequent, and mostly implied by others */
};

/* How classes share ring buffer space. */
enum transport {
	TRANSPORT_SINGLE,    /* one ring, first come first served */
	TRANSPORT_WATERMARK, /* one ring, lower classes stop at a fill limit */
	TRANSPORT_SPLIT,     /* one ring per class */
};

/* Fill limits in percent for TRANSPORT_WATERMARK. High has none. */
#define LIMIT_LOW 50
#define LIMIT_MID 75
/* An exec takes a full argv block only below this fill. */
#define LIMIT_ARGV 50

/* counters map: one block of EV_TYPE_COUNT slots per outcome */
#define COUNTER_SUBMITTED(t) (t)
#define COUNTER_DROPPED(t) (EV_TYPE_COUNT + (t))  /* no space left */
#define COUNTER_SHED(t) (2 * EV_TYPE_COUNT + (t)) /* over the class limit */
#define COUNTER_SLOTS (3 * EV_TYPE_COUNT)

#endif

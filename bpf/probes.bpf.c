// Process and network probes.
//
// Process events come from the sched tracepoints, which are stable across
// kernels. Network events come from kprobes on tcp_connect, inet_csk_accept
// and udp_sendmsg because there are no stable tracepoints for them.
// Ring buffer space is bounded, so each event type has a class, and lower
// classes give way first. Every event that is not sent is counted by type.
#include "vmlinux_min.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "event.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Set by the loader before the programs load. */
const volatile __u32 cfg_transport = TRANSPORT_WATERMARK;
const volatile __u32 cfg_ring_bytes = 1 << 24; /* size of events */
const volatile bool cfg_fixed_records = false; /* one record size for all */
const volatile bool cfg_fixed_argv = false;    /* never shorten argv */

/* The loader sets the sizes. The lower two are used by TRANSPORT_SPLIT only. */
#define RING(name)                                \
	struct {                                  \
		__uint(type, BPF_MAP_TYPE_RINGBUF); \
		__uint(max_entries, 4096);        \
	} name SEC(".maps")
RING(events);
RING(events_mid);
RING(events_low);

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTER_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline void count(__u32 slot)
{
	__u64 *c = bpf_map_lookup_elem(&counters, &slot);
	if (c)
		(*c)++;
}

static __always_inline bool events_below(__u32 percent)
{
	return bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) < (__u64)cfg_ring_bytes * percent / 100;
}

/* Take space in the ring buffer that serves the class. */
static __always_inline void *take(__u32 class, __u64 size)
{
	if (cfg_transport == TRANSPORT_SPLIT && class == CLASS_MID)
		return bpf_ringbuf_reserve(&events_mid, size, 0);
	if (cfg_transport == TRANSPORT_SPLIT && class == CLASS_LOW)
		return bpf_ringbuf_reserve(&events_low, size, 0);
	return bpf_ringbuf_reserve(&events, size, 0);
}

/* True when the class must leave the remaining space to higher ones. */
static __always_inline bool over_limit(__u32 class)
{
	if (cfg_transport != TRANSPORT_WATERMARK || class == CLASS_HIGH)
		return false;
	return !events_below(class == CLASS_LOW ? LIMIT_LOW : LIMIT_MID);
}

/* Fill the fields every event shares. */
static __always_inline void fill_common(struct event *e, __u32 type)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u64 id = bpf_get_current_pid_tgid();

	e->ts_ns = bpf_ktime_get_ns();
	e->type = type;
	e->pid = id >> 32;
	e->ppid = BPF_CORE_READ(t, real_parent, tgid);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->exit_code = 0;
	e->bytes = 0;
	e->argv_len = 0;
	e->family = 0;
	e->sport = 0;
	e->dport = 0;
	e->_pad0 = 0;
	e->_pad1 = 0;
	__builtin_memset(e->saddr, 0, sizeof(e->saddr));
	__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

/* Reserve and start an event without argv. Returns NULL and counts the loss
 * when the class is over its limit or the ring buffer is full. */
static __always_inline struct event *reserve(__u32 type, __u32 class)
{
	struct event *e;

	if (over_limit(class)) {
		count(COUNTER_SHED(type));
		return NULL;
	}
	if (cfg_fixed_records)
		e = take(class, sizeof(*e) + ARGV_FIXED);
	else
		e = take(class, sizeof(*e));
	if (!e) {
		count(COUNTER_DROPPED(type));
		return NULL;
	}
	count(COUNTER_SUBMITTED(type));
	fill_common(e, type);
	return e;
}

static __always_inline void fill_sock(struct event *e, struct sock *sk)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->family = family;
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (family == AF_INET) {
		BPF_CORE_READ_INTO((__be32 *)e->saddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO((__be32 *)e->daddr, sk, __sk_common.skc_daddr);
	} else if (family == AF_INET6) {
		BPF_CORE_READ_INTO(&e->saddr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&e->daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

/* Send an exec with an argv block of cap bytes, a compile-time constant.
 * Returns false when there is no space for it. */
static __always_inline bool send_exec(__u32 cap)
{
	struct event *e = take(CLASS_HIGH, sizeof(*e) + cap);
	if (!e)
		return false;
	fill_common(e, EV_EXEC);

	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = BPF_CORE_READ(t, mm);
	long unsigned int start = BPF_CORE_READ(mm, arg_start);
	long unsigned int end = BPF_CORE_READ(mm, arg_end);
	__u64 len = end > start ? end - start : 0;
	e->argv_len = len;
	if (len > cap)
		len = cap;
	if (len > 0 && bpf_probe_read_user((char *)(e + 1), len, (void *)start) < 0)
		e->argv_len = 0;

	bpf_ringbuf_submit(e, 0);
	return true;
}

/* The end of a long argv is worth less than knowing that the program ran. So
 * once the ring buffer is filling up, or has no room for a full record, the
 * exec is sent with a short argv instead. */
SEC("tracepoint/sched/sched_process_exec")
int handle_exec(void *ctx)
{
	bool sent;

	if (cfg_fixed_records)
		sent = send_exec(ARGV_FIXED);
	else if (cfg_fixed_argv)
		sent = send_exec(ARGV_FULL);
	else
		sent = (events_below(LIMIT_ARGV) && send_exec(ARGV_FULL)) || send_exec(ARGV_SHORT);
	count(sent ? COUNTER_SUBMITTED(EV_EXEC) : COUNTER_DROPPED(EV_EXEC));
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	/* Only the thread group leader counts as a process exit. */
	if ((__u32)id != (__u32)(id >> 32))
		return 0;

	struct event *e = reserve(EV_EXIT, CLASS_MID);
	if (!e)
		return 0;

	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	e->exit_code = BPF_CORE_READ(t, exit_code);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* The plain tracepoint only carries pids, so a clone of a thread looks like a
 * fork. The BTF-typed tracepoint hands over both task structs, which lets us
 * skip threads (pid != tgid) before reserving ring buffer space. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	pid_t cpid = BPF_CORE_READ(child, pid);
	pid_t ctgid = BPF_CORE_READ(child, tgid);
	if (cpid != ctgid)
		return 0;

	struct event *e = reserve(EV_FORK, CLASS_LOW);
	if (!e)
		return 0;

	/* reserve() filled pid with the parent (current); swap to the child. */
	e->ppid = BPF_CORE_READ(child, real_parent, tgid);
	e->pid = ctgid;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/tcp_connect")
int BPF_KPROBE(handle_tcp_connect, struct sock *sk)
{
	struct event *e = reserve(EV_TCP_CONNECT, CLASS_HIGH);
	if (!e)
		return 0;
	fill_sock(e, sk);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(handle_inet_csk_accept, struct sock *newsk)
{
	if (!newsk)
		return 0;
	struct event *e = reserve(EV_TCP_ACCEPT, CLASS_MID);
	if (!e)
		return 0;
	fill_sock(e, newsk);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* udp_sendmsg is the IPv4 send path. IPv6 sockets reach it only for
 * v4-mapped destinations, so the address is IPv4 whatever the socket family. */
SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(handle_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
	struct event *e = reserve(EV_UDP_SEND, CLASS_LOW);
	if (!e)
		return 0;
	e->bytes = (__u32)len;
	e->family = AF_INET;
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	BPF_CORE_READ_INTO((__be32 *)e->saddr, sk, __sk_common.skc_rcv_saddr);
	BPF_CORE_READ_INTO((__be32 *)e->daddr, sk, __sk_common.skc_daddr);

	/* An unconnected socket carries the destination in msg_name, which the
	 * syscall layer has already copied into kernel memory. */
	void *name = BPF_CORE_READ(msg, msg_name);
	struct sockaddr_in sin = {};
	if (name && bpf_probe_read_kernel(&sin, sizeof(sin), name) == 0 &&
	    sin.sin_family == AF_INET) {
		e->dport = bpf_ntohs(sin.sin_port);
		__builtin_memcpy(e->daddr, &sin.sin_addr, 4);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

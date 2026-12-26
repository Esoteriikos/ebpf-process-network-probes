// Process and network probes.
//
// Process events come from the sched tracepoints, which are stable across
// kernels. Network events come from kprobes on tcp_connect, inet_csk_accept
// and udp_sendmsg because there are no stable tracepoints for them. Every
// event goes through one ring buffer. When bpf_ringbuf_reserve fails the
// event is dropped and counted in the counters map by type.
#include "vmlinux_min.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "event.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); /* 16 MiB; the loader overrides this */
} events SEC(".maps");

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

/* Reserve an event of the given type and fill the fields every event shares.
 * Returns NULL (and counts a drop) when the ring buffer is full. */
static __always_inline struct event *reserve(__u32 type)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(COUNTER_DROPPED(type));
		return NULL;
	}
	count(COUNTER_SUBMITTED(type));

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

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(void *ctx)
{
	struct event *e = reserve(EV_EXEC);
	if (!e)
		return 0;

	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = BPF_CORE_READ(t, mm);
	long unsigned int start = BPF_CORE_READ(mm, arg_start);
	long unsigned int end = BPF_CORE_READ(mm, arg_end);
	__u64 len = end > start ? end - start : 0;
	e->argv_len = len;
	if (len > ARGV_MAX)
		len = ARGV_MAX;
	if (len > 0 && bpf_probe_read_user(e->argv, len, (void *)start) < 0)
		e->argv_len = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	/* Only the thread group leader counts as a process exit. */
	if ((__u32)id != (__u32)(id >> 32))
		return 0;

	struct event *e = reserve(EV_EXIT);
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

	struct event *e = reserve(EV_FORK);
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
	struct event *e = reserve(EV_TCP_CONNECT);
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
	struct event *e = reserve(EV_TCP_ACCEPT);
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
	struct event *e = reserve(EV_UDP_SEND);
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

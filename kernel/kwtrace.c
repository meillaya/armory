// SPDX-License-Identifier: GPL-2.0-only
/*
 * Syscall tracing for the host (js/core/trace.ts).
 *
 * One ring per CPU, written with interrupts off on the syscall path and read
 * by the host, as kw_prof does it (asm/kwprof.h): the guest publishes head
 * with release, the host owns tail, and a full ring counts the record as
 * dropped instead of overwriting what the host has not read.
 *
 * A record carries the arguments as the user passed them and, for the calls
 * that name a path, the path itself: it is copied from the user buffer on
 * entry, while the task's address space is the current one, so the host can
 * read it without chasing a pointer into another process or a later state.
 */

#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/park.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>
#include <asm/kwtrace.h>

struct kw_trap kw_trap = {
	.version = KW_TRAP_VERSION,
};

struct kw_clock kw_clock = {
	.version = KW_CLOCK_VERSION,
};

struct kw_trace kw_trace = {
	.version = KW_TRACE_VERSION,
	.only_nr = -1,
	.nr_rings = NR_CPUS,
	.ring_size = KW_TRACE_RING,
	.rec_size = sizeof(struct kw_trace_rec),
	.ring_stride = sizeof(struct kw_trace_ring),
	.rings_off = offsetof(struct kw_trace, rings),
};

/* The user timespec a clock syscall writes, 0 for the others. */
static u64 kw_clock_ts_arg(long nr, const struct pt_regs *regs)
{
	switch (nr) {
	case __NR_clock_gettime:
		return regs->user.x[1];
	case __NR_gettimeofday:
		return regs->user.x[0];
	default:
		return 0;
	}
}

/* The path argument of the syscalls that name one, 0 for the others. */
static u64 kw_trace_path_arg(long nr, const struct pt_regs *regs)
{
	switch (nr) {
	case __NR_openat:
	case __NR_openat2:
	case __NR_execveat:
	case __NR_newfstatat:
	case __NR_statx:
	case __NR_faccessat:
	case __NR_faccessat2:
	case __NR_unlinkat:
	case __NR_mkdirat:
	case __NR_renameat:
	case __NR_renameat2:
	case __NR_readlinkat:
	case __NR_linkat:
	case __NR_symlinkat:
		return regs->user.x[1];
	case __NR_execve:
	case __NR_chdir:
		return regs->user.x[0];
	default:
		return 0;
	}
}

static void kw_trace_name(char *dst, long nr, const struct pt_regs *regs)
{
	u64 arg = kw_trace_path_arg(nr, regs);
	const char __user *src;
	long n;

	dst[0] = 0;
	if (!arg)
		return;
	src = (const char __user *)(unsigned long)arg;
	n = strncpy_from_user(dst, src, KW_TRACE_PATH - 1);
	if (n < 0)
		dst[0] = 0;
	dst[KW_TRACE_PATH - 1] = 0;
}

static bool kw_trace_wanted(long nr);

/* Mark the enter record this syscall just wrote: its path was replaced. */
static void kw_trap_mark_rewritten(long nr)
{
	unsigned int cpu = smp_processor_id();
	struct kw_trace_ring *r = &kw_trace.rings[cpu];
	u32 head = READ_ONCE(r->head);
	u32 tail = READ_ONCE(r->tail);
	struct kw_trace_rec *rec;

	if (head == tail || !kw_trace_wanted(nr))
		return;
	rec = &r->rec[(head - 1) % KW_TRACE_RING];
	if (rec->kind == KW_TRACE_ENTER && rec->nr == nr &&
	    rec->pid == task_pid_nr(current))
		rec->flags |= KW_TRACE_REC_REWRITTEN;
}

/*
 * Replace the path a call names, in place. The rule can only do that when the
 * replacement fits the original string's bytes (the buffer is at least that
 * long); a read-only buffer (a string literal) answers EFAULT instead.
 */
static long kw_trap_rewrite(long nr, struct pt_regs *regs, const char *to, const char *from)
{
	u64 arg = kw_trace_path_arg(nr, regs);
	size_t length = strlen(to) + 1;
	size_t room = strlen(from) + 1;

	if (!arg)
		return -EINVAL;
	if (length > room)
		return -ENAMETOOLONG;
	if (copy_to_user((void __user *)(unsigned long)arg, to, length))
		return -EFAULT;
	return 0;
}

/*
 * The host's gate: a matching rule answers the call with an error and keeps it
 * from running, or rewrites its path and lets it run. Checked after the
 * tracer/seccomp hooks, so a call they skipped is not gated again.
 */
bool kw_trap_syscall(struct pt_regs *regs, long nr)
{
	char path[KW_TRAP_PATH];
	u32 i;

	if (READ_ONCE(kw_clock.mode) == KW_CLOCK_SERVE) {
		u64 arg = kw_clock_ts_arg(nr, regs);
		/* The tape holds wall-clock readings; monotonic calls run on it. */
		bool wall = nr != __NR_clock_gettime || (long)regs->user.x[0] == 0;

		if (arg && wall) {
			u32 index = READ_ONCE(kw_clock.index);

			if (index < READ_ONCE(kw_clock.count) &&
			    !copy_to_user((void __user *)arg, &kw_clock.tape[index],
					  sizeof(struct kw_clock_ts))) {
				WRITE_ONCE(kw_clock.index, index + 1);
				regs->user.x[0] = 0;
				return true;
			}
		}
	}
	if (!READ_ONCE(kw_trap.on))
		return false;
	if (READ_ONCE(kw_trap.nr_rules) > KW_TRAP_RULES)
		return false;
	kw_trace_name(path, nr, regs);
	for (i = 0; i < READ_ONCE(kw_trap.nr_rules); i++) {
		struct kw_trap_rule *rule = &kw_trap.rules[i];
		long error;

		if (rule->nr >= 0 && rule->nr != nr)
			continue;
		if (rule->path[0] && strncmp(rule->path, path, KW_TRAP_PATH))
			continue;
		if (rule->count && READ_ONCE(rule->matched) >= rule->count)
			continue;
		WRITE_ONCE(rule->matched, rule->matched + 1);
		/*
		 * A break: ask for a park cycle now. The task finishes the call,
		 * parks at the next park point, and the host's armed snapshot is
		 * taken there, a handful of instructions after the match.
		 */
		if (READ_ONCE(kw_trap.flags) & KW_TRAP_PARK)
			kw_park_request_snapshot();
		if (rule->to[0]) {
			error = kw_trap_rewrite(nr, regs, rule->to, path);
			if (error) {
				regs->user.x[0] = error;
				return true;
			}
			kw_trap_mark_rewritten(nr);
			return false;
		}
		/* err 0 with no target is an allow rule: the call runs. */
		if (rule->err <= 0)
			return false;
		regs->user.x[0] = -(long)rule->err;
		return true;
	}
	if (READ_ONCE(kw_trap.flags) & KW_TRAP_DENY_UNLISTED) {
		regs->user.x[0] = -EPERM;
		return true;
	}
	return false;
}

static void kw_trace_record(u8 kind, long nr, const struct pt_regs *regs,
			    long ret, bool ran)
{
	unsigned int cpu = smp_processor_id();
	struct kw_trace_ring *r = &kw_trace.rings[cpu];
	struct kw_trace_rec *rec;
	u32 head = r->head;
	int i;

	if (head - smp_load_acquire(&r->tail) >= KW_TRACE_RING) {
		WRITE_ONCE(r->dropped, r->dropped + 1);
		return;
	}
	rec = &r->rec[head % KW_TRACE_RING];
	rec->ts = ktime_get_ns();
	rec->nr = nr;
	rec->ret = ret;
	rec->pid = task_pid_nr(current);
	rec->tgid = task_tgid_nr(current);
	rec->cpu = cpu;
	rec->kind = kind;
	rec->flags = ran ? KW_TRACE_REC_RAN : 0;
	memcpy(rec->comm, current->comm, sizeof(rec->comm));
	rec->name[0] = 0;
	if (kind == KW_TRACE_ENTER) {
		BUILD_BUG_ON(ARRAY_SIZE(rec->args) < 6);
		for (i = 0; i < 6; i++)
			rec->args[i] = regs->user.x[i];
		kw_trace_name(rec->name, nr, regs);
	} else {
		u64 ts = kw_clock_ts_arg(nr, regs);

		for (i = 0; i < 6; i++)
			rec->args[i] = 0;
		/* The value the clock syscall wrote, so a replay can serve it. */
		if (ts && !copy_from_user(rec->name, (const void __user *)ts,
					  sizeof(struct kw_clock_ts)))
			rec->flags |= KW_TRACE_REC_TIMESPEC;
	}
	smp_store_release(&r->head, head + 1);
}

static bool kw_trace_wanted(long nr)
{
	if (!kw_trace_active())
		return false;
	if (kw_trace.only_nr >= 0 && kw_trace.only_nr != nr)
		return false;
	if (kw_trace.filter_tgid && kw_trace.filter_tgid != task_tgid_nr(current))
		return false;
	return true;
}

void kw_trace_syscall_enter(struct pt_regs *regs, long nr)
{
	if (!kw_trace_wanted(nr))
		return;
	kw_trace_record(KW_TRACE_ENTER, nr, regs, 0, true);
}

void kw_trace_syscall_exit(struct pt_regs *regs, long nr, bool ran)
{
	if (!kw_trace_wanted(nr))
		return;
	if (!(READ_ONCE(kw_trace.flags) & KW_TRACE_EXITS))
		return;
	kw_trace_record(KW_TRACE_EXIT, nr, regs, (long)regs->user.x[0], ran);
}

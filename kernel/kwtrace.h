/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Syscall tracing for the host (kwtrace.c; host js/core/trace.ts).
 *
 * The kernel appends one record per user syscall entry and exit to a ring
 * per CPU (single producer, interrupts off; the host is the single
 * consumer). The host reads struct kw_trace (the exported symbol kw_trace)
 * by the offsets below, writes flags, the filters and each ring's tail, and
 * the kernel writes the records and head, as kw_prof does it.
 *
 * The state is plain memory: a snapshot keeps it, and the host resets the
 * rings and the flags when it attaches.
 */
#ifndef _ASM_WASM_KWTRACE_H
#define _ASM_WASM_KWTRACE_H

#include <linux/cache.h>
#include <linux/compiler.h>
#include <linux/threads.h>
#include <linux/types.h>

/* The layout below; the host refuses another. */
#define KW_TRACE_VERSION	1
/* Records per CPU ring (a power of two). */
#define KW_TRACE_RING		8192
/* Bytes of a path argument a record carries, the NUL included. */
#define KW_TRACE_PATH		128

/* kw_trace.flags (host). */
#define KW_TRACE_ON		1	/* record syscall entries */
#define KW_TRACE_EXITS		2	/* ... and exits (needs KW_TRACE_ON) */

/* kw_trace_rec.kind */
#define KW_TRACE_ENTER		1
#define KW_TRACE_EXIT		2

/* kw_trace_rec.flags */
#define KW_TRACE_REC_RAN	1	/* the syscall ran (not skipped by a tracer or seccomp) */
#define KW_TRACE_REC_REWRITTEN	2	/* the gate replaced the path this call names */
#define KW_TRACE_REC_TIMESPEC	4	/* name holds the timespec a clock syscall wrote */
#define KW_TRACE_REC_FAULT	8	/* the fault gate changed or skipped this call */

struct kw_trace_rec {
	u64 ts;			/* ktime_get_ns() at the record */
	s64 nr;			/* the syscall number */
	s64 ret;		/* exit: the return value, as the task sees it */
	u64 args[6];		/* the arguments, as the user passed them */
	u32 pid;		/* the thread */
	u32 tgid;
	u16 cpu;
	u8 kind;
	u8 flags;
	char comm[16];
	char name[KW_TRACE_PATH];	/* enter: the path the syscall names, "" if none */
};

struct kw_trace_ring {
	u32 head;	/* the CPU's next record (release) */
	u32 dropped;	/* records that found the ring full */
	u32 _pad0[6];
	u32 tail;	/* the host's next record to read */
	u32 _pad1[7];
	struct kw_trace_rec rec[KW_TRACE_RING];
};

struct kw_trace {
	u32 version;
	u32 flags;
	s32 only_nr;		/* -1: every syscall */
	u32 filter_tgid;	/* 0: every process */
	u32 nr_rings;
	u32 ring_size;
	u32 rec_size;
	u32 ring_stride;
	u32 rings_off;
	struct kw_trace_ring rings[NR_CPUS] ____cacheline_aligned;
};

/*
 * The host's syscall gate: rules the host writes, checked on the syscall path
 * before the call runs. A matching rule makes the call return an error the
 * host chose, without the call itself running (the trap record says so), which
 * is what makes a replayed run diverge on purpose.
 */
#define KW_TRAP_VERSION		4
#define KW_TRAP_RULES		16
#define KW_TRAP_PATH		KW_TRACE_PATH

/* kw_trap.flags: a call no rule allows is denied, and/or a match parks the
 * machine for the host's armed snapshot (the breakpoint). */
#define KW_TRAP_DENY_UNLISTED	1u
#define KW_TRAP_PARK		2u

struct kw_trap_rule {
	s32 nr;			/* -1: every syscall */
	u32 count;		/* 0: every time; else how many calls it catches */
	s32 err;		/* the positive errno the call returns (a deny rule) */
	u32 matched;		/* kernel: calls it caught, for the host to read */
	char path[KW_TRAP_PATH];	/* "" = any; else the call's path must equal it */
	char to[KW_TRAP_PATH];	/* a redirect target; "" = deny with err instead */
};

struct kw_trap {
	u32 version;
	u32 on;			/* host: 1 = check the rules */
	u32 nr_rules;
	u32 flags;		/* host: KW_TRAP_DENY_UNLISTED, KW_TRAP_PARK */
	struct kw_trap_rule rules[KW_TRAP_RULES];
};

/*
 * The host's fault gate: deterministic fault injection for `armory chaos`.
 *
 * A rule matches a syscall by number, task name and (for the calls that name
 * one) path. `skip` lets the matching calls before the fault run, `count` says
 * how many to fault. A rule can fail the call before it runs, replace one of
 * its arguments (a true short read/write is a smaller length, so the kernel
 * really copies less), or change its result on the way out. `KW_FAULT_F_PARK`
 * asks for a park cycle after the call and `KW_FAULT_F_KILL` sends SIGKILL to
 * the caller, which is how a torn write becomes a crash before fsync.
 *
 * A rule that has to act on the exit claims a pending slot at entry: the task
 * can migrate between entry and exit on SMP, so the action cannot live in
 * per-CPU storage. The slots are plain guest memory and are snapshotted with
 * the machine; the host clears the gate before taking a finding's snapshot.
 */
#define KW_FAULT_VERSION	2
#define KW_FAULT_RULES		16
#define KW_FAULT_PATH		KW_TRACE_PATH
#define KW_FAULT_COMM		16
#define KW_FAULT_PENDING	8

/* kw_fault_rule.when */
#define KW_FAULT_WHEN_ENTER	0
#define KW_FAULT_WHEN_EXIT	1

/* kw_fault_rule.action */
#define KW_FAULT_ERR		1	/* enter: x0 = -value, the call is skipped */
#define KW_FAULT_SET_ARG	2	/* enter: x[arg_index] = arg_value, then run */
#define KW_FAULT_RET		3	/* exit: x0 = value */
#define KW_FAULT_ZERO		4	/* exit: x0 = 0 */
#define KW_FAULT_EINTR		5	/* exit: x0 = -EINTR */
#define KW_FAULT_SHORT_RET	6	/* exit: x0 = max(0, ret - shrink) */

/* kw_fault_rule.match */
#define KW_FAULT_MATCH_EXACT	0
#define KW_FAULT_MATCH_PREFIX	1
#define KW_FAULT_MATCH_GLOB	2

/* kw_fault_rule.flags */
#define KW_FAULT_F_PARK		1u	/* ask for a park cycle after the call */
#define KW_FAULT_F_KILL		2u	/* force_sig(SIGKILL) after the call */

/*
 * The syscall classes a rule can watch: a single watch rule with
 * KW_FAULT_IO_MASK parks after every I/O call, which is how `record --points`
 * harvests mid-run checkpoints without 16 per-syscall rules.
 */
#define KW_FAULT_CLASS_OPEN	(1u << 0)
#define KW_FAULT_CLASS_READ	(1u << 1)
#define KW_FAULT_CLASS_WRITE	(1u << 2)
#define KW_FAULT_CLASS_SYNC	(1u << 3)
#define KW_FAULT_CLASS_META	(1u << 4)
#define KW_FAULT_CLASS_DIR	(1u << 5)
#define KW_FAULT_CLASS_NET	(1u << 6)
#define KW_FAULT_CLASS_MMAP	(1u << 7)
#define KW_FAULT_IO_MASK	(KW_FAULT_CLASS_OPEN | KW_FAULT_CLASS_READ | \
				 KW_FAULT_CLASS_WRITE | KW_FAULT_CLASS_SYNC | \
				 KW_FAULT_CLASS_META | KW_FAULT_CLASS_DIR | \
				 KW_FAULT_CLASS_NET | KW_FAULT_CLASS_MMAP)

struct kw_fault_rule {
	s32 nr;			/* -1: every syscall */
	u32 skip;		/* matching calls that pass before the first fault */
	u32 count;		/* calls to fault; 0: every match after skip */
	u32 when;		/* KW_FAULT_WHEN_* */
	u32 action;		/* KW_FAULT_* */
	s32 value;		/* ERR: the positive errno; RET: the exact return */
	s32 arg_index;		/* SET_ARG: 0..5 */
	u32 shrink;		/* SHORT_RET: bytes to take off a positive return */
	u32 match;		/* KW_FAULT_MATCH_* */
	u32 flags;		/* KW_FAULT_F_* */
	u32 class;		/* 0: any; else KW_FAULT_CLASS_* bits */
	u32 seen;		/* kernel: matching calls */
	u32 matched;		/* kernel: calls this rule faulted */
	u32 overflow;		/* kernel: no pending slot (the call ran clean) */
	u64 arg_value;		/* SET_ARG */
	char comm[KW_FAULT_COMM];	/* "" = any; the task's comm */
	char path[KW_FAULT_PATH];	/* "" = any; exact, prefix or glob */
};

struct kw_fault_pending {
	u32 pid;
	u32 tgid;
	u32 nr;
	u32 rule;
};

struct kw_fault {
	u32 version;
	u32 on;			/* host: 1 = check the rules */
	u32 nr_rules;
	u32 flags;
	u32 rule_size;		/* host: sizeof(struct kw_fault_rule) */
	u32 rules_off;		/* host: offsetof(struct kw_fault, rules) */
	u32 pending_off;	/* host: offsetof(struct kw_fault, pending) */
	u32 pending_count;	/* host: KW_FAULT_PENDING */
	u32 dropped;		/* kernel: matches with no pending slot */
	u32 _pad[3];
	u64 _pad2;
	struct kw_fault_pending pending[KW_FAULT_PENDING];
	struct kw_fault_rule rules[KW_FAULT_RULES];
};

/*
 * The host's clock: when `mode` is set the kernel's monotonic clock reads
 * `mono_ns` instead of the wasi clock, so a replay can drive the guest's time
 * from the recording's trace. The realtime clock keeps its boot offset (it is
 * only read at boot and the offset is in the snapshot).
 */
#define KW_CLOCK_VERSION	2
#define KW_CLOCK_HOST		0	/* the wasi clock */
#define KW_CLOCK_FIXED		1	/* mono_ns, for debugging */
#define KW_CLOCK_SERVE		2	/* serve the tape to clock syscalls */
#define KW_CLOCK_TAPE		16384	/* timespecs a replayed run can serve */

struct kw_clock_ts {
	s64 sec;
	s64 nsec;
};

struct kw_clock {
	u32 version;
	u32 mode;
	u32 index;		/* kernel: the next tape entry to serve */
	u32 count;		/* host: entries in the tape */
	u64 mono_ns;		/* the monotonic reading while mode is 1 */
	struct kw_clock_ts tape[KW_CLOCK_TAPE];
};

struct pt_regs;

extern struct kw_trace kw_trace;
extern struct kw_trap kw_trap;
extern struct kw_fault kw_fault;
extern struct kw_clock kw_clock;

/*
 * True when a rule denied this call (x0 is set to -errno then, and it must not
 * run). A redirect rule rewrites the path in place and returns false, so the
 * call runs on the new path; the trace's enter record is flagged.
 */
bool kw_trap_syscall(struct pt_regs *regs, long nr);

/*
 * The fault gate. Returns true when the call must be skipped (an enter error);
 * the exit hook applies an exit action and reports whether it did, which the
 * trace marks with KW_TRACE_REC_FAULT.
 */
bool kw_fault_enter(struct pt_regs *regs, long nr);
bool kw_fault_exit(struct pt_regs *regs, long nr);

static __always_inline bool kw_trace_active(void)
{
	return READ_ONCE(kw_trace.flags) & KW_TRACE_ON;
}

void kw_trace_syscall_enter(struct pt_regs *regs, long nr);
void kw_trace_syscall_exit(struct pt_regs *regs, long nr, bool ran, bool faulted);

#endif /* _ASM_WASM_KWTRACE_H */

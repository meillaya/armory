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
extern struct kw_clock kw_clock;

/*
 * True when a rule denied this call (x0 is set to -errno then, and it must not
 * run). A redirect rule rewrites the path in place and returns false, so the
 * call runs on the new path; the trace's enter record is flagged.
 */
bool kw_trap_syscall(struct pt_regs *regs, long nr);

static __always_inline bool kw_trace_active(void)
{
	return READ_ONCE(kw_trace.flags) & KW_TRACE_ON;
}

void kw_trace_syscall_enter(struct pt_regs *regs, long nr);
void kw_trace_syscall_exit(struct pt_regs *regs, long nr, bool ran);

#endif /* _ASM_WASM_KWTRACE_H */

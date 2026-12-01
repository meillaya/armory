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

struct pt_regs;

extern struct kw_trace kw_trace;

static __always_inline bool kw_trace_active(void)
{
	return READ_ONCE(kw_trace.flags) & KW_TRACE_ON;
}

void kw_trace_syscall_enter(struct pt_regs *regs, long nr);
void kw_trace_syscall_exit(struct pt_regs *regs, long nr, bool ran);

#endif /* _ASM_WASM_KWTRACE_H */

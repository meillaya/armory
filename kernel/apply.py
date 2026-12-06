#!/usr/bin/env python3
"""Apply armory's kernel changes to an unkernel kernel tree.

  kernel/kwtrace.h      -> arch/wasm/include/asm/kwtrace.h
  kernel/kwtrace.c      -> arch/wasm/kernel/kwtrace.c
  arch/wasm/kernel/traps.c    : the two do_syscall() calls
  arch/wasm/kernel/Makefile   : obj-y += kwtrace.o
  arch/wasm/Makefile          : --export=kw_trace
  include/linux/irq-entry-common.h : keep the schedule hook's fallback prototype
                                     with the fallback (the SMP build needs it)

Idempotent: each step is skipped when it is already there, so a CI rerun or a
tree that was patched by hand is fine.

  python3 kernel/apply.py <unkernel>/vendor/src/linux-wasm-kernel
"""
import pathlib
import shutil
import sys

tree = pathlib.Path(sys.argv[1]).resolve()
here = pathlib.Path(__file__).parent
traps = tree / "arch/wasm/kernel/traps.c"
if not traps.is_file():
    sys.exit(f"not an unkernel kernel tree: {tree}")

def edit(path, old, new, marker, what):
    text = path.read_text()
    if marker in text:
        print(f"  {what}: already applied")
        return
    if old not in text:
        sys.exit(f"  {what}: the tree does not have the code to patch ({path})")
    path.write_text(text.replace(old, new, 1))
    print(f"  {what}: applied")

print(f"applying armory's kernel changes to {tree}")
shutil.copy(here / "kwtrace.h", tree / "arch/wasm/include/asm/kwtrace.h")
shutil.copy(here / "kwtrace.c", tree / "arch/wasm/kernel/kwtrace.c")
shutil.copy(here / "asyncify.h", tree / "arch/wasm/include/asm/asyncify.h")
shutil.copy(here / "asyncify.c", tree / "arch/wasm/kernel/asyncify.c")
print("  kwtrace.{h,c}, asyncify.{h,c}: copied")

edit(
    tree / "arch/wasm/kernel/wasi.c",
    "#include <asm/wasi.h>\n",
    "#include <asm/wasi.h>\n#include <asm/kwtrace.h>\n",
    "kwtrace.h in wasi.c",
    "wasi.c include",
)

edit(
    tree / "arch/wasm/kernel/wasi.c",
    """u64 notrace wasm_cpu_clock_get_monotonic(void)
{
	return wasi_clock(WASI_CLOCK_MONOTONIC);
}""",
    """u64 notrace wasm_cpu_clock_get_monotonic(void)
{
	if (READ_ONCE(kw_clock.mode))
		return READ_ONCE(kw_clock.mono_ns);
	return wasi_clock(WASI_CLOCK_MONOTONIC);
}""",
    "kw_clock.mode",
    "wasi.c monotonic clock",
)

edit(
    traps,
    "#include <asm/kwprof.h>\n",
    "#include <asm/kwprof.h>\n#include <asm/kwtrace.h>\n",
    "#include <asm/kwtrace.h>",
    "traps.c include",
)

edit(
    traps,
    """	regs->syscallno = nr;
	regs->cause = PT_CAUSE_SYSCALL;
""",
    """	regs->syscallno = nr;
	regs->cause = PT_CAUSE_SYSCALL;

	/* armory: the tap sees the user's arguments before a tracer edits them. */
	if (kw_trace_active())
		kw_trace_syscall_enter(regs, nr);
""",
    "kw_trace_syscall_enter",
    "traps.c enter hook",
)

edit(
    traps,
    """	/* False: skip the call and keep x0 (a tracer or seccomp may have set it). */
	if (syscall_enter_from_user_mode_randomize_stack(regs, &nr) &&
	    nr != NO_SYSCALL) {
		if (nr >= 0 && nr < NR_syscalls) {
			nr = array_index_nospec(nr, NR_syscalls);
			regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
		} else {
			regs->user.x[0] = -ENOSYS;
		}
	}

	syscall_exit_to_user_mode(regs);""",
    """	bool ran = false;

	/* False: skip the call and keep x0 (a tracer or seccomp may have set it). */
	if (syscall_enter_from_user_mode_randomize_stack(regs, &nr) &&
	    nr != NO_SYSCALL) {
		if (nr >= 0 && nr < NR_syscalls) {
			nr = array_index_nospec(nr, NR_syscalls);
			regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
			ran = true;
		} else {
			regs->user.x[0] = -ENOSYS;
		}
	}

	if (kw_trace_active())
		kw_trace_syscall_exit(regs, nr, ran);

	syscall_exit_to_user_mode(regs);""",
    "kw_trace_syscall_exit",
    "traps.c exit hook",
)

# The fault gate's exit half: it must run after the call and before the trace
# record, so the record sees the value the task will actually see.
edit(
    traps,
    """	if (kw_trace_active())
		kw_trace_syscall_exit(regs, nr, ran);

	syscall_exit_to_user_mode(regs);""",
    """	bool faulted = kw_fault_exit(regs, nr);

	if (kw_trace_active())
		kw_trace_syscall_exit(regs, nr, ran, faulted);

	syscall_exit_to_user_mode(regs);""",
    "kw_fault_exit(regs, nr)",
    "traps.c fault exit hook",
)

# The host's gate, after the tracer/seccomp hooks and around the call.
edit(
    traps,
    """			regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
			ran = true;
		} else {""",
    """			if (!kw_trap_syscall(regs, nr)) {
				regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
				ran = true;
			}
		} else {""",
    "kw_trap_syscall",
    "traps.c trap hook",
)

# The fault gate's enter half: after the policy gate, before the call. A
# matching enter error skips the call; SET_ARG changes the call's own argument.
edit(
    traps,
    """			if (!kw_trap_syscall(regs, nr)) {
				regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
				ran = true;
			}""",
    """			if (!kw_trap_syscall(regs, nr) &&
			    !kw_fault_enter(regs, nr)) {
				regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
				ran = true;
			}""",
    "kw_fault_enter(regs, nr)",
    "traps.c fault enter hook",
)

edit(
    tree / "arch/wasm/kernel/Makefile",
    "obj-y += prof.o\n",
    "obj-y += prof.o\nobj-y += kwtrace.o\n",
    "obj-y += kwtrace.o",
    "kernel Makefile",
)

edit(
    tree / "arch/wasm/Makefile",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof\n",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_clock --export=kw_trap\n",
    "--export=kw_trap",
    "link exports",
)

# a tree patched before the clock: add it to the line that is already there
edit(
    tree / "arch/wasm/Makefile",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_trap\n",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_clock --export=kw_trap\n",
    "--export=kw_clock",
    "link exports (clock)",
)

# The fault gate's exported struct (the host writes it; kernel/kwtrace.h).
edit(
    tree / "arch/wasm/Makefile",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_clock --export=kw_trap\n",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_clock --export=kw_trap --export=kw_fault\n",
    "--export=kw_fault",
    "link exports (fault)",
)


# The Asyncify arena: guest RAM the host saves task stacks into (asyncify.c).
edit(
    tree / "arch/wasm/Kconfig",
    "config KW_PARK\n\tdef_bool y\n",
    """config KW_PARK
	def_bool y

# Asyncify task stacks (arch/wasm/kernel/asyncify.c). A host without JSPI
# (Wasmtime + Binaryen Asyncify) cannot park a Wasm stack; it saves the
# suspended stack into guest memory at each task switch instead. This
# reserves that memory before the page allocator exists.
config KW_ASYNCIFY
	bool "Asyncify task-stack arena (host without JSPI)"
	default y
	help
	  Reserve a contiguous region of guest RAM for per-task Asyncify
	  stack images and export its base and size (kw_asyncify_arena,
	  kw_asyncify_bytes). The host lays the arena out in 256 KiB strides
	  with a 4 KiB guard after each image. Harmless on a JSPI host, which
	  never reads it.

config KW_ASYNCIFY_MIB
	int "Asyncify arena size (MiB)"
	depends on KW_ASYNCIFY
	range 32 64
	default 64
	help
	  One image per task needs a 256 KiB stride and a 4 KiB guard, so
	  64 MiB covers 252 concurrent tasks and 32 MiB covers 126. A kernel
	  task's Wasm stack is 16 KiB; the saved image of the first task on
	  the reference boot measured 5,324 bytes, and the deepest observed
	  later task image 5,872 bytes (455 switches, boot to a shell).
""",
    "config KW_ASYNCIFY",
    "Kconfig",
)

edit(
    tree / "arch/wasm/kernel/setup.c",
    "#include <asm/processor.h>\n",
    "#include <asm/asyncify.h>\n#include <asm/processor.h>\n",
    "#include <asm/asyncify.h>",
    "setup.c include",
)
edit(
    tree / "arch/wasm/kernel/setup.c",
    """#ifdef CONFIG_BLK_DEV_INITRD
	wasm_load_initrd();
#endif
""",
    """#ifdef CONFIG_BLK_DEV_INITRD
	wasm_load_initrd();
#endif

	/*
	 * The Asyncify arena is taken from memblock now, before paging_init()
	 * builds the free lists: nothing else can ever allocate it.
	 */
	kw_asyncify_arena_setup();
""",
    "kw_asyncify_arena_setup();",
    "setup.c arena call",
)
edit(
    tree / "arch/wasm/kernel/Makefile",
    "obj-$(CONFIG_KW_PARK) += park.o\n",
    "obj-$(CONFIG_KW_PARK) += park.o\nobj-$(CONFIG_KW_ASYNCIFY) += asyncify.o\n",
    "asyncify.o",
    "kernel Makefile",
)
edit(
    tree / "arch/wasm/Makefile",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_clock --export=kw_trap --export=kw_fault\n",
    "LDFLAGS_vmlinux += --export=_end --export=kw_prof --export=kw_trace --export=kw_clock --export=kw_trap --export=kw_fault\n"
    "LDFLAGS_vmlinux += --export-if-defined=kw_asyncify_arena --export-if-defined=kw_asyncify_bytes\n",
    "kw_asyncify_arena",
    "asyncify exports",
)

# A breakpoint asks for a snapshot cycle from the syscall gate (kwtrace.c). The
# host arms the snapshot but clears the IRQ, so the park must know a snapshot is
# wanted: set the request flag the IRQ handler would have set.
edit(
    tree / "arch/wasm/include/asm/park.h",
    "void kw_park_request(void);\n",
    "void kw_park_request(void);\n"
    "/* The gate's breakpoint: request a cycle that takes a snapshot. */\n"
    "void kw_park_request_snapshot(void);\n",
    "kw_park_request_snapshot",
    "park.h breakpoint request",
)
edit(
    tree / "arch/wasm/kernel/park.c",
    """void kw_park_request(void)
{
\tatomic_inc(&kw_park_req);
\twake_up(&kw_park_wait);
}
""",
    """void kw_park_request(void)
{
\tatomic_inc(&kw_park_req);
\twake_up(&kw_park_wait);
}

/*
 * The syscall gate's breakpoint: a snapshot cycle started by the kernel. The
 * host has the snapshot waiter armed (it cleared WASM_IRQ_SNAPSHOT so the guest
 * would not park early), so the cycle must take the snapshot, as the IRQ
 * handler's request does.
 */
void kw_park_request_snapshot(void)
{
\tWRITE_ONCE(kw_park_snap_req, 1);
\tkw_park_request();
}
""",
    "kw_park_request_snapshot(void)",
    "park.c breakpoint request",
)

# CONFIG_SMP: the generic header's prototype of arch_exit_to_user_mode_schedule
# expands through the arch's macro after the arch header declared the function
# non-static. The prototype is only for the schedule() fallback.
edit(
    tree / "include/linux/irq-entry-common.h",
    """static __always_inline void arch_exit_to_user_mode_schedule(void);

#ifndef arch_exit_to_user_mode_schedule
static __always_inline void arch_exit_to_user_mode_schedule(void)
{""",
    """/*
 * The prototype is for the fallback below: an architecture that defines the
 * macro provides its own declaration, and a static prototype of its function
 * here (it is not a schedule() wrapper) would be a second, conflicting one.
 */
#ifndef arch_exit_to_user_mode_schedule
static __always_inline void arch_exit_to_user_mode_schedule(void);
static __always_inline void arch_exit_to_user_mode_schedule(void)
{""",
    "The prototype is for the fallback below",
    "SMP schedule hook",
)
print("done")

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
print("  kwtrace.{h,c}: copied")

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

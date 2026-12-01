#!/usr/bin/env python3
"""Apply the armory kwtrace tap to an unkernel kernel tree."""
import pathlib
import shutil
import sys

tree = pathlib.Path(sys.argv[1]).resolve()
here = pathlib.Path(__file__).parent

assert (tree / "arch/wasm/kernel/traps.c").is_file(), f"not an unkernel kernel tree: {tree}"

shutil.copy(here / "kwtrace.h", tree / "arch/wasm/include/asm/kwtrace.h")
shutil.copy(here / "kwtrace.c", tree / "arch/wasm/kernel/kwtrace.c")

traps = tree / "arch/wasm/kernel/traps.c"
s = traps.read_text()
assert "#include <asm/kwtrace.h>" not in s
s = s.replace("#include <asm/kwprof.h>\n", "#include <asm/kwprof.h>\n#include <asm/kwtrace.h>\n", 1)

s = s.replace(
    """	regs->syscallno = nr;
	regs->cause = PT_CAUSE_SYSCALL;
""",
    """	regs->syscallno = nr;
	regs->cause = PT_CAUSE_SYSCALL;

	/* armory: the tap sees the user's arguments before a tracer edits them. */
	if (kw_trace_active())
		kw_trace_syscall_enter(regs, nr);
""",
    1,
)

old = """	/* False: skip the call and keep x0 (a tracer or seccomp may have set it). */
	if (syscall_enter_from_user_mode_randomize_stack(regs, &nr) &&
	    nr != NO_SYSCALL) {
		if (nr >= 0 && nr < NR_syscalls) {
			nr = array_index_nospec(nr, NR_syscalls);
			regs->user.x[0] = ((syscall_t)sys_call_table[nr])(regs);
		} else {
			regs->user.x[0] = -ENOSYS;
		}
	}

	syscall_exit_to_user_mode(regs);"""
new = """	bool ran = false;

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

	syscall_exit_to_user_mode(regs);"""
assert old in s
s = s.replace(old, new, 1)
traps.write_text(s)

mk = tree / "arch/wasm/kernel/Makefile"
s = mk.read_text()
assert "obj-y += prof.o" in s
s = s.replace("obj-y += prof.o\n", "obj-y += prof.o\nobj-y += kwtrace.o\n", 1)
mk.write_text(s)

top = tree / "arch/wasm/Makefile"
s = top.read_text()
assert "--export=kw_prof" in s
s = s.replace("--export=_end --export=kw_prof", "--export=_end --export=kw_prof --export=kw_trace", 1)
top.write_text(s)

print("applied to", tree)

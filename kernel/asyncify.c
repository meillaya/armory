// SPDX-License-Identifier: GPL-2.0-only
/*
 * Asyncify arena: guest RAM set aside for the host's per-task stack images.
 *
 * The stock kernel gives every task its own Wasm stack and lets a JSPI host
 * park it. Wasmtime has no JSPI, so the host instead saves the suspended
 * stack into guest memory at every switch and unwinds it (Binaryen Asyncify).
 * This arena is that memory.
 *
 * It is allocated while memblock is the only allocator: the range is marked
 * reserved and removed from the free area before paging_init(), so neither
 * the page allocator, a slab, a vmalloc area nor a user mapping can ever
 * claim it. The host learns the base and size from the two exported symbols
 * (both are plain variables; the module's exported globals carry their
 * addresses, and the host reads the values from linear memory).
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/memblock.h>
#include <linux/sizes.h>

#include <asm/asyncify.h>
#include <asm/page.h>

unsigned long kw_asyncify_arena;
unsigned long kw_asyncify_bytes;

void __init kw_asyncify_arena_setup(void)
{
	const phys_addr_t bytes = (phys_addr_t)CONFIG_KW_ASYNCIFY_MIB * SZ_1M;
	phys_addr_t base;

	/*
	 * 256 KiB alignment: the host lays the arena out in 256 KiB strides
	 * with a 4 KiB guard after each task's image.
	 */
	base = memblock_phys_alloc_range(bytes, SZ_256K, memory_start, memory_end);
	if (!base) {
		pr_err("kw: no %lu MiB free for the asyncify arena\n",
		       (unsigned long)CONFIG_KW_ASYNCIFY_MIB);
		return;
	}
	/*
	 * memblock_phys_alloc_range() already marks the range reserved and
	 * takes it out of the free lists; reserve again so the intent is
	 * explicit and a later tree change cannot turn the allocation into a
	 * plain reservation. Overlapping the same range is merged.
	 */
	memblock_reserve(base, bytes);

	kw_asyncify_arena = (unsigned long)__va(base);
	kw_asyncify_bytes = (unsigned long)bytes;

	pr_info("kw: asyncify arena %lu MiB at 0x%lx (strides 256 KiB)\n",
		(unsigned long)(bytes >> 20), kw_asyncify_arena);
}

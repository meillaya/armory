/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The Asyncify arena: guest RAM the host saves task stacks into.
 *
 * A JSPI host parks a Wasm stack at each task switch. A host without JSPI
 * (Wasmtime + Binaryen Asyncify) instead writes the suspended stack into
 * guest memory and unwinds it; this arena is that memory. It is reserved
 * before the page allocator exists, so no allocation, page table or user
 * mapping can claim it.
 */
#ifndef _ASM_WASM_ASYNCIFY_H
#define _ASM_WASM_ASYNCIFY_H

#include <linux/types.h>

#ifdef CONFIG_KW_ASYNCIFY
/* Linear addresses the host reads (the module exports the symbols). */
extern unsigned long kw_asyncify_arena;
extern unsigned long kw_asyncify_bytes;
void __init kw_asyncify_arena_setup(void);
#else
static inline void kw_asyncify_arena_setup(void) { }
#endif

#endif /* _ASM_WASM_ASYNCIFY_H */

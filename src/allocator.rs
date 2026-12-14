//! Global allocator for the module.
//!
//! All Rust heap memory of the module is allocated through `ValkeyModule_Alloc`
//! and released through `ValkeyModule_Free`, so that Valkey accounts for it in
//! `used_memory`, `maxmemory` and `MEMORY STATS`.
//!
//! `ValkeyModule_Alloc` only takes a size, while Rust allocations also carry an
//! alignment requirement. The allocator of the `valkey-module` crate
//! (`ValkeyAlloc`) rounds the size up to a multiple of the alignment and relies
//! on jemalloc's size classes to return a suitably aligned block. That does not
//! hold when Valkey is built with another allocator, for example with
//! `SANITIZER=address` or `MALLOC=libc`. tokio requests 128-byte aligned blocks,
//! and a misaligned block makes debug builds abort and is undefined behaviour in
//! release builds.
//!
//! This allocator guarantees the alignment with any allocator: requests with an
//! alignment that `ValkeyModule_Alloc` always satisfies are passed through
//! unchanged, larger alignments are served from a slightly larger block whose
//! start is moved forward to the next aligned address.

use std::alloc::{GlobalAlloc, Layout};
use std::ptr::null_mut;

use valkey_module::raw;

/// Alignment that `ValkeyModule_Alloc` guarantees on every platform. zmalloc
/// returns the pointer of the underlying malloc (aligned to at least
/// `2 * size_of::<usize>()`), or that pointer plus a `size_t` prefix on
/// platforms without `malloc_size`, which still leaves `size_of::<usize>()`
/// alignment: 8 bytes on 64-bit targets, 4 bytes on 32-bit targets.
const MIN_ALIGN: usize = std::mem::size_of::<usize>();

/// Space reserved in front of an over-aligned block, holding the distance back
/// to the start of the underlying allocation.
const HEADER: usize = std::mem::size_of::<usize>();

/// Allocates `layout` with the given backend, which only guarantees
/// `MIN_ALIGN`-byte alignment.
///
/// For larger alignments, `size + align + HEADER` bytes are requested and the
/// returned pointer is moved forward to the next address aligned to `align`
/// that leaves `HEADER` bytes in front of it. Those bytes store the offset back
/// to the start of the underlying allocation, which `free_aligned` reads.
#[inline]
unsafe fn alloc_aligned(layout: Layout, alloc: unsafe fn(usize) -> *mut u8) -> *mut u8 {
    if layout.align() <= MIN_ALIGN {
        return unsafe { alloc(layout.size()) };
    }

    let total = match layout
        .size()
        .checked_add(layout.align())
        .and_then(|n| n.checked_add(HEADER))
    {
        Some(total) => total,
        None => return null_mut(),
    };

    let base = unsafe { alloc(total) };
    if base.is_null() {
        return base;
    }

    // Distance from `base` to the first aligned address with room for the
    // header in front of it. At most `HEADER + align - 1`, so `size` bytes from
    // there still fit in `total`.
    let start = base as usize + HEADER;
    let offset = ((start + layout.align() - 1) & !(layout.align() - 1)) - base as usize;

    unsafe {
        let ptr = base.add(offset);
        // `ptr` is aligned to more than `MIN_ALIGN` (a multiple of
        // `align_of::<usize>()`), so `ptr - HEADER` is aligned for a usize.
        (ptr as *mut usize).sub(1).write(offset);
        ptr
    }
}

/// Releases a block allocated by `alloc_aligned` with the same `layout`.
#[inline]
unsafe fn free_aligned(ptr: *mut u8, layout: Layout, free: unsafe fn(*mut u8)) {
    if layout.align() <= MIN_ALIGN {
        unsafe { free(ptr) };
        return;
    }

    unsafe {
        let offset = (ptr as *const usize).sub(1).read();
        free(ptr.sub(offset));
    }
}

const ALLOCATOR_NOT_AVAILABLE: &[u8] = b"Critical error: the Valkey allocator isn't available.\n";

/// Aborts without allocating: the allocator is what is missing.
fn allocator_not_available() -> ! {
    use std::io::Write;
    let _ = std::io::stderr().write_all(ALLOCATOR_NOT_AVAILABLE);
    std::process::abort();
}

unsafe fn valkey_alloc(size: usize) -> *mut u8 {
    match unsafe { raw::RedisModule_Alloc } {
        Some(alloc) => unsafe { alloc(size).cast() },
        None => allocator_not_available(),
    }
}

unsafe fn valkey_free(ptr: *mut u8) {
    match unsafe { raw::RedisModule_Free } {
        Some(free) => unsafe { free(ptr.cast()) },
        None => allocator_not_available(),
    }
}

/// Global allocator that delegates to the Valkey allocator and honours the
/// requested alignment whatever allocator Valkey was built with.
///
/// With the `enable-system-alloc` feature (used by the unit tests, which run
/// without a Valkey server) it delegates to the system allocator instead.
#[derive(Copy, Clone, Default, Debug)]
pub struct AlignedValkeyAlloc;

unsafe impl GlobalAlloc for AlignedValkeyAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if cfg!(feature = "enable-system-alloc") {
            return unsafe { std::alloc::System.alloc(layout) };
        }
        unsafe { alloc_aligned(layout, valkey_alloc) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if cfg!(feature = "enable-system-alloc") {
            return unsafe { std::alloc::System.alloc_zeroed(layout) };
        }
        let ptr = unsafe { self.alloc(layout) };
        if !ptr.is_null() {
            unsafe { ptr.write_bytes(0, layout.size()) };
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if cfg!(feature = "enable-system-alloc") {
            return unsafe { std::alloc::System.dealloc(ptr, layout) };
        }
        unsafe { free_aligned(ptr, layout, valkey_free) }
    }

    // `realloc` keeps the default implementation (allocate, copy, free), which
    // is correct for both the pass-through and the over-aligned case.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::System;

    // Test backend that, like zmalloc with a size prefix, only guarantees
    // `MIN_ALIGN`: every pointer it returns is 8 bytes past a 16-byte boundary,
    // the worst case for the alignment logic.
    const PAD: usize = 16;

    unsafe fn test_alloc(size: usize) -> *mut u8 {
        let layout = Layout::from_size_align(size + PAD, PAD).unwrap();
        unsafe {
            let base = System.alloc(layout);
            assert!(!base.is_null());
            (base as *mut usize).write(size);
            base.add(PAD / 2)
        }
    }

    unsafe fn test_free(ptr: *mut u8) {
        unsafe {
            let base = ptr.sub(PAD / 2);
            let size = (base as *const usize).read();
            System.dealloc(base, Layout::from_size_align(size + PAD, PAD).unwrap());
        }
    }

    #[test]
    fn test_backend_is_only_8_byte_aligned() {
        unsafe {
            let ptr = test_alloc(64);
            assert_eq!(ptr as usize % 16, 8);
            test_free(ptr);
        }
    }

    #[test]
    fn allocations_honour_the_requested_alignment() {
        let aligns = [1, 2, 4, 8, 16, 32, 64, 128, 256, 4096];
        let sizes = [1, 7, 8, 63, 64, 100, 128, 1000, 4096, 10000];
        let mut live = Vec::new();

        for _ in 0..8 {
            for &align in &aligns {
                for &size in &sizes {
                    let layout = Layout::from_size_align(size, align).unwrap();
                    let ptr = unsafe { alloc_aligned(layout, test_alloc) };
                    assert!(!ptr.is_null());
                    assert_eq!(
                        ptr as usize % align,
                        0,
                        "size={size} align={align} returned a misaligned pointer"
                    );
                    // The whole block must be usable without touching the header.
                    unsafe { ptr.write_bytes(0xA5, size) };
                    live.push((ptr, layout));
                }
            }
        }

        for (ptr, layout) in live {
            unsafe {
                assert_eq!(*ptr, 0xA5);
                assert_eq!(*ptr.add(layout.size() - 1), 0xA5);
                free_aligned(ptr, layout, test_free);
            }
        }
    }

    // Test backend that places every block at a chosen offset within a
    // 4096-byte page, so that each `MIN_ALIGN` step relative to the largest
    // tested alignment is exercised, not only the offsets `System` happens to
    // return. The block is preceded by its total size and its distance from
    // the page-aligned base, which `shifted_free` reads.
    const W: usize = std::mem::size_of::<usize>();
    const PAGE: usize = 4096;

    thread_local! {
        // Offset added in front of the next block, a multiple of `MIN_ALIGN`.
        static SHIFT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        // Start address and size of the last block returned by `shifted_alloc`.
        static LAST: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }

    unsafe fn shifted_alloc(size: usize) -> *mut u8 {
        let lead = 2 * W + SHIFT.with(|s| s.get());
        let layout = Layout::from_size_align(lead + size, PAGE).unwrap();
        unsafe {
            let base = System.alloc(layout);
            assert!(!base.is_null());
            let ptr = base.add(lead);
            (ptr as *mut usize).sub(2).write(lead + size);
            (ptr as *mut usize).sub(1).write(lead);
            LAST.with(|l| l.set((ptr as usize, size)));
            ptr
        }
    }

    unsafe fn shifted_free(ptr: *mut u8) {
        unsafe {
            let total = (ptr as *const usize).sub(2).read();
            let lead = (ptr as *const usize).sub(1).read();
            System.dealloc(ptr.sub(lead), Layout::from_size_align(total, PAGE).unwrap());
        }
    }

    #[test]
    fn alignment_holds_for_every_backend_offset() {
        let aligns = [1, 2, 4, 8, 16, 32, 64, 128, 256, 4096];
        let sizes = [1, 100, 4096];

        for shift in (0..PAGE).step_by(MIN_ALIGN) {
            SHIFT.with(|s| s.set(shift));
            let backend_offset = (2 * W + shift) % PAGE;

            for &align in &aligns {
                for &size in &sizes {
                    let layout = Layout::from_size_align(size, align).unwrap();
                    unsafe {
                        let ptr = alloc_aligned(layout, shifted_alloc);
                        assert!(!ptr.is_null());
                        assert_eq!(
                            ptr as usize % align,
                            0,
                            "backend offset={backend_offset} size={size} align={align} \
                             returned a misaligned pointer"
                        );

                        // The block, and the header in front of an over-aligned
                        // block, must lie inside the backend allocation.
                        let (block, block_size) = LAST.with(|l| l.get());
                        let header = if align > MIN_ALIGN { HEADER } else { 0 };
                        assert!(
                            ptr as usize - header >= block,
                            "backend offset={backend_offset} size={size} align={align} \
                             header starts before the backend block"
                        );
                        assert!(
                            ptr as usize + size <= block + block_size,
                            "backend offset={backend_offset} size={size} align={align} \
                             block ends past the backend block"
                        );

                        ptr.write_bytes(0xA5, size);
                        free_aligned(ptr, layout, shifted_free);
                    }
                }
            }
        }
    }
}

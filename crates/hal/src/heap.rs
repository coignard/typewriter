// This file is part of typewriter.
//
// Copyright (c) 2026  René Coignard <contact@renecoignard.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Relaxed};

use linked_list_allocator::LockedHeap;

const PAGE: usize = 4096;

pub(crate) struct Heap {
    blocks: LockedHeap,
    start: AtomicPtr<u8>,
    size: AtomicUsize,
}

#[cfg_attr(target_os = "uefi", global_allocator)]
pub(crate) static HEAP: Heap = Heap {
    blocks: LockedHeap::empty(),
    start: AtomicPtr::new(null_mut()),
    size: AtomicUsize::new(0),
};

impl Heap {
    pub(crate) fn init(&self, memory: &'static mut [MaybeUninit<u8>]) {
        let mut blocks = self.blocks.lock();
        blocks.init_from_slice(memory);
        self.start.store(blocks.bottom(), Relaxed);
        self.size.store(blocks.size(), Relaxed);
    }

    pub(crate) fn size(&self) -> usize {
        self.size.load(Relaxed)
    }

    pub(crate) unsafe fn wipe(&self) {
        // SAFETY: the heap's own memory, and per the caller nothing uses it after.
        unsafe { self.start.load(Relaxed).write_bytes(0, self.size()) };
    }
}

// SAFETY: delegates to LockedHeap.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract.
        unsafe { self.blocks.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller: `ptr` is an unused block of `layout`.
        unsafe {
            ptr.write_bytes(0, layout.size());
            self.blocks.dealloc(ptr, layout);
        }
    }
}

#[repr(C, align(4096))]
struct Page([u8; PAGE]);

pub(crate) fn pages(count: usize) -> *mut u8 {
    Box::leak(Box::<[Page]>::new_zeroed_slice(count))
        .as_mut_ptr()
        .cast()
}

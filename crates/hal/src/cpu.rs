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

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count, _rdseed64_step, _rdtsc};
use core::iter;
use core::ops::Range;

use x86_64::VirtAddr;
use x86_64::instructions::random::RdRand;
use x86_64::instructions::segmentation::{CS, DS, ES, FS, GS, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::registers::model_specific::Msr;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable};
use x86_64::structures::tss::TaskStateSegment;

const PAGE: usize = 4096;
const IA32_DEBUG_INTERFACE: u32 = 0xC80;
const DEBUG_ENABLE: u64 = 1;
const KIB: usize = 1 << 10;
const MAIN_STACK: usize = 1024 * KIB;
const SPARE_STACK: usize = 64 * KIB;
const EXCEPTION_STACK: usize = 16 * KIB;
const EXCEPTION_STACKS: usize = 3;
const INTERRUPT_STACKS: usize = 7;
const RDRAND_ATTEMPTS: usize = 10;
const BASIC_LEAVES: u32 = 0x0;
pub(crate) const FEATURES: u32 = 0x1;
const EXTENDED_FEATURES: u32 = 0x7;
const EXTENDED_LEAVES: u32 = 0x8000_0000;
const EXTENDED_SIGNATURE: u32 = 0x8000_0001;
const SILICON_DEBUG: u32 = 1 << 11;
const HYPERVISOR: u32 = 1 << 31;
const RDSEED: u32 = 1 << 18;
const FIRST_SUBLEAF: u32 = 0;
const RDSEED_READY: i32 = 1;
const GIANT_PAGES: u32 = 1 << 26;

pub(crate) const NMI_STACK: u16 = 0;
pub(crate) const DOUBLE_FAULT_STACK: u16 = 1;
pub(crate) const MACHINE_CHECK_STACK: u16 = 2;

#[repr(C, align(4096))]
struct Stack<const N: usize> {
    guard: [u8; PAGE],
    bytes: [u8; N],
}

impl<const N: usize> Stack<N> {
    const fn new() -> Self {
        Self {
            guard: [0; PAGE],
            bytes: [0; N],
        }
    }
}

type ExceptionStack = Stack<EXCEPTION_STACK>;

static mut MAIN: Stack<MAIN_STACK> = Stack::new();
static mut SPARE: Stack<SPARE_STACK> = Stack::new();
static mut EXCEPTIONS: [ExceptionStack; EXCEPTION_STACKS] =
    [const { Stack::new() }; EXCEPTION_STACKS];
static mut TSS: TaskStateSegment = TaskStateSegment::new();
static mut GDT: GlobalDescriptorTable = GlobalDescriptorTable::new();

fn bytes<const N: usize>(stack: *mut Stack<N>) -> Range<usize> {
    let bottom = stack.addr() + PAGE;
    bottom..bottom + N
}

fn main_stack() -> Range<usize> {
    bytes(&raw mut MAIN)
}

fn spare_stack() -> Range<usize> {
    bytes(&raw mut SPARE)
}

fn exception_stacks() -> [Range<usize>; EXCEPTION_STACKS] {
    let first = (&raw mut EXCEPTIONS).cast::<ExceptionStack>();
    [NMI_STACK, DOUBLE_FAULT_STACK, MACHINE_CHECK_STACK]
        .map(|i| bytes(first.wrapping_add(i.into())))
}

fn other_stacks() -> impl Iterator<Item = Range<usize>> {
    exception_stacks().into_iter().chain([spare_stack()])
}

pub(crate) fn guard_pages() -> impl Iterator<Item = usize> {
    iter::once(main_stack())
        .chain(other_stacks())
        .map(|stack| stack.start - PAGE)
}

pub(crate) fn stack_top() -> usize {
    main_stack().end
}

pub fn tsc() -> u64 {
    // SAFETY: RDTSC is baseline x86_64.
    unsafe { _rdtsc() }
}

pub fn rdrand64() -> Option<u64> {
    let rdrand = RdRand::new()?;
    (0..RDRAND_ATTEMPTS).find_map(|_| rdrand.get_u64())
}

pub fn rdseed64() -> Option<u64> {
    if __cpuid(BASIC_LEAVES).eax < EXTENDED_FEATURES
        || __cpuid_count(EXTENDED_FEATURES, FIRST_SUBLEAF).ebx & RDSEED == 0
    {
        return None;
    }
    let mut value = 0;
    // SAFETY: CPUID reported RDSEED.
    (unsafe { _rdseed64_step(&mut value) } == RDSEED_READY).then_some(value)
}

pub(crate) fn has_giant_pages() -> bool {
    __cpuid(EXTENDED_LEAVES).eax >= EXTENDED_SIGNATURE
        && __cpuid(EXTENDED_SIGNATURE).edx & GIANT_PAGES != 0
}

pub fn in_vm() -> bool {
    __cpuid(FEATURES).ecx & HYPERVISOR != 0
}

pub(crate) fn debug_enabled() -> bool {
    if in_vm() || __cpuid(FEATURES).ecx & SILICON_DEBUG == 0 {
        return false;
    }
    // SAFETY: CPUID reported SDBG, so the MSR exists.
    unsafe { Msr::new(IA32_DEBUG_INTERFACE).read() & DEBUG_ENABLE != 0 }
}

pub(crate) fn flush_caches() {
    // SAFETY: WBINVD writes back before dropping.
    unsafe { asm!("wbinvd", options(nostack)) };
}

pub(crate) fn load_descriptors() {
    // SAFETY: once, interrupts off, before any use, with the same flat segments as the firmware's.
    unsafe {
        let mut stacks = [VirtAddr::zero(); INTERRUPT_STACKS];
        for (entry, stack) in stacks.iter_mut().zip(exception_stacks()) {
            *entry = VirtAddr::new(stack.end as u64);
        }
        (&raw mut TSS).as_mut_unchecked().interrupt_stack_table = stacks;
        let gdt = (&raw mut GDT).as_mut_unchecked();
        let code = gdt.append(Descriptor::kernel_code_segment());
        let data = gdt.append(Descriptor::kernel_data_segment());
        let task = gdt.append(Descriptor::tss_segment((&raw const TSS).as_ref_unchecked()));
        gdt.load();
        CS::set_reg(code);
        SS::set_reg(data);
        DS::set_reg(data);
        ES::set_reg(data);
        FS::set_reg(data);
        GS::set_reg(data);
        load_tss(task);
    }
}

fn rsp() -> usize {
    let rsp: usize;
    // SAFETY: reads RSP.
    unsafe { asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags)) };
    rsp
}

pub fn wipe_stack() {
    let stack = main_stack();
    if !(stack.start..=stack.end).contains(&rsp()) {
        // SAFETY: nothing runs on it.
        unsafe { (stack.start as *mut u8).write_bytes(0, stack.len()) };
        return;
    }
    // SAFETY: below RSP nothing is in use.
    unsafe {
        asm!(
            "mov rcx, rsp",
            "sub rcx, rdi",
            "xor eax, eax",
            "rep stosb",
            inout("rdi") stack.start => _,
            out("rcx") _,
            out("rax") _,
        );
    }
}

pub(crate) fn wipe_stack_then(next: extern "sysv64" fn(u64) -> !, argument: u64) -> ! {
    let stack = main_stack();
    // SAFETY: no return, and `next` runs on the spare stack.
    unsafe {
        asm!(
            "mov rsp, r8",
            "xor eax, eax",
            "rep stosb",
            "wbinvd",
            "mov rdi, r10",
            "call r9",
            "ud2",
            in("r8") spare_stack().end,
            in("r9") next,
            in("r10") argument,
            in("rdi") stack.start,
            in("rcx") stack.len(),
            options(noreturn),
        );
    }
}

pub(crate) fn wipe_other_stacks() {
    let rsp = rsp();
    for stack in other_stacks().filter(|stack| !(stack.start..=stack.end).contains(&rsp)) {
        // SAFETY: nothing runs on it.
        unsafe { (stack.start as *mut u8).write_bytes(0, stack.len()) };
    }
}

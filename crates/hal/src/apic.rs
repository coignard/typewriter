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

use core::arch::x86_64::__cpuid;
use core::arch::{asm, global_asm, naked_asm};
use core::hint::spin_loop;
use core::ops::Range;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

use x86_64::VirtAddr;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::PortWriteOnly;
use x86_64::registers::model_specific::{ApicBase, ApicBaseFlags};
use x86_64::structures::idt::InterruptDescriptorTable;

use crate::cpu::{self, tsc};
use crate::display;

const TIMER: u8 = 32;
pub(crate) const KEYBOARD: u8 = 33;
const SPURIOUS_VECTOR: u32 = 0xFF;

const LOCAL: usize = 0xFEE0_0000;
const ID: usize = 0x20;
const EOI: usize = 0xB0;
const SPURIOUS: usize = 0xF0;
const COMMAND_LOW: usize = 0x300;
const COMMAND_HIGH: usize = 0x310;
const LVT_TIMER: usize = 0x320;
const LVT_LINT1: usize = 0x360;
const INITIAL_COUNT: usize = 0x380;
const CURRENT_COUNT: usize = 0x390;
const DIVIDE_CONFIGURATION: usize = 0x3E0;
const APIC_ENABLED: u32 = 1 << 8;
const DIVIDE_BY_1: u32 = 0b1011;
const MASKED: u32 = 1 << 16;
const INIT_ALL_OTHERS: u32 = 0xC4500;
const STARTUP_ALL_OTHERS: u32 = 0xC4600;
const ID_SHIFT: u32 = 24;
const DESTINATION_SHIFT: u32 = 24;
const REDIRECTION_REGISTERS: u32 = 2;
const LAST_ENTRY_SHIFT: u32 = 16;
const LAST_ENTRY: u32 = 0xFF;
const REMAPPABLE: u32 = 1 << 16;
const INDEX_LOW: u16 = 0x7FFF;
const INDEX_LOW_SHIFT: u32 = 17;
const INDEX_HIGH_BIT: u16 = 15;
const INDEX_HIGH_SHIFT: u32 = 11;
const PIC_MASTER_DATA: u16 = 0x21;
const PIC_SLAVE_DATA: u16 = 0xA1;
const ALL_LINES: u8 = 0xFF;
const MONITOR_LEAF: u32 = 0x5;
const POWER_LEAF: u32 = 0x6;
const MONITOR: u32 = 1 << 3;
const ALWAYS_RUNNING_TIMER: u32 = 1 << 2;
const C1: u32 = 1;
const DEEPEST_C_STATE: u32 = 7;
const SUBSTATE_BITS: u32 = 4;
const SUBSTATES: u32 = 0xF;
const C_STATE_SHIFT: u32 = 4;
const MICROSECONDS_PER_SECOND: u64 = 1_000_000;
const MILLISECONDS_PER_SECOND: u64 = 1000;
const CALIBRATION_MICROSECONDS: u64 = 10_000;
const INIT_MICROSECONDS: u64 = 10_000;
const STARTUP_MICROSECONDS: u64 = 200;
const STACK_ALIGNMENT: i64 = 16;

const IO: usize = 0xFEC0_0000;
const IO_WINDOW: usize = 0x10;
const IO_VERSION: u32 = 0x01;
const IO_REDIRECTION: u32 = 0x10;
const I8042_PINS: [u32; 2] = [1, 12];

const PAGE: usize = 0x1000;
const HLT: u32 = u32::MAX;
const PARKED_HINT: usize = 0x80;
const PARKED_IDTR: usize = 0x88;
const PARKED_IVT: usize = 0x400;
const PAGE_SHIFT: usize = 12;
const PARAGRAPH_SHIFT: usize = 4;
const VECTORS: usize = 256;
const IVT_ENTRY: usize = 4;
const IVT_LIMIT: u16 = (VECTORS * IVT_ENTRY - 1) as u16;

static mut IDT: InterruptDescriptorTable = InterruptDescriptorTable::new();
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static APIC_HZ: AtomicU64 = AtomicU64::new(0);
static HINT: AtomicU32 = AtomicU32::new(HLT);
static MONITORED: AtomicU64 = AtomicU64::new(0);

global_asm!(
    ".code16",
    "PARK:",
    "cli",
    "mov ax, cs",
    "mov ds, ax",
    "mov ss, ax",
    "mov sp, {stack}",
    "lidt [{idtr}]",
    "2:",
    "mov ax, {hint}",
    "xor ecx, ecx",
    "xor edx, edx",
    "monitor",
    "mov eax, dword ptr [{hint}]",
    "mwait",
    "jmp 2b",
    "PARK_RETURN:",
    "iret",
    "PARK_END:",
    ".code64",
    stack = const PAGE,
    idtr = const PARKED_IDTR,
    hint = const PARKED_HINT,
);

unsafe extern "C" {
    static PARK: u8;
    static PARK_RETURN: u8;
    static PARK_END: u8;
}

pub(crate) fn registers() -> [Range<u64>; 2] {
    [LOCAL, IO].map(|base| base as u64..(base + PAGE) as u64)
}

fn local(register: usize) -> *mut u32 {
    (LOCAL + register) as *mut u32
}

fn io(register: u32) -> *mut u32 {
    // SAFETY: IOREGSEL only selects.
    unsafe { (IO as *mut u32).write_volatile(register) };
    (IO + IO_WINDOW) as *mut u32
}

fn mwait_hint() -> Option<u32> {
    if __cpuid(cpu::FEATURES).ecx & MONITOR == 0 {
        return None;
    }
    let substates = |state: u32| __cpuid(MONITOR_LEAF).edx >> (SUBSTATE_BITS * state) & SUBSTATES;
    let state = (C1..=DEEPEST_C_STATE)
        .rev()
        .find(|&s| substates(s) > 0)
        .unwrap_or(C1);
    Some((state - C1) << C_STATE_SHIFT | substates(state).saturating_sub(1))
}

pub fn tsc_hz() -> u64 {
    TSC_HZ.load(Relaxed)
}

pub(crate) fn spin_until(micros: u64, done: impl Fn() -> bool) -> bool {
    let ticks = micros.saturating_mul(tsc_hz() / MICROSECONDS_PER_SECOND);
    let start = tsc();
    while tsc() - start < ticks {
        if done() {
            return true;
        }
        spin_loop();
    }
    done()
}

pub(crate) fn start(tsc_hz: u64) {
    TSC_HZ.store(tsc_hz, Relaxed);
    let address = |handler: extern "sysv64" fn()| VirtAddr::from_ptr(handler as *const ());
    let fault = address(fault);
    // SAFETY: interrupts off and sole user, handlers fit their vectors, IST stacks are distinct.
    unsafe {
        let idt = (&raw mut IDT).as_mut_unchecked();
        idt.divide_error.set_handler_addr(fault);
        idt.debug.set_handler_addr(fault);
        idt.non_maskable_interrupt
            .set_handler_addr(fault)
            .set_stack_index(cpu::NMI_STACK);
        idt.breakpoint.set_handler_addr(fault);
        idt.overflow.set_handler_addr(fault);
        idt.bound_range_exceeded.set_handler_addr(fault);
        idt.invalid_opcode.set_handler_addr(fault);
        idt.device_not_available.set_handler_addr(fault);
        idt.double_fault
            .set_handler_addr(fault)
            .set_stack_index(cpu::DOUBLE_FAULT_STACK);
        idt.invalid_tss.set_handler_addr(fault);
        idt.segment_not_present.set_handler_addr(fault);
        idt.stack_segment_fault.set_handler_addr(fault);
        idt.general_protection_fault.set_handler_addr(fault);
        idt.page_fault.set_handler_addr(fault);
        idt.x87_floating_point.set_handler_addr(fault);
        idt.alignment_check.set_handler_addr(fault);
        idt.machine_check
            .set_handler_addr(fault)
            .set_stack_index(cpu::MACHINE_CHECK_STACK);
        idt.simd_floating_point.set_handler_addr(fault);
        idt.virtualization.set_handler_addr(fault);
        idt.cp_protection_exception.set_handler_addr(fault);
        idt.hv_injection_exception.set_handler_addr(fault);
        idt.vmm_communication_exception.set_handler_addr(fault);
        idt.security_exception.set_handler_addr(fault);
        for entry in idt.slice_mut(TIMER..) {
            entry.set_handler_addr(address(eoi));
        }
        idt[TIMER].set_handler_addr(address(timer));
        idt.load();
    }
    // SAFETY: masks both 8259 PICs.
    unsafe {
        PortWriteOnly::<u8>::new(PIC_MASTER_DATA).write(ALL_LINES);
        PortWriteOnly::<u8>::new(PIC_SLAVE_DATA).write(ALL_LINES);
    }
    // SAFETY: LAPIC at default base, leaves x2APIC via disabled, masks LINT1's unremapped NMIs.
    unsafe {
        let (base, flags) = ApicBase::read();
        if flags.contains(ApicBaseFlags::X2APIC_ENABLE) {
            ApicBase::write(
                base,
                flags - ApicBaseFlags::X2APIC_ENABLE - ApicBaseFlags::LAPIC_ENABLE,
            );
            ApicBase::write(base, flags - ApicBaseFlags::X2APIC_ENABLE);
        }
        local(SPURIOUS).write_volatile(APIC_ENABLED | SPURIOUS_VECTOR);
        local(LVT_LINT1).write_volatile(MASKED);
        local(DIVIDE_CONFIGURATION).write_volatile(DIVIDE_BY_1);
        local(LVT_TIMER).write_volatile(MASKED);
        local(INITIAL_COUNT).write_volatile(u32::MAX);
    }
    spin_until(CALIBRATION_MICROSECONDS, || false);
    // SAFETY: as above, and masks every I/O APIC pin.
    unsafe {
        let counted = u32::MAX - local(CURRENT_COUNT).read_volatile();
        let calibrations = MICROSECONDS_PER_SECOND / CALIBRATION_MICROSECONDS;
        APIC_HZ.store(u64::from(counted) * calibrations, Relaxed);
        local(LVT_TIMER).write_volatile(TIMER.into());
        local(INITIAL_COUNT).write_volatile(0);
        let last_pin = io(IO_VERSION).read_volatile() >> LAST_ENTRY_SHIFT & LAST_ENTRY;
        for pin in 0..=last_pin {
            io(IO_REDIRECTION + REDIRECTION_REGISTERS * pin).write_volatile(MASKED);
        }
    }
    route_keyboard(bsp_id() << DESTINATION_SHIFT, KEYBOARD.into());
    let deep = mwait_hint().filter(|_| __cpuid(POWER_LEAF).eax & ALWAYS_RUNNING_TIMER != 0);
    HINT.store(deep.unwrap_or(HLT), Relaxed);
}

pub(crate) fn bsp_id() -> u32 {
    // SAFETY: LAPIC ID register.
    unsafe { local(ID).read_volatile() >> ID_SHIFT }
}

fn route_keyboard(high: u32, low: u32) {
    for pin in I8042_PINS {
        // SAFETY: masked while the entry changes.
        unsafe {
            io(IO_REDIRECTION + REDIRECTION_REGISTERS * pin).write_volatile(MASKED);
            io(IO_REDIRECTION + REDIRECTION_REGISTERS * pin + 1).write_volatile(high);
            io(IO_REDIRECTION + REDIRECTION_REGISTERS * pin).write_volatile(low);
        }
    }
}

pub(crate) fn route_keyboard_remapped(entry: u16) {
    let low = u32::from(KEYBOARD) | u32::from(entry >> INDEX_HIGH_BIT & 1) << INDEX_HIGH_SHIFT;
    let high = u32::from(entry & INDEX_LOW) << INDEX_LOW_SHIFT | REMAPPABLE;
    route_keyboard(high, low);
}

pub(crate) unsafe fn park_others(page: *mut u8) {
    let Some(hint) = mwait_hint() else {
        return;
    };
    let code = (&raw const PARK).addr()..(&raw const PARK_END).addr();
    assert!(code.len() <= PARKED_HINT, "parking code too long");
    let back = ((&raw const PARK_RETURN).addr() - code.start) as u16;
    let segment = (page.addr() >> PARAGRAPH_SHIFT) as u16;
    // SAFETY: caller's free page < 1 MiB, with code, hint, IDTR, IVT and stack disjoint.
    unsafe {
        page.copy_from_nonoverlapping(code.start as *const u8, code.len());
        page.add(PARKED_HINT).cast::<u32>().write(hint);
        page.add(PARKED_IDTR)
            .cast::<u16>()
            .write_unaligned(IVT_LIMIT);
        page.add(PARKED_IDTR + size_of::<u16>())
            .cast::<u32>()
            .write_unaligned((page.addr() + PARKED_IVT) as u32);
        for vector in 0..VECTORS {
            let gate = page.add(PARKED_IVT + IVT_ENTRY * vector).cast::<u16>();
            gate.write(back);
            gate.add(1).write(segment);
        }
    }
    let startup = STARTUP_ALL_OTHERS | (page.addr() >> PAGE_SHIFT) as u32;
    let commands = [
        (INIT_ALL_OTHERS, INIT_MICROSECONDS),
        (startup, STARTUP_MICROSECONDS),
        (startup, STARTUP_MICROSECONDS),
    ];
    for (command, micros) in commands {
        // SAFETY: INIT-SIPI-SIPI into the parking page.
        unsafe {
            local(COMMAND_HIGH).write_volatile(0);
            local(COMMAND_LOW).write_volatile(command);
        }
        spin_until(micros, || false);
    }
}

fn arm(milliseconds: u32) {
    let ticks = u64::from(milliseconds) * APIC_HZ.load(Relaxed) / MILLISECONDS_PER_SECOND;
    // SAFETY: LAPIC timer count.
    unsafe { local(INITIAL_COUNT).write_volatile(ticks.min(u32::MAX.into()) as u32) };
}

pub fn sleep(until: Option<u64>) {
    let count = until.map_or(0, |until| {
        let ticks = u128::from(until.saturating_sub(tsc())) * u128::from(APIC_HZ.load(Relaxed))
            / u128::from(tsc_hz());
        ticks.clamp(1, u32::MAX.into()) as u32
    });
    let hint = HINT.load(Relaxed);
    // SAFETY: timer armed first, STI's shadow covers HLT/MWAIT, handlers just acknowledge.
    unsafe {
        local(INITIAL_COUNT).write_volatile(count);
        if hint == HLT {
            interrupts::enable_and_hlt();
        } else {
            asm!(
                "monitor",
                "mov eax, {hint:e}",
                "sti",
                "mwait",
                hint = in(reg) hint,
                inout("rax") MONITORED.as_ptr() => _,
                in("ecx") 0,
                in("edx") 0,
                options(nostack),
            );
        }
    }
    interrupts::disable();
}

pub fn interruptible<T>(work: impl FnOnce() -> T) -> T {
    let Some(milliseconds) = display::next_delay() else {
        return work();
    };
    arm(milliseconds);
    interrupts::enable();
    let result = work();
    interrupts::disable();
    arm(0);
    result
}

#[unsafe(naked)]
extern "sysv64" fn timer() {
    naked_asm!(
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "cld",
        "call {}",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",
        sym tick,
    )
}

extern "sysv64" fn tick() {
    if let Some(milliseconds) = display::tick() {
        arm(milliseconds);
    }
    // SAFETY: LAPIC EOI.
    unsafe { local(EOI).write_volatile(0) };
}

#[unsafe(naked)]
extern "sysv64" fn eoi() {
    naked_asm!(
        "push rax",
        "mov eax, {}",
        "mov dword ptr [rax], 0",
        "pop rax",
        "iretq",
        const LOCAL + EOI,
    )
}

#[unsafe(naked)]
extern "sysv64" fn fault() {
    naked_asm!(
        "xor eax, eax",
        ".irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
        "pxor xmm\\i, xmm\\i",
        ".endr",
        "and rsp, {alignment}",
        "call {crash}",
        alignment = const -STACK_ALIGNMENT,
        crash = sym crash,
    )
}

extern "sysv64" fn crash() -> ! {
    panic!("CPU exception")
}

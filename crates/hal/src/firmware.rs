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

use uefi::runtime::{self, ResetType, VariableAttributes, VariableVendor};
use uefi::{CStr16, Status, cstr16, guid};

use crate::display::Framebuffer;
use crate::heap::HEAP;
use crate::{cipher, cpu, keyboard};

type Variable = (&'static CStr16, VariableVendor);

pub const ON: u8 = 1;
pub const OFF: u8 = 0;
const BLACK: u32 = 0x000000;
const NO_ARGUMENT: u64 = 0;

const OWN: VariableVendor = VariableVendor(guid!("ba4891b1-a3e9-43db-be9e-bdcd52656ee9"));
const MARKER: Variable = (cstr16!("TypewriterSaved"), OWN);
const SEAL: Variable = (cstr16!("TypewriterSeal"), OWN);
const SECURE_BOOT: Variable = (cstr16!("SecureBoot"), VariableVendor::GLOBAL_VARIABLE);
const SETUP_MODE: Variable = (cstr16!("SetupMode"), VariableVendor::GLOBAL_VARIABLE);
const PK: Variable = (cstr16!("PK"), VariableVendor::GLOBAL_VARIABLE);
const KEK: Variable = (cstr16!("KEK"), VariableVendor::GLOBAL_VARIABLE);
const DB: Variable = (cstr16!("db"), VariableVendor::IMAGE_SECURITY_DATABASE);
const MOR: Variable = (
    cstr16!("MemoryOverwriteRequestControl"),
    VariableVendor(guid!("e20939be-32d4-41be-a150-897f85d49829")),
);
const STORED: VariableAttributes = VariableAttributes::NON_VOLATILE
    .union(VariableAttributes::BOOTSERVICE_ACCESS)
    .union(VariableAttributes::RUNTIME_ACCESS);

pub struct SecureBoot {
    pub enabled: Option<u8>,
    pub setup_mode: Option<u8>,
    pub pk: Option<Box<[u8]>>,
    pub kek: Option<Box<[u8]>>,
    pub db: Option<Box<[u8]>>,
}

fn read((name, vendor): Variable) -> Option<Box<[u8]>> {
    runtime::get_variable_boxed(name, &vendor)
        .ok()
        .map(|(data, _)| data)
}

fn write((name, vendor): Variable, attributes: VariableAttributes, data: &[u8]) -> bool {
    runtime::set_variable(name, &vendor, attributes, data).is_ok()
}

pub(crate) fn secure_boot() -> SecureBoot {
    let byte = |variable| read(variable)?.first().copied();
    SecureBoot {
        enabled: byte(SECURE_BOOT),
        setup_mode: byte(SETUP_MODE),
        pk: read(PK),
        kek: read(KEK),
        db: read(DB),
    }
}

pub fn enroll(pk: &[u8], kek: &[u8], db: &[u8]) -> bool {
    let signed = STORED | VariableAttributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
    [(DB, db), (KEK, kek), (PK, pk)]
        .into_iter()
        .all(|(list, update)| write(list, signed, update))
}

pub fn marker() -> Option<Box<[u8]>> {
    read(MARKER)
}

pub fn write_marker(marker: &[u8]) -> bool {
    write(MARKER, STORED, marker)
}

pub(crate) fn seal() -> Option<Box<[u8]>> {
    read(SEAL)
}

pub fn write_seal(blob: &[u8]) -> bool {
    write(SEAL, STORED, blob)
}

pub(crate) fn request_memory_scrub(on: bool) -> bool {
    let (name, vendor) = MOR;
    runtime::variable_exists(name, &vendor) == Ok(true) && write(MOR, STORED, &[u8::from(on)])
}

fn wipe() {
    cipher::clear_key();
    // SAFETY: callers halt next, without the heap.
    unsafe { HEAP.wipe() };
    if let Some(screen) = Framebuffer::screen() {
        screen.fill(BLACK);
    }
    cpu::wipe_stack();
    cpu::wipe_other_stacks();
}

pub fn wipe_n_halt(show: impl FnOnce()) -> ! {
    wipe();
    show();
    cpu::wipe_stack_then(halt, NO_ARGUMENT)
}

extern "sysv64" fn halt(_: u64) -> ! {
    x86_64::instructions::interrupts::disable();
    cpu::wipe_other_stacks();
    cpu::flush_caches();
    keyboard::wait_for_ctrl_alt_del();
    runtime::reset(ResetType::SHUTDOWN, Status::ABORTED, None);
    halt_forever()
}

pub fn power_off() -> ! {
    reset(ResetType::SHUTDOWN)
}

pub fn reboot() -> ! {
    reset(ResetType::COLD)
}

fn reset(kind: ResetType) -> ! {
    wipe();
    cpu::wipe_stack_then(finish_reset, u64::from(kind.0))
}

extern "sysv64" fn finish_reset(kind: u64) -> ! {
    request_memory_scrub(false);
    runtime::reset(ResetType(kind as u32), Status::SUCCESS, None);
    halt_forever()
}

fn halt_forever() -> ! {
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

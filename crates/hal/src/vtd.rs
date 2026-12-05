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
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;
use core::slice;

use x86_64::align_down;

use crate::nvme::Nvme;
use crate::{apic, cpu, heap, pci};

const CAP: usize = 0x08;
const ECAP: usize = 0x10;
const GCMD: usize = 0x18;
const GSTS: usize = 0x1C;
const RTADDR: usize = 0x20;
const PMEN: usize = 0x64;
const IQH: usize = 0x80;
const IQT: usize = 0x88;
const IQA: usize = 0x90;
const IRTA: usize = 0xB8;
const TRANSLATION: u32 = 1 << 31;
const ROOT_TABLE_POINTER: u32 = 1 << 30;
const QUEUED_INVALIDATION: u32 = 1 << 26;
const INTERRUPT_REMAPPING: u32 = 1 << 25;
const INTERRUPT_TABLE_POINTER: u32 = 1 << 24;
const COMPATIBILITY_FORMAT: u32 = 1 << 23;
const SET_FAULT_LOG: u32 = 1 << 29;
const WRITE_BUFFER_FLUSH: u32 = 1 << 27;
const ONE_SHOT: u32 =
    ROOT_TABLE_POINTER | SET_FAULT_LOG | WRITE_BUFFER_FLUSH | INTERRUPT_TABLE_POINTER;
const PROTECTED_MEMORY: u32 = 1 << 31;
const PROTECTED_MEMORY_ON: u32 = 1;
const CAN_QUEUE: u64 = 1 << 1;
const CAN_REMAP_INTERRUPTS: u64 = 1 << 3;
const SAGAW_SHIFT: u64 = 8;
const SAGAW: u64 = 0x1F;
const FOUR_LEVELS: u64 = 2;
const THREE_LEVELS: u64 = 1;
const LEVELS_ABOVE_WIDTH: u64 = 2;
const ENTRY_HEADER: usize = 4;
const UNIT_FLAGS: usize = 4;
const UNIT_REGISTERS: usize = 8;
const UNIT_SCOPE: usize = 16;
const RESERVED_BASE: usize = 8;
const RESERVED_LIMIT: usize = 16;
const RESERVED_SCOPE: usize = 24;
const SCOPE_PATH: usize = 6;
const FUNCTION_BITS: u8 = 3;
const RSDP: usize = 36;
const RSDP_REVISION: usize = 15;
const ACPI_2: u8 = 2;
const XSDT_ADDRESS: usize = 24;
const XSDT_ENTRY: usize = 8;
const SIGNATURE: usize = 4;
const LENGTH: usize = 4;
const PAGE_SHIFT: u64 = 12;
const LEVEL_BITS: u64 = 9;
const INDEX: u64 = 0x1FF;
const DOMAIN_SHIFT: u64 = 8;
const CONTEXT_CACHE: u64 = 0x1;
const IOTLB: u64 = 0x2;
const INTERRUPT_ENTRY_CACHE: u64 = 0x4;
const WAIT_DESCRIPTOR: u64 = 0x5;
const GLOBAL: u64 = 1 << 4;
const STATUS_WRITE: u64 = 1 << 5;
const STATUS_DATA_SHIFT: u64 = 32;
const DONE: u32 = 1;
const DESCRIPTOR_SHIFT: u32 = 4;
const VECTOR_SHIFT: u64 = 16;
const DESTINATION_SHIFT: u64 = 40;
const TIMEOUT_MICROSECONDS: u64 = 1_000_000;
const FIRST_DOMAIN: u64 = 1;

const HEADER: usize = 36;
const DMAR_HEADER: usize = 48;
const HARDWARE_UNIT: u16 = 0;
const RESERVED_MEMORY: u16 = 1;
const INCLUDE_PCI_ALL: u8 = 1;
const ENDPOINT: u8 = 1;
const BRIDGE: u8 = 2;

const PAGE: usize = 4096;
const PRESENT: u64 = 1;
const READ_WRITE: u64 = 0b11;
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
const INVALIDATE_CONTEXTS: [u64; 2] = [CONTEXT_CACHE | GLOBAL, 0];
const INVALIDATE_IOTLB: [u64; 2] = [IOTLB | GLOBAL, 0];
const INVALIDATE_INTERRUPT_ENTRIES: [u64; 2] = [INTERRUPT_ENTRY_CACHE, 0];
const WAIT: u64 = WAIT_DESCRIPTOR | STATUS_WRITE | (DONE as u64) << STATUS_DATA_SHIFT;
const INTERRUPT_TABLE_SIZE: u64 = 7;
const KEYBOARD_ENTRY: u16 = 0;
const FAILED: &str = "VT-d configuration failed";
const NO_INTERRUPT_REMAPPING: &str = "No interrupt remapping";

pub(crate) struct Plan {
    units: Vec<Unit>,
    reserved: Vec<Reserved>,
}

impl Plan {
    pub(crate) fn find(rsdp: u64) -> Option<Self> {
        let mut rest = dmar(rsdp)?.get(DMAR_HEADER..)?;
        let (mut units, mut reserved) = (Vec::new(), Vec::new());
        while let [kind_low, kind_high, length_low, length_high, ..] = *rest {
            let kind = u16::from_le_bytes([kind_low, kind_high]);
            let length = usize::from(u16::from_le_bytes([length_low, length_high]));
            let entry = rest.get(..length).filter(|_| length >= ENTRY_HEADER)?;
            match kind {
                HARDWARE_UNIT if length >= UNIT_SCOPE => {
                    let registers = usize::try_from(u64_at(entry, UNIT_REGISTERS)?).ok()?;
                    // SAFETY: a DRHD unit's CAP and ECAP.
                    let (cap, ecap) = unsafe {
                        (
                            ((registers + CAP) as *const u64).read_volatile(),
                            ((registers + ECAP) as *const u64).read_volatile(),
                        )
                    };
                    units.push(Unit {
                        registers,
                        include_all: entry[UNIT_FLAGS] & INCLUDE_PCI_ALL != 0,
                        scope: scopes(&entry[UNIT_SCOPE..]),
                        cap,
                        ecap,
                    });
                }
                RESERVED_MEMORY if length >= RESERVED_SCOPE => reserved.push(Reserved {
                    memory: u64_at(entry, RESERVED_BASE)?
                        ..u64_at(entry, RESERVED_LIMIT)?.saturating_add(1),
                    scope: scopes(&entry[RESERVED_SCOPE..]),
                }),
                _ => {}
            }
            rest = &rest[length..];
        }
        Some(Self { units, reserved })
    }

    pub(crate) fn registers(&self) -> impl Iterator<Item = Range<u64>> {
        self.units
            .iter()
            .map(|unit| unit.registers as u64..(unit.registers + PAGE) as u64)
    }

    fn reach(&self, nvme: &Nvme) -> BTreeMap<u16, Vec<Range<u64>>> {
        let mut reach = BTreeMap::from([(nvme.device, Vec::from(nvme.dma_regions()))]);
        for region in &self.reserved {
            for &scope in &region.scope {
                if let Scope::Device(device) = scope {
                    reach.entry(device).or_default().push(region.memory.clone());
                }
            }
        }
        reach
    }
}

pub(crate) fn protect(plan: &Plan, nvme: &Nvme) -> Result<(), &'static str> {
    let units = &plan.units;
    if !units
        .iter()
        .any(|unit| unit.translates() && unit.covers(nvme.device, units))
    {
        return Err(FAILED);
    }
    if !units.iter().all(Unit::can_remap_interrupts) {
        return Err(NO_INTERRUPT_REMAPPING);
    }
    let reach = plan.reach(nvme);
    let roots = units
        .iter()
        .map(|unit| {
            unit.translates()
                .then(|| unit.root_table(&reach, units))
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let interrupts = interrupt_table();
    cpu::flush_caches();
    for (unit, root) in units.iter().zip(roots) {
        if let Some(root) = root {
            unit.translate(root)?;
        }
        unit.remap_interrupts(interrupts)?;
    }
    apic::route_keyboard_remapped(KEYBOARD_ENTRY);
    Ok(())
}

struct Unit {
    registers: usize,
    include_all: bool,
    scope: Vec<Scope>,
    cap: u64,
    ecap: u64,
}

impl Unit {
    fn read32(&self, register: usize) -> u32 {
        // SAFETY: this unit's register.
        unsafe { ((self.registers + register) as *const u32).read_volatile() }
    }

    fn write32(&self, register: usize, value: u32) {
        // SAFETY: as above.
        unsafe { ((self.registers + register) as *mut u32).write_volatile(value) }
    }

    fn write64(&self, register: usize, value: u64) {
        // SAFETY: as above.
        unsafe { ((self.registers + register) as *mut u64).write_volatile(value) }
    }

    fn covers(&self, device: u16, units: &[Unit]) -> bool {
        let named = |unit: &Unit| unit.scope.iter().any(|scope| scope.contains(device));
        named(self) || self.include_all && !units.iter().any(named)
    }

    fn translates(&self) -> bool {
        let display =
            |scope: &Scope| matches!(*scope, Scope::Device(device) if pci::is_display(device));
        self.include_all || !self.scope.iter().all(display)
    }

    fn can_remap_interrupts(&self) -> bool {
        self.ecap & CAN_QUEUE != 0 && self.ecap & CAN_REMAP_INTERRUPTS != 0
    }

    fn address_width(&self) -> Option<u64> {
        let supported = self.cap >> SAGAW_SHIFT & SAGAW;
        [FOUR_LEVELS, THREE_LEVELS]
            .into_iter()
            .find(|width| supported & 1 << width != 0)
    }

    fn set(&self, bit: u32, on: bool) -> Result<(), &'static str> {
        let current = self.read32(GSTS) & !ONE_SHOT;
        self.write32(GCMD, if on { current | bit } else { current & !bit });
        wait(|| (self.read32(GSTS) & bit != 0) == on)
    }

    fn invalidate(&self, descriptors: &[[u64; 2]]) -> Result<(), &'static str> {
        if self.read32(GSTS) & QUEUED_INVALIDATION != 0 {
            wait(|| self.read32(IQH) == self.read32(IQT))?;
            self.set(QUEUED_INVALIDATION, false)?;
        }
        let queue = heap::pages(1).cast::<[u64; 2]>();
        let done = Box::into_raw(Box::new(0_u32));
        let wait_for_them = [WAIT, done.addr() as u64];
        for (i, &descriptor) in descriptors.iter().chain([&wait_for_them]).enumerate() {
            // SAFETY: i < 3 < 256 entries.
            unsafe { queue.add(i).write_volatile(descriptor) };
        }
        self.write32(IQT, 0);
        self.write64(IQA, queue.addr() as u64);
        self.set(QUEUED_INVALIDATION, true)?;
        self.write32(IQT, (descriptors.len() as u32 + 1) << DESCRIPTOR_SHIFT);
        // SAFETY: leaked: a late write is harmless.
        wait(|| unsafe { done.read_volatile() } == DONE)
    }

    fn translate(&self, root: u64) -> Result<(), &'static str> {
        self.write64(RTADDR, root);
        self.set(ROOT_TABLE_POINTER, true)?;
        self.invalidate(&[INVALIDATE_CONTEXTS, INVALIDATE_IOTLB])?;
        self.set(TRANSLATION, true)?;
        if self.read32(PMEN) & PROTECTED_MEMORY != 0 {
            self.write32(PMEN, 0);
            wait(|| self.read32(PMEN) & PROTECTED_MEMORY_ON == 0)?;
        }
        Ok(())
    }

    fn remap_interrupts(&self, table: u64) -> Result<(), &'static str> {
        self.write64(IRTA, table);
        self.set(INTERRUPT_TABLE_POINTER, true)?;
        self.invalidate(&[INVALIDATE_INTERRUPT_ENTRIES])?;
        self.set(INTERRUPT_REMAPPING, true)?;
        self.set(COMPATIBILITY_FORMAT, false)
    }

    fn root_table(
        &self,
        reach: &BTreeMap<u16, Vec<Range<u64>>>,
        units: &[Unit],
    ) -> Result<u64, &'static str> {
        let width = self.address_width().ok_or(FAILED)?;
        let root = heap::pages(1).cast::<[u64; 2]>();
        let covered = reach
            .iter()
            .filter(|&(&device, _)| self.covers(device, units));
        for (domain, (&device, memory)) in (FIRST_DOMAIN..).zip(covered) {
            let [bus, function] = device.to_be_bytes().map(usize::from);
            // SAFETY: bus < 256 entries.
            let entry = unsafe { &mut *root.add(bus) };
            if entry[0] == 0 {
                entry[0] = heap::pages(1).addr() as u64 | PRESENT;
            }
            let contexts = (entry[0] & ADDRESS) as usize as *mut [u64; 2];
            let tables = page_tables(width + LEVELS_ABOVE_WIDTH, memory);
            let context = [tables | PRESENT, width | domain << DOMAIN_SHIFT];
            // SAFETY: devfn < 256 entries.
            unsafe { contexts.add(function).write(context) };
        }
        Ok(root.addr() as u64)
    }
}

struct Reserved {
    memory: Range<u64>,
    scope: Vec<Scope>,
}

#[derive(Clone, Copy)]
enum Scope {
    Device(u16),
    Buses(u8, u8),
}

impl Scope {
    fn contains(self, device: u16) -> bool {
        let [bus, _] = device.to_be_bytes();
        match self {
            Self::Device(named) => named == device,
            Self::Buses(first, last) => (first..=last).contains(&bus),
        }
    }
}

fn scopes(mut bytes: &[u8]) -> Vec<Scope> {
    let mut found = Vec::new();
    while let [kind, length, _, _, _, start_bus, ..] = *bytes {
        let length = usize::from(length);
        let Some(path) = bytes.get(SCOPE_PATH..length) else {
            break;
        };
        let (steps, _) = path.as_chunks::<2>();
        let last = steps.iter().fold(None, |bridge, &[device, function]| {
            let bus = bridge.map_or(start_bus, |bridge| pci::buses_behind(bridge).0);
            Some(u16::from_be_bytes([
                bus,
                device << FUNCTION_BITS | function,
            ]))
        });
        match (kind, last) {
            (ENDPOINT, Some(device)) => found.push(Scope::Device(device)),
            (BRIDGE, Some(bridge)) => {
                let (first, last) = pci::buses_behind(bridge);
                found.push(Scope::Buses(first, last));
            }
            _ => {}
        }
        bytes = &bytes[length..];
    }
    found
}

fn page_tables(levels: u64, memory: &[Range<u64>]) -> u64 {
    let root = heap::pages(1).cast::<u64>();
    let pages = memory
        .iter()
        .flat_map(|range| (align_down(range.start, PAGE as u64)..range.end).step_by(PAGE));
    for page in pages {
        let mut table = root;
        for level in (1..levels).rev() {
            let index = (page >> (PAGE_SHIFT + LEVEL_BITS * level) & INDEX) as usize;
            // SAFETY: index < 512 entries.
            let entry = unsafe { &mut *table.add(index) };
            if *entry == 0 {
                *entry = heap::pages(1).addr() as u64 | READ_WRITE;
            }
            table = (*entry & ADDRESS) as usize as *mut u64;
        }
        let index = (page >> PAGE_SHIFT & INDEX) as usize;
        // SAFETY: as above.
        unsafe { table.add(index).write(page | READ_WRITE) };
    }
    root.addr() as u64
}

fn interrupt_table() -> u64 {
    let table = heap::pages(1).cast::<[u64; 2]>();
    let keyboard = PRESENT
        | u64::from(apic::KEYBOARD) << VECTOR_SHIFT
        | u64::from(apic::bsp_id()) << DESTINATION_SHIFT;
    // SAFETY: KEYBOARD_ENTRY < 256 entries.
    unsafe { table.add(KEYBOARD_ENTRY.into()).write([keyboard, 0]) };
    table.addr() as u64 | INTERRUPT_TABLE_SIZE
}

fn wait(done: impl Fn() -> bool) -> Result<(), &'static str> {
    apic::spin_until(TIMEOUT_MICROSECONDS, done)
        .then_some(())
        .ok_or(FAILED)
}

fn dmar(rsdp: u64) -> Option<&'static [u8]> {
    let rsdp = acpi(rsdp, RSDP);
    if !rsdp.starts_with(b"RSD PTR ") || rsdp[RSDP_REVISION] < ACPI_2 {
        return None;
    }
    let xsdt = table(u64_at(rsdp, XSDT_ADDRESS)?).filter(|xsdt| xsdt.starts_with(b"XSDT"))?;
    xsdt[HEADER..]
        .as_chunks::<XSDT_ENTRY>()
        .0
        .iter()
        .map(|&entry| u64::from_le_bytes(entry))
        .filter(|&address| acpi(address, SIGNATURE) == b"DMAR")
        .find_map(table)
}

fn table(address: u64) -> Option<&'static [u8]> {
    let length = usize::try_from(u32_at(acpi(address, LENGTH + size_of::<u32>()), LENGTH)?).ok()?;
    let table = acpi(address, length);
    let sum = table.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
    (length >= HEADER && sum == 0).then_some(table)
}

fn acpi(address: u64, length: usize) -> &'static [u8] {
    // SAFETY: firmware-reserved ACPI memory, never written.
    unsafe { slice::from_raw_parts(address as usize as *const u8, length) }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

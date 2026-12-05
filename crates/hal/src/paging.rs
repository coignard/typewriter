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

use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use uefi::mem::memory_map::MemoryAttribute;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr3, Cr3Flags, Cr4, Cr4Flags};
use x86_64::registers::model_specific::{Efer, EferFlags, Msr};
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::structures::paging::{PageTable, PageTableFlags as Flags, PhysFrame};
use x86_64::{PhysAddr, VirtAddr, align_down, align_up};

use crate::cpu;

const IA32_PAT: u32 = 0x277;
const PAT_ENTRY_BITS: u64 = 8;
const PAT_WRITE_THROUGH: u64 = 0xFF << PAT_ENTRY_BITS;
const WRITE_COMBINING: u64 = 0x01;
const SMALL: u64 = 4096;
const MEDIUM: u64 = 2 << 20;
const GIANT: u64 = 1 << 30;
const ENTRIES: u64 = 512;
const TOP: u64 = ENTRIES * GIANT;
const GIANT_FROM: u64 = 4 * GIANT;
const CANONICAL_TOP_ENTRIES: usize = 256;
const SECTION_EXECUTE: u32 = 0x2000_0000;
const SECTION_WRITE: u32 = 0x8000_0000;
const POOL: usize = 256;
const PE_HEADER: usize = 0x3C;
const SECTION_COUNT: usize = 6;
const OPTIONAL_HEADER_SIZE: usize = 20;
const OPTIONAL_HEADER: usize = 24;
const SECTION_HEADER: usize = 40;
const VIRTUAL_SIZE: usize = 8;
const VIRTUAL_ADDRESS: usize = 12;
const CHARACTERISTICS: usize = 36;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Missing,
    Data,
    Code,
    ReadOnly,
    FirmwareCode,
    Framebuffer,
    Registers,
}

impl Kind {
    pub(crate) fn of_runtime(attributes: MemoryAttribute) -> Self {
        match (
            attributes.contains(MemoryAttribute::READ_ONLY),
            attributes.contains(MemoryAttribute::EXECUTE_PROTECT),
        ) {
            (true, false) => Self::Code,
            (true, true) => Self::ReadOnly,
            (false, true) => Self::Data,
            (false, false) => Self::FirmwareCode,
        }
    }

    fn refine(self, flags: Flags) -> Option<Flags> {
        match self {
            Self::Missing => None,
            Self::Data => Some(flags),
            Self::Code => Some(flags - Flags::WRITABLE - Flags::NO_EXECUTE),
            Self::ReadOnly => Some(flags - Flags::WRITABLE),
            Self::FirmwareCode => Some(flags - Flags::NO_EXECUTE),
            Self::Framebuffer => Some(flags | Flags::WRITE_THROUGH),
            Self::Registers => Some(flags | Flags::NO_CACHE | Flags::WRITE_THROUGH),
        }
    }
}

pub(crate) fn sections(base: u64, headers: &[u8]) -> Option<Vec<(Range<u64>, Kind)>> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(*headers.get(at..)?.first_chunk()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(*headers.get(at..)?.first_chunk()?));
    let pe = u32_at(PE_HEADER)? as usize;
    let count = u16_at(pe + SECTION_COUNT)?;
    let table = pe + OPTIONAL_HEADER + usize::from(u16_at(pe + OPTIONAL_HEADER_SIZE)?);
    let mut found = Vec::from([(base..base + SMALL, Kind::ReadOnly)]);
    for header in (0..usize::from(count)).map(|i| table + SECTION_HEADER * i) {
        let start = base + u64::from(u32_at(header + VIRTUAL_ADDRESS)?);
        let range = start..start + u64::from(u32_at(header + VIRTUAL_SIZE)?);
        let flags = u32_at(header + CHARACTERISTICS)?;
        if flags & SECTION_EXECUTE != 0 {
            found.push((range, Kind::Code));
        } else if flags & SECTION_WRITE == 0 {
            found.push((range, Kind::ReadOnly));
        }
    }
    Some(found)
}

struct Layout(Vec<(u64, Flags)>);

impl Layout {
    fn new(mut regions: Vec<(Range<u64>, Kind)>) -> Self {
        regions.push((0..SMALL, Kind::Missing));
        for (range, _) in &mut regions {
            *range = align_down(range.start, SMALL)..align_up(range.end, SMALL);
        }
        let mut starts: Vec<u64> = regions
            .iter()
            .flat_map(|(range, _)| [range.start, range.end])
            .collect();
        starts.sort_unstable();
        let mut runs: Vec<(u64, Flags)> = starts
            .into_iter()
            .map(|start| (start, flags_at(&regions, start)))
            .collect();
        runs.dedup_by_key(|(_, flags)| *flags);
        Self(runs)
    }

    fn flags(&self, range: &Range<u64>) -> Option<Flags> {
        let before_end = self.0.partition_point(|&(start, _)| start < range.end);
        let &(start, flags) = self.0[..before_end].last()?;
        (start <= range.start).then_some(flags)
    }
}

fn flags_at(regions: &[(Range<u64>, Kind)], address: u64) -> Flags {
    let mut holding = regions
        .iter()
        .filter(|(range, _)| range.contains(&address))
        .peekable();
    if holding.peek().is_none() {
        return Flags::empty();
    }
    let data = Flags::PRESENT | Flags::WRITABLE | Flags::NO_EXECUTE;
    holding
        .try_fold(data, |flags, (_, kind)| kind.refine(flags))
        .unwrap_or(Flags::empty())
}

static mut TABLES: [PageTable; POOL] = [const { PageTable::new() }; POOL];
static USED: AtomicUsize = AtomicUsize::new(0);

fn table() -> &'static mut PageTable {
    let index = USED.fetch_add(1, Relaxed);
    assert!(index < POOL, "page-table pool exhausted");
    // SAFETY: index < POOL, handed out once.
    unsafe { &mut *(&raw mut TABLES).cast::<PageTable>().add(index) }
}

fn address(table: &PageTable) -> PhysAddr {
    PhysAddr::new(VirtAddr::from_ptr(table).as_u64())
}

fn map(entry: &mut PageTableEntry, layout: &Layout, range: Range<u64>) {
    let page_size = match range.end - range.start {
        SMALL => Some(Flags::empty()),
        MEDIUM => Some(Flags::HUGE_PAGE),
        GIANT if range.start >= GIANT_FROM && cpu::has_giant_pages() => Some(Flags::HUGE_PAGE),
        _ => None,
    };
    match (layout.flags(&range), page_size) {
        (Some(flags), _) if flags.is_empty() => {}
        (Some(flags), Some(page_size)) => {
            entry.set_addr(PhysAddr::new(range.start), flags | page_size);
        }
        _ => {
            let below = table();
            let step = (range.end - range.start) / ENTRIES;
            for (i, child) in (0..).zip(below.iter_mut()) {
                let start = range.start + i * step;
                map(child, layout, start..start + step);
            }
            entry.set_addr(address(below), Flags::PRESENT | Flags::WRITABLE);
        }
    }
}

pub(crate) fn activate(regions: Vec<(Range<u64>, Kind)>) {
    let layout = Layout::new(regions);
    let top = table();
    for (i, entry) in (0..).zip(top.iter_mut().take(CANONICAL_TOP_ENTRIES)) {
        map(entry, &layout, i * TOP..(i + 1) * TOP);
    }
    let frame = PhysFrame::containing_address(address(top));
    // SAFETY: PWT means WC and NXE is on before the map, which covers all we touch, the PGE
    // toggle flushes stale globals and WP only adds faults.
    unsafe {
        let mut pat = Msr::new(IA32_PAT);
        pat.write(pat.read() & !PAT_WRITE_THROUGH | WRITE_COMBINING << PAT_ENTRY_BITS);
        Efer::update(|flags| flags.insert(EferFlags::NO_EXECUTE_ENABLE));
        Cr3::write(frame, Cr3Flags::empty());
        let cr4 = Cr4::read();
        Cr4::write(cr4 - Cr4Flags::PAGE_GLOBAL);
        Cr4::write(cr4);
        Cr0::update(|flags| flags.insert(Cr0Flags::WRITE_PROTECT));
    }
    cpu::flush_caches();
}

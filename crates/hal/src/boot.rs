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
use core::arch::asm;
use core::ops::{Range, RangeInclusive};
use core::slice;
use core::time::Duration;

use uefi::boot::{self, AllocateType, LoadImageSource, MemoryType};
use uefi::fs::FileSystem;
use uefi::mem::memory_map::{MemoryDescriptor, MemoryMap};
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::proto::device_path::{DeviceSubType, LoadedImageDevicePath};
use uefi::proto::loaded_image::LoadedImage;
use uefi::table::cfg::ConfigTableEntry;
use uefi::{CStr16, cstr16};
use x86_64::instructions::interrupts;

use crate::display::{self, Framebuffer};
use crate::heap::HEAP;
use crate::nvme::Nvme;
use crate::paging::{self, Kind};
use crate::{apic, cpu, firmware, keyboard, pci, tpm, vtd};

const IMAGE: &CStr16 = cstr16!("\\EFI\\BOOT\\BOOTX64.EFI");
const PAGE: u64 = 4096;
const BELOW_1_MIB: u64 = 0xF_FFFF;
const CALIBRATION_MILLISECONDS: u64 = 100;
const MILLISECONDS_PER_SECOND: u64 = 1000;
const ATTRIBUTES_FIELDS: usize = 4;
const ATTRIBUTES_HEADER: u64 = (ATTRIBUTES_FIELDS * size_of::<u32>()) as u64;
const ATTRIBUTES_VERSIONS: RangeInclusive<u32> = 1..=2;

pub struct Machine {
    pub framebuffer: Framebuffer,
    pub disk: Result<Nvme, &'static str>,
    pub image: Option<&'static [u8]>,
    pub image_verified: bool,
    pub stick: bool,
    pub secure_boot: firmware::SecureBoot,
    pub memory_scrub: bool,
    pub heap_bytes: usize,
    pub debug_enabled: bool,
    pub tpm: tpm::Check,
}

pub fn start(run: fn(Machine) -> !) -> ! {
    // SAFETY: our stack for good, and sysv64 `begin` takes `run` in RDI.
    unsafe {
        asm!(
            "mov rsp, {}",
            "call {}",
            in(reg) cpu::stack_top(),
            sym begin,
            in("rdi") run,
            options(noreturn),
        )
    }
}

#[expect(improper_ctypes_definitions)]
extern "sysv64" fn begin(run: fn(Machine) -> !) -> ! {
    let start = cpu::tsc();
    boot::stall(Duration::from_millis(CALIBRATION_MILLISECONDS));
    let tsc_hz = (cpu::tsc() - start) * (MILLISECONDS_PER_SECOND / CALIBRATION_MILLISECONDS);
    let heap_bytes = take_largest_free_memory();
    let framebuffer = framebuffer().expect("a framebuffer");
    // SAFETY: boot services still run.
    unsafe { display::full_brightness() };
    let stick = from_stick();
    let secure_boot = firmware::secure_boot();
    let image = image().map(|image| &*image.leak());
    let image_verified = secure_boot.enabled == Some(firmware::ON)
        && secure_boot.setup_mode == Some(firmware::OFF)
        && image.is_some_and(verified);
    let tpm = tpm::check(firmware::seal().as_deref());
    let memory_scrub = firmware::request_memory_scrub(true);
    let rsdp = config_table(ConfigTableEntry::ACPI2_GUID);
    let sections = own_sections().unwrap_or_default();
    let runtime = runtime_attributes();
    let low_page = boot::allocate_pages(
        AllocateType::MaxAddress(BELOW_1_MIB),
        MemoryType::LOADER_DATA,
        1,
    );
    // SAFETY: no protocol open, no boot services after.
    let memory = unsafe { boot::exit_boot_services(None) };
    interrupts::disable();
    pci::stop_bus_masters();
    cpu::load_descriptors();
    apic::start(tsc_hz);
    if let Ok(page) = low_page {
        // SAFETY: our free page < 1 MiB.
        unsafe { apic::park_others(page.as_ptr()) };
    }
    let plan = rsdp.and_then(vtd::Plan::find);
    let disk = Nvme::locate();
    let mut regions: Vec<(Range<u64>, Kind)> = memory
        .entries()
        .map(|d| (pages_of(d), Kind::Data))
        .collect();
    let registers = apic::registers()
        .into_iter()
        .chain(plan.iter().flat_map(vtd::Plan::registers))
        .chain(disk.iter().map(Nvme::registers));
    regions.extend(registers.map(|range| (range, Kind::Registers)));
    regions.push((framebuffer.range(), Kind::Framebuffer));
    regions.extend(
        memory
            .entries()
            .filter(|d| d.ty == MemoryType::RUNTIME_SERVICES_CODE)
            .map(pages_of)
            .filter(|code| !described(code, &runtime))
            .map(|code| (code, Kind::FirmwareCode)),
    );
    regions.extend(runtime);
    regions.extend(sections);
    regions.extend(cpu::guard_pages().map(|page| (page as u64..page as u64 + PAGE, Kind::Missing)));
    paging::activate(regions);
    keyboard::start();
    let disk = start_disk(disk, plan.as_ref());
    run(Machine {
        framebuffer,
        disk,
        image,
        image_verified,
        stick,
        secure_boot,
        memory_scrub,
        heap_bytes,
        debug_enabled: cpu::debug_enabled(),
        tpm,
    })
}

fn pages_of(descriptor: &MemoryDescriptor) -> Range<u64> {
    descriptor.phys_start..descriptor.phys_start + descriptor.page_count * PAGE
}

fn take_largest_free_memory() -> usize {
    let map = boot::memory_map(MemoryType::LOADER_DATA).expect("a memory map");
    let largest = map
        .entries()
        .filter(|d| d.ty == MemoryType::CONVENTIONAL)
        .max_by_key(|d| d.page_count)
        .expect("free memory");
    let pages = largest.page_count as usize;
    let start = boot::allocate_pages(
        AllocateType::Address(largest.phys_start),
        MemoryType::LOADER_DATA,
        pages,
    )
    .expect("the largest free region");
    // SAFETY: just allocated, ours alone.
    let memory = unsafe { slice::from_raw_parts_mut(start.as_ptr().cast(), pages * PAGE as usize) };
    HEAP.init(memory);
    HEAP.size()
}

fn config_table(guid: uefi::Guid) -> Option<u64> {
    uefi::system::with_config_table(|entries| {
        entries
            .iter()
            .find(|entry| entry.guid == guid)
            .map(|entry| entry.address as u64)
    })
}

fn runtime_attributes() -> Vec<(Range<u64>, Kind)> {
    let Some(table) = config_table(ConfigTableEntry::MEMORY_ATTRIBUTES_GUID) else {
        return Vec::new();
    };
    // SAFETY: EFI_MEMORY_ATTRIBUTES_TABLE's header.
    let [version, count, size, _] =
        unsafe { (table as *const [u32; ATTRIBUTES_FIELDS]).read_unaligned() };
    if !ATTRIBUTES_VERSIONS.contains(&version) || (size as usize) < size_of::<MemoryDescriptor>() {
        return Vec::new();
    }
    (0..u64::from(count))
        .map(|i| {
            let descriptor =
                (table + ATTRIBUTES_HEADER + i * u64::from(size)) as *const MemoryDescriptor;
            // SAFETY: i < count entries.
            unsafe { descriptor.read_unaligned() }
        })
        .filter(|d| {
            d.ty == MemoryType::RUNTIME_SERVICES_CODE || d.ty == MemoryType::RUNTIME_SERVICES_DATA
        })
        .map(|d| (pages_of(&d), Kind::of_runtime(d.att)))
        .collect()
}

fn described(code: &Range<u64>, runtime: &[(Range<u64>, Kind)]) -> bool {
    let covered: u64 = runtime
        .iter()
        .map(|(range, _)| {
            range
                .end
                .min(code.end)
                .saturating_sub(range.start.max(code.start))
        })
        .sum();
    covered >= code.end - code.start
}

fn start_disk(disk: Option<Nvme>, plan: Option<&vtd::Plan>) -> Result<Nvme, &'static str> {
    let nvme = disk.ok_or("No disk")?;
    vtd::protect(plan.ok_or("No VT-d")?, &nvme)?;
    nvme.start().ok_or("No disk")
}

fn framebuffer() -> Option<Framebuffer> {
    let handle = boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let mut gop = boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let mode = gop.current_mode_info();
    let (width, height) = mode.resolution();
    let bgr = match mode.pixel_format() {
        PixelFormat::Bgr => true,
        PixelFormat::Rgb => false,
        _ => return None,
    };
    let base = gop.frame_buffer().as_mut_ptr().cast();
    // SAFETY: GOP's stride * height pixels stay mapped, and this runs once, before interrupts.
    Some(unsafe { Framebuffer::new(base, width, height, mode.stride(), bgr) })
}

fn from_stick() -> bool {
    boot::open_protocol_exclusive::<LoadedImageDevicePath>(boot::image_handle()).is_ok_and(|path| {
        !path
            .node_iter()
            .any(|node| node.sub_type() == DeviceSubType::MESSAGING_NVME_NAMESPACE)
    })
}

fn image() -> Option<Vec<u8>> {
    let volume = boot::get_image_file_system(boot::image_handle()).ok()?;
    FileSystem::new(volume).read(IMAGE).ok()
}

fn verified(image: &[u8]) -> bool {
    let source = LoadImageSource::FromBuffer {
        buffer: image,
        file_path: None,
    };
    boot::load_image(boot::image_handle(), source)
        .map(boot::unload_image)
        .is_ok()
}

fn own_sections() -> Option<Vec<(Range<u64>, Kind)>> {
    let loaded = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle()).ok()?;
    let (base, size) = loaded.info();
    // SAFETY: our image's headers, never written.
    let headers = unsafe { slice::from_raw_parts(base.cast::<u8>(), size.min(PAGE) as usize) };
    paging::sections(base as u64, headers)
}

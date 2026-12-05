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

use x86_64::instructions::port::{PortRead, PortReadOnly, PortWriteOnly};

const ADDRESS: u16 = 0xCF8;
const DATA: u16 = 0xCFC;
const ENABLE: u32 = 1 << 31;
const DEVICE_SHIFT: u32 = 8;
const BYTE_IN_DWORD: u8 = 3;
const NO_DEVICE: u16 = 0xFFFF;
const REVISION_BITS: u32 = 8;
const INTERFACE_BITS: u32 = 8;
const SUBCLASS_BITS: u32 = 8;
const BAR_FLAGS: u32 = 0xF;
const VENDOR: u8 = 0x00;
const COMMAND: u8 = 0x04;
const CLASS: u8 = 0x08;
const BAR0: u8 = 0x10;
const SECONDARY_BUS: u8 = 0x19;
const SUBORDINATE_BUS: u8 = 0x1A;
const BUS_MASTER: u16 = 1 << 2;
const DISPLAY: u32 = 0x03;
const PCI_BRIDGE: u32 = 0x06_04;

fn select(device: u16, register: u8) -> u16 {
    let address = ENABLE | u32::from(device) << DEVICE_SHIFT | u32::from(register & !BYTE_IN_DWORD);
    // SAFETY: CONFIG_ADDRESS only selects.
    unsafe { PortWriteOnly::new(ADDRESS).write(address) };
    DATA + u16::from(register & BYTE_IN_DWORD)
}

fn read<T: PortRead>(device: u16, register: u8) -> T {
    // SAFETY: header reads have no side effects.
    unsafe { PortReadOnly::new(select(device, register)).read() }
}

fn class(device: u16) -> u32 {
    read::<u32>(device, CLASS) >> REVISION_BITS
}

fn set_bus_master(device: u16, on: bool) {
    let command: u16 = read(device, COMMAND);
    if (command & BUS_MASTER != 0) != on {
        // SAFETY: BME off, or on behind the IOMMU.
        unsafe { PortWriteOnly::new(select(device, COMMAND)).write(command ^ BUS_MASTER) };
    }
}

fn present() -> impl Iterator<Item = u16> {
    (0..=u16::MAX).filter(|&device| read::<u16>(device, VENDOR) != NO_DEVICE)
}

pub(crate) fn find(matches: impl Fn(u16, u32) -> bool) -> Option<u16> {
    present().find(|&device| matches(read(device, VENDOR), class(device)))
}

pub(crate) fn bar64(device: u16) -> u64 {
    u64::from(read::<u32>(device, BAR0 + size_of::<u32>() as u8)) << u32::BITS
        | u64::from(read::<u32>(device, BAR0) & !BAR_FLAGS)
}

pub(crate) fn buses_behind(bridge: u16) -> (u8, u8) {
    (read(bridge, SECONDARY_BUS), read(bridge, SUBORDINATE_BUS))
}

pub(crate) fn is_display(device: u16) -> bool {
    class(device) >> (INTERFACE_BITS + SUBCLASS_BITS) == DISPLAY
}

pub(crate) fn stop_bus_masters() {
    for device in present().filter(|&device| !is_display(device)) {
        set_bus_master(device, false);
    }
}

pub(crate) fn enable_dma(device: u16) {
    let [bus, _] = device.to_be_bytes();
    for bridge in present().filter(|&bridge| class(bridge) >> INTERFACE_BITS == PCI_BRIDGE) {
        let (first, last) = buses_behind(bridge);
        if (first..=last).contains(&bus) {
            set_bus_master(bridge, true);
        }
    }
    set_bus_master(device, true);
}

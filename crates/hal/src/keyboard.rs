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

use core::hint::spin_loop;

use x86_64::instructions::port::{PortReadOnly, PortWriteOnly};

use crate::apic;

const DATA: u16 = 0x60;
const STATUS: u16 = 0x64;
const COMMAND: u16 = 0x64;
const OUTPUT_FULL: u8 = 1;
const INPUT_FULL: u8 = 1 << 1;
const FROM_MOUSE: u8 = 1 << 5;
const WRITE_CONFIGURATION: u8 = 0x60;
const CONFIGURATION: u8 = 0x67;
const TIMEOUT_MICROSECONDS: u64 = 500_000;

const RELEASED: u8 = 0x80;
const CTRL: u8 = 0x1D;
const ALT: u8 = 0x38;
const DELETE: u8 = 0x53;

fn status() -> u8 {
    // SAFETY: status reads have no effect.
    unsafe { PortReadOnly::new(STATUS).read() }
}

pub(crate) fn start() {
    for (port, byte) in [(COMMAND, WRITE_CONFIGURATION), (DATA, CONFIGURATION)] {
        apic::spin_until(TIMEOUT_MICROSECONDS, || status() & INPUT_FULL == 0);
        // SAFETY: sets only the i8042's configuration byte.
        unsafe { PortWriteOnly::new(port).write(byte) };
    }
    while poll().is_some() {}
}

pub fn poll() -> Option<u8> {
    loop {
        let status = status();
        if status & OUTPUT_FULL == 0 {
            return None;
        }
        // SAFETY: a byte is waiting, and reading takes it.
        let byte = unsafe { PortReadOnly::new(DATA).read() };
        if status & FROM_MOUSE == 0 {
            return Some(byte);
        }
    }
}

pub(crate) fn wait_for_ctrl_alt_del() {
    let (mut ctrl, mut alt) = (false, false);
    loop {
        let Some(byte) = poll() else {
            spin_loop();
            continue;
        };
        let pressed = byte & RELEASED == 0;
        match byte & !RELEASED {
            CTRL => ctrl = pressed,
            ALT => alt = pressed,
            DELETE if pressed && ctrl && alt => return,
            _ => {}
        }
    }
}

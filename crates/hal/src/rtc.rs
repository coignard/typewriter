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

use x86_64::instructions::port::{PortReadOnly, PortWriteOnly};

const INDEX: u16 = 0x70;
const DATA: u16 = 0x71;
const SECONDS: u8 = 0x00;
const MINUTES: u8 = 0x02;
const HOURS: u8 = 0x04;
const DAY: u8 = 0x07;
const MONTH: u8 = 0x08;
const YEAR: u8 = 0x09;
const STATUS_A: u8 = 0x0A;
const UPDATING: u8 = 1 << 7;
const CENTURY: u16 = 2000;
const DIGIT_BITS: u8 = 4;
const DIGIT: u8 = 0xF;
const DECIMAL: u8 = 10;

pub struct Time {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

fn read(register: u8) -> u8 {
    // SAFETY: reads a CMOS clock register.
    unsafe {
        PortWriteOnly::new(INDEX).write(register);
        PortReadOnly::new(DATA).read()
    }
}

pub fn now() -> Time {
    let reading = || {
        while read(STATUS_A) & UPDATING != 0 {}
        [SECONDS, MINUTES, HOURS, DAY, MONTH, YEAR].map(read)
    };
    let [second, minute, hour, day, month, year] = loop {
        let first = reading();
        if reading() == first {
            break first.map(|bcd| (bcd >> DIGIT_BITS) * DECIMAL + (bcd & DIGIT));
        }
    };
    Time {
        year: CENTURY + u16::from(year),
        month,
        day,
        hour,
        minute,
        second,
    }
}

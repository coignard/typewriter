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

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;
use core::str::FromStr;

const FILL: usize = 72;
const SINGLE_SPACING: f32 = 1.0;
const MAX_SPACING: f32 = 4.0;
const BLINK: u64 = 500;
const AUTOLOCK: u64 = 5;
const MAX_BLINK: u64 = 10_000;
const MAX_AUTOLOCK: u64 = 60;
const MAX_AUTOSHUTDOWN: u64 = 24 * 60;

pub struct Config {
    pub typewriter: bool,
    pub offset: isize,
    pub fill: usize,
    pub softwrap: bool,
    pub atblanks: bool,
    pub center: bool,
    pub spacing: f32,
    pub blink: u64,
    pub autolock: u64,
    pub autoshutdown: u64,
    pub atend: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            typewriter: true,
            offset: 0,
            fill: FILL,
            softwrap: true,
            atblanks: true,
            center: true,
            spacing: SINGLE_SPACING,
            blink: BLINK,
            autolock: AUTOLOCK,
            autoshutdown: 0,
            atend: false,
        }
    }
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verb = |on| if on { "set" } else { "unset" };
        writeln!(f, "{} typewriter", verb(self.typewriter))?;
        writeln!(f, "set offset {}", self.offset)?;
        writeln!(f, "set fill {}", self.fill)?;
        writeln!(f, "{} softwrap", verb(self.softwrap))?;
        writeln!(f, "{} atblanks", verb(self.atblanks))?;
        writeln!(f, "{} center", verb(self.center))?;
        writeln!(f, "set spacing {}", self.spacing)?;
        writeln!(f, "set blink {}", self.blink)?;
        writeln!(f, "set autolock {}", self.autolock)?;
        writeln!(f, "set autoshutdown {}", self.autoshutdown)?;
        writeln!(f, "{} atend", verb(self.atend))
    }
}

impl Config {
    pub fn parse(text: &str, columns: usize, rows: usize) -> Result<Self, String> {
        text.lines().try_fold(Self::default(), |config, line| {
            config
                .with(line, columns, rows)
                .ok_or_else(|| format!("Bad option: {}", line.trim()))
        })
    }

    fn with(mut self, line: &str, columns: usize, rows: usize) -> Option<Self> {
        let (code, _comment) = line.split_once('#').unwrap_or((line, ""));
        let words: Vec<&str> = code.split_whitespace().collect();
        let on = words.first() == Some(&"set");
        match words[..] {
            [] => {}
            ["set" | "unset", "typewriter"] => self.typewriter = on,
            ["set" | "unset", "softwrap"] => self.softwrap = on,
            ["set" | "unset", "atblanks"] => self.atblanks = on,
            ["set" | "unset", "center"] => self.center = on,
            ["set" | "unset", "atend"] => self.atend = on,
            ["set", "offset", value] => self.offset = number(value, offsets(rows))?,
            ["set", "fill", value] => self.fill = number(value, 1..=columns)?,
            ["set", "spacing", value] => {
                self.spacing = number(value, SINGLE_SPACING..=MAX_SPACING)?
            }
            ["set", "blink", value] => self.blink = number(value, 0..=MAX_BLINK)?,
            ["set", "autolock", value] => self.autolock = number(value, 1..=MAX_AUTOLOCK)?,
            ["set", "autoshutdown", value] => {
                self.autoshutdown = number(value, 0..=MAX_AUTOSHUTDOWN)?
            }
            _ => return None,
        }
        Some(self)
    }
}

fn number<T: FromStr + PartialOrd>(text: &str, range: RangeInclusive<T>) -> Option<T> {
    text.parse().ok().filter(|value| range.contains(value))
}

fn offsets(rows: usize) -> RangeInclusive<isize> {
    let above = rows / 2;
    let below = rows.saturating_sub(above + 1);
    let [above, below] = [above, below].map(|rows| isize::try_from(rows).unwrap_or(isize::MAX));
    -above..=below
}

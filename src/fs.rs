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

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ops::Range;

pub const MAX_PATH: usize = 255;
const BLOCK: usize = 512;
const END: usize = 2 * BLOCK;
const NAME: Range<usize> = 0..100;
const MODE: Range<usize> = 100..108;
const OWNER: Range<usize> = 108..116;
const GROUP: Range<usize> = 116..124;
const SIZE: Range<usize> = 124..136;
const TIME: Range<usize> = 136..148;
const CHECKSUM: Range<usize> = 148..156;
const CHECKSUM_DIGITS: Range<usize> = 148..155;
const TYPEFLAG: usize = 156;
const MAGIC: Range<usize> = 257..265;
const DEVICE_MAJOR: Range<usize> = 329..337;
const DEVICE_MINOR: Range<usize> = 337..345;
const OCTAL: u32 = 8;
const FILE: u8 = b'0';
const DIRECTORY: u8 = b'5';
const GLOBAL: u8 = b'g';
const EXTENDED: u8 = b'x';
const FILE_MODE: u64 = 0o600;
const DIRECTORY_MODE: u64 = 0o700;
const GENERATION: &str = "TYPEWRITER.generation";
const PAX_HEADER: &str = "././@PaxHeader";

#[derive(Debug, PartialEq)]
pub struct Entry {
    pub time: u64,
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Fs(BTreeMap<String, Entry>);

impl Fs {
    pub fn archive(&self, generation: u64) -> Option<Vec<u8>> {
        let records = record(GENERATION, &generation.to_string());
        let mut archive = member(PAX_HEADER, GLOBAL, 0, 0, &records)?;
        for (path, entry) in &self.0 {
            if !valid_path(path) {
                return None;
            }
            let (typeflag, mode, path, data) = match (path.strip_prefix('/')?, &entry.data) {
                (path, Some(data)) => (FILE, FILE_MODE, path.into(), &data[..]),
                (path, None) => (DIRECTORY, DIRECTORY_MODE, format!("{path}/"), &[][..]),
            };
            archive.extend(member(PAX_HEADER, EXTENDED, 0, 0, &record("path", &path))?);
            archive.extend(member(&path, typeflag, mode, entry.time, data)?);
        }
        archive.extend([0; END]);
        Some(archive)
    }

    pub fn unarchive(mut bytes: &[u8]) -> Option<(Self, u64)> {
        let (GLOBAL, _, records) = next(&mut bytes)? else {
            return None;
        };
        let generation = value(records, GENERATION)?.parse().ok()?;
        let mut fs = Self::default();
        while bytes != [0; END] {
            let (EXTENDED, _, records) = next(&mut bytes)? else {
                return None;
            };
            let path = format!("/{}", value(records, "path")?.trim_end_matches('/'));
            let (time, data) = match next(&mut bytes)? {
                (FILE, time, data) => (time, Some(data.to_vec())),
                (DIRECTORY, time, _) => (time, None),
                _ => return None,
            };
            fs.insert(path, Entry { time, data });
        }
        Some((fs, generation))
    }

    pub fn get(&self, path: &str) -> Option<&Entry> {
        self.0.get(path)
    }

    pub fn file(&self, path: &str) -> Option<&[u8]> {
        self.get(path)?.data.as_deref()
    }

    pub fn is_dir(&self, path: &str) -> bool {
        path == "/" || self.get(path).is_some_and(|entry| entry.data.is_none())
    }

    pub fn children(&self, dir: &str) -> impl Iterator<Item = (&str, &Entry)> {
        self.0
            .iter()
            .filter(move |(path, _)| parent(path) == dir)
            .map(|(path, entry)| (name(path), entry))
    }

    pub fn insert(&mut self, path: String, entry: Entry) {
        self.0.insert(path, entry);
    }

    pub fn remove(&mut self, path: &str) {
        self.0.remove(path);
    }
}

pub fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH
}

pub fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((parent, _)) => parent,
    }
}

pub fn name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

pub fn resolve(cwd: &str, input: &str) -> String {
    let base = if input.starts_with('/') { "" } else { cwd };
    let mut parts = Vec::new();
    for part in base.split('/').chain(input.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = bytes.split_at_checked(n)?;
    *bytes = tail;
    Some(head)
}

fn member(name: &str, typeflag: u8, mode: u64, time: u64, data: &[u8]) -> Option<Vec<u8>> {
    let mut header = [0; BLOCK];
    for (byte, c) in header[NAME].iter_mut().zip(name.chars()) {
        *byte = if c.is_ascii() { c as u8 } else { b'?' };
    }
    let size = data.len() as u64;
    for (field, value) in [
        (MODE, mode),
        (OWNER, 0),
        (GROUP, 0),
        (SIZE, size),
        (TIME, time),
        (DEVICE_MAJOR, 0),
        (DEVICE_MINOR, 0),
    ] {
        octal(&mut header[field], value)?;
    }
    header[CHECKSUM].fill(b' ');
    header[TYPEFLAG] = typeflag;
    header[MAGIC].copy_from_slice(b"ustar\x0000");
    let sum = header.iter().map(|&byte| u64::from(byte)).sum();
    octal(&mut header[CHECKSUM_DIGITS], sum)?;
    let mut member = [&header[..], data].concat();
    member.resize(member.len().next_multiple_of(BLOCK), 0);
    Some(member)
}

fn octal(field: &mut [u8], value: u64) -> Option<()> {
    let text = format!("{value:0width$o}\0", width = field.len() - 1);
    (text.len() == field.len()).then(|| field.copy_from_slice(text.as_bytes()))
}

fn record(keyword: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {keyword}={value}\n");
    let digits = |length: usize| length.to_string().len();
    let length = rest.len() + digits(rest.len() + digits(rest.len()));
    format!("{length}{rest}").into_bytes()
}

fn value<'a>(records: &'a [u8], keyword: &str) -> Option<&'a str> {
    let record = core::str::from_utf8(records).ok()?;
    let (length, rest) = record.split_once(' ')?;
    let (found, value) = rest.strip_suffix('\n')?.split_once('=')?;
    (length.parse() == Ok(record.len()) && found == keyword).then_some(value)
}

fn next<'a>(bytes: &mut &'a [u8]) -> Option<(u8, u64, &'a [u8])> {
    let header = take(bytes, BLOCK)?;
    let number = |field: &[u8]| {
        let digits = core::str::from_utf8(field)
            .ok()?
            .trim_end_matches(['\0', ' ']);
        u64::from_str_radix(digits, OCTAL).ok()
    };
    let size = usize::try_from(number(&header[SIZE])?).ok()?;
    let data = take(bytes, size.next_multiple_of(BLOCK))?;
    Some((header[TYPEFLAG], number(&header[TIME])?, &data[..size]))
}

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

use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};
use core::ops::Range;

use hal::firmware::{self, SecureBoot};
use sha2::{Digest, Sha256};
use uefi::guid;

pub struct Keys {
    pub pk: &'static [u8],
    pub kek: &'static [u8],
    pub db: &'static [u8],
    pub pk_auth: &'static [u8],
    pub kek_auth: &'static [u8],
    pub db_auth: &'static [u8],
}

#[cfg(all(owner_keys, feature = "insecure-dev"))]
compile_error!("an insecure build must not carry the owner's keys");

#[cfg(owner_keys)]
macro_rules! key {
    ($file:literal) => {
        include_bytes!(concat!(env!("TYPEWRITER_KEYS"), "/", $file))
    };
}

#[cfg(owner_keys)]
pub const KEYS: Option<Keys> = Some(Keys {
    pk: key!("PK.der"),
    kek: key!("KEK.der"),
    db: key!("db.der"),
    pk_auth: key!("PK.auth"),
    kek_auth: key!("KEK.auth"),
    db_auth: key!("db.auth"),
});

#[cfg(not(owner_keys))]
pub const KEYS: Option<Keys> = None;

pub const NAMES: [&str; 3] = ["PK", "KEK", "db"];

#[derive(Debug, PartialEq)]
pub enum Boot {
    Owned,
    Setup,
    Open(&'static str),
}

const X509: [u8; 16] = guid!("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").to_bytes();
const OWNER_GUID: usize = 16;
const LIST_HEADER: usize = 28;
const NO_SIGNATURE_HEADER: usize = 0;
const FINGERPRINT_ROW: usize = 16;
const FIELDS: usize = 5;

fn holds_only(list: &[u8], certificate: &[u8]) -> bool {
    let entry = OWNER_GUID + certificate.len();
    let sizes =
        [LIST_HEADER + entry, NO_SIGNATURE_HEADER, entry].map(|size| (size as u32).to_le_bytes());
    let header = [&X509[..], sizes.as_flattened()].concat();
    list.len() == LIST_HEADER + entry && list.starts_with(&header) && list.ends_with(certificate)
}

pub fn judge(secure_boot: &SecureBoot, owner: Option<&Keys>) -> Boot {
    let Some(owner) = owner else {
        return Boot::Open("No owner key");
    };
    if secure_boot.setup_mode == Some(firmware::ON) {
        return Boot::Setup;
    }
    if secure_boot.enabled != Some(firmware::ON) {
        return Boot::Open("Secure Boot disabled");
    }
    let lists = [
        (&secure_boot.pk, owner.pk),
        (&secure_boot.kek, owner.kek),
        (&secure_boot.db, owner.db),
    ];
    if !lists
        .into_iter()
        .all(|(list, certificate)| holds_only(list.as_deref().unwrap_or_default(), certificate))
    {
        return Boot::Open("Foreign keys detected");
    }
    Boot::Owned
}

pub fn describe(key: usize) -> Vec<String> {
    let Some(keys) = KEYS.as_ref() else {
        return Vec::new();
    };
    let certificate = [keys.pk, keys.kek, keys.db][key];
    let mut lines = vec![NAMES[key].into(), String::new()];
    for (name, value) in fields(certificate).into_iter().flatten() {
        lines.extend([format!("[{name}]"), value, String::new()]);
    }
    let fingerprint: Vec<String> = Sha256::digest(certificate)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    lines.push("[Fingerprint]".into());
    lines.extend(fingerprint.chunks(FINGERPRINT_ROW).map(|row| row.join(" ")));
    lines
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OID: u8 = 0x06;
const VERSION: u8 = 0xA0;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const MAX_SHORT_LENGTH: u8 = 0x7F;
const ONE_LENGTH_OCTET: u8 = 0x81;
const TWO_LENGTH_OCTETS: u8 = 0x82;
const COMMON_NAME: &[u8] = &[0x55, 4, 3];
const COUNTRY: &[u8] = &[0x55, 4, 6];
const LOCALITY: &[u8] = &[0x55, 4, 7];
const STATE: &[u8] = &[0x55, 4, 8];
const ORGANIZATION: &[u8] = &[0x55, 4, 10];
const ORGANIZATIONAL_UNIT: &[u8] = &[0x55, 4, 11];
const CENTURY_PIVOT: &[u8] = b"50";
const THIS_CENTURY: &str = "20";
const LAST_CENTURY: &str = "19";
const YEAR: Range<usize> = 0..4;
const MONTH: Range<usize> = 4..6;
const DAY: Range<usize> = 6..8;
const HOUR: Range<usize> = 8..10;
const MINUTE: Range<usize> = 10..12;
const SECOND: Range<usize> = 12..14;
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn fields(certificate: &[u8]) -> Option<[(&'static str, String); FIELDS]> {
    let (certificate, _) = element(SEQUENCE, certificate)?;
    let (tbs, _) = element(SEQUENCE, certificate)?;
    let tbs = element(VERSION, tbs).map_or(tbs, |(_, rest)| rest);
    let (serial, rest) = element(INTEGER, tbs)?;
    let (_, rest) = element(SEQUENCE, rest)?;
    let (issuer, rest) = element(SEQUENCE, rest)?;
    let (validity, rest) = element(SEQUENCE, rest)?;
    let (subject, _) = element(SEQUENCE, rest)?;
    let (not_before, rest) = time(validity)?;
    let (not_after, _) = time(rest)?;
    let serial: Vec<String> = serial.iter().map(|byte| format!("{byte:02X}")).collect();
    Some([
        ("Serial Number", serial.join(":")),
        ("Issuer", name(issuer)?),
        ("Subject", name(subject)?),
        ("Valid Not Before", not_before),
        ("Valid Not After", not_after),
    ])
}

fn element(tag: u8, bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[found, first], rest) = bytes.split_first_chunk()?;
    let (length, rest) = match first {
        0..=MAX_SHORT_LENGTH => (usize::from(first), rest),
        ONE_LENGTH_OCTET => rest
            .split_first()
            .map(|(&length, rest)| (usize::from(length), rest))?,
        TWO_LENGTH_OCTETS => {
            let (&length, rest) = rest.split_first_chunk()?;
            (usize::from(u16::from_be_bytes(length)), rest)
        }
        _ => return None,
    };
    (found == tag).then(|| rest.split_at_checked(length))?
}

fn name(mut names: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    while !names.is_empty() {
        let (set, rest) = element(SET, names)?;
        let (pair, _) = element(SEQUENCE, set)?;
        let (oid, value) = element(OID, pair)?;
        let (text, _) = element(*value.first()?, value)?;
        let key = match oid {
            COMMON_NAME => "CN",
            COUNTRY => "C",
            LOCALITY => "L",
            STATE => "ST",
            ORGANIZATION => "O",
            ORGANIZATIONAL_UNIT => "OU",
            _ => "?",
        };
        parts.push(format!("{key}={}", String::from_utf8_lossy(text)));
        names = rest;
    }
    Some(parts.join(", "))
}

fn time(bytes: &[u8]) -> Option<(String, &[u8])> {
    let (digits, rest, century) = match element(UTC_TIME, bytes) {
        Some((digits, rest)) => (
            digits,
            rest,
            if digits < CENTURY_PIVOT {
                THIS_CENTURY
            } else {
                LAST_CENTURY
            },
        ),
        None => element(GENERALIZED_TIME, bytes).map(|(digits, rest)| (digits, rest, ""))?,
    };
    let time = format!("{century}{}", core::str::from_utf8(digits).ok()?);
    let month = MONTHS.get(time.get(MONTH)?.parse::<usize>().ok()?.checked_sub(1)?)?;
    let day: u8 = time.get(DAY)?.parse().ok()?;
    let (hour, minute, second) = (time.get(HOUR)?, time.get(MINUTE)?, time.get(SECOND)?);
    let year = time.get(YEAR)?;
    Some((
        format!("{month} {day:>2} {hour}:{minute}:{second} {year} GMT"),
        rest,
    ))
}

#[cfg(test)]
mod tests {
    use hal::firmware::{OFF, ON};

    use super::*;

    const OWNER: Keys = Keys {
        pk: b"pk",
        kek: b"kek",
        db: b"db",
        pk_auth: b"",
        kek_auth: b"",
        db_auth: b"",
    };

    fn list(certificate: &[u8]) -> Vec<u8> {
        let entry = OWNER_GUID + certificate.len();
        let mut list = X509.to_vec();
        list.extend(((LIST_HEADER + entry) as u32).to_le_bytes());
        list.extend((NO_SIGNATURE_HEADER as u32).to_le_bytes());
        list.extend((entry as u32).to_le_bytes());
        list.extend([0; OWNER_GUID]);
        list.extend(certificate);
        list
    }

    fn enforcing(pk: &[u8], kek: &[u8], db: &[u8]) -> SecureBoot {
        SecureBoot {
            enabled: Some(ON),
            setup_mode: Some(OFF),
            pk: Some(pk.into()),
            kek: Some(kek.into()),
            db: Some(db.into()),
        }
    }

    #[test]
    fn trusts_nothing_but_the_owner() {
        let [pk, kek, db] = [OWNER.pk, OWNER.kek, OWNER.db].map(list);
        let (other, both) = (list(b"other"), [db.clone(), list(b"other")].concat());
        let owned = enforcing(&pk, &kek, &db);
        assert_eq!(judge(&owned, Some(&OWNER)), Boot::Owned);
        for db in [&other, &both] {
            assert_eq!(
                judge(&enforcing(&pk, &kek, db), Some(&OWNER)),
                Boot::Open("Foreign keys detected")
            );
        }
        assert_eq!(
            judge(&enforcing(&kek, &pk, &db), Some(&OWNER)),
            Boot::Open("Foreign keys detected"),
            "each list must hold its own certificate"
        );
        let off = SecureBoot {
            enabled: Some(OFF),
            ..enforcing(&pk, &kek, &db)
        };
        assert_eq!(
            judge(&off, Some(&OWNER)),
            Boot::Open("Secure Boot disabled")
        );
        let setup = SecureBoot {
            setup_mode: Some(ON),
            ..enforcing(&pk, &kek, &db)
        };
        assert_eq!(judge(&setup, Some(&OWNER)), Boot::Setup);
        assert_eq!(judge(&owned, None), Boot::Open("No owner key"));
    }
}

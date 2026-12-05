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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use hal::nvme::Nvme;
pub use hal::nvme::PAGE;

use crate::crypto::{self, Memory, Params, SALT};
use crate::fs::Fs;
use crate::openpgp::{self, S2k};

const SLOTS: u64 = 2;
const COPIES: u64 = 3;
const MIN_BUCKET: usize = 4 << 20;

#[derive(Debug, PartialEq)]
pub enum Error {
    Disk,
    Password,
    PasswordOrDisk,
    ReadOnly,
    Key,
    Full,
    Name,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Disk => "Disk error",
            Self::Password => "Login incorrect",
            Self::PasswordOrDisk => "Wrong password OR the disk failed to read",
            Self::ReadOnly => "Read-only file system",
            Self::Key => "The key in the CPU changed",
            Self::Full => "No space left on device",
            Self::Name => "File name too long",
        })
    }
}

pub trait Disk {
    fn pages(&self) -> u64;
    fn sector(&self) -> usize;
    fn read(&mut self, page: u64, data: &mut [u8]) -> Result<(), Error>;
    fn write(&mut self, page: u64, data: &[u8]) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
}

impl Disk for Nvme {
    fn pages(&self) -> u64 {
        self.pages
    }

    fn sector(&self) -> usize {
        self.sector
    }

    fn read(&mut self, page: u64, data: &mut [u8]) -> Result<(), Error> {
        Nvme::read(self, page, data).map_err(|_| Error::Disk)
    }

    fn write(&mut self, page: u64, data: &[u8]) -> Result<(), Error> {
        Nvme::write(self, page, data).map_err(|_| Error::Disk)
    }

    fn flush(&mut self) -> Result<(), Error> {
        Nvme::flush(self).map_err(|_| Error::Disk)
    }
}

fn marker_aad(salt: &[u8; SALT]) -> Vec<u8> {
    [&salt[..], b"typewriter marker"].concat()
}

#[derive(Debug, PartialEq)]
pub enum Marked {
    Same(u64),
    Other,
    Damaged,
}

struct Open {
    s2k: S2k,
    generation: u64,
    image: Vec<u8>,
    dirty: bool,
    read_only: bool,
}

impl Open {
    fn fs(&self) -> Option<Fs> {
        Some(Fs::unarchive(&openpgp::decrypt(&self.image)?)?.0)
    }
}

pub struct Store<D> {
    disk: D,
    start: u64,
    region: u64,
    memory: Memory,
    open: Option<Open>,
}

impl<D: Disk> Store<D> {
    pub fn new(disk: D) -> Self {
        let data = crate::disk::data(disk.pages());
        Self {
            disk,
            start: data.start,
            region: (data.end - data.start) / (SLOTS * COPIES),
            memory: Memory::new(Params::here()),
            open: None,
        }
    }

    pub fn disk(&mut self) -> &mut D {
        &mut self.disk
    }

    fn region_bytes(&self) -> usize {
        let pages = usize::try_from(self.region).unwrap_or(usize::MAX);
        pages.min(usize::MAX / PAGE) * PAGE
    }

    pub fn free(&self) -> u64 {
        let used = self.open.as_ref().map_or(0, |open| open.image.len());
        self.region_bytes().saturating_sub(used) as u64
    }

    pub fn generation(&self) -> u64 {
        self.open.as_ref().map_or(0, |open| open.generation)
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        if let Some(open) = &mut self.open {
            open.read_only = read_only;
        }
    }

    fn page(&self, place: u64) -> u64 {
        self.start + place * self.region
    }

    pub fn has_texts(&mut self) -> bool {
        let (s2ks, unreadable) = self.s2ks();
        !s2ks.is_empty() || unreadable
    }

    pub fn salts(&mut self) -> Option<Vec<[u8; SALT]>> {
        let (s2ks, unreadable) = self.s2ks();
        (!unreadable).then(|| s2ks.into_iter().map(|s2k| s2k.salt).collect())
    }

    fn s2ks(&mut self) -> (Vec<S2k>, bool) {
        let mut found: Vec<(S2k, usize)> = Vec::new();
        let mut unreadable = false;
        let mut page = vec![0; PAGE];
        for place in 0..SLOTS * COPIES {
            if self.disk.read(self.page(place), &mut page).is_err() {
                unreadable = true;
                continue;
            }
            let Some(header) = openpgp::header(&page) else {
                continue;
            };
            match found.iter_mut().find(|(s2k, _)| *s2k == header.s2k) {
                Some((_, count)) => *count += 1,
                None => found.push((header.s2k, 1)),
            }
        }
        found.sort_by_key(|&(_, count)| core::cmp::Reverse(count));
        (found.into_iter().map(|(s2k, _)| s2k).collect(), unreadable)
    }

    pub fn shred(&mut self) -> Result<(), Error> {
        let mut noise = [0; PAGE];
        for place in 0..SLOTS * COPIES {
            crate::rng::fill(&mut noise);
            self.disk.write(self.page(place), &noise)?;
        }
        self.disk.flush()
    }

    pub fn unlock(&mut self, password: &[u8]) -> Result<(), Error> {
        let (s2ks, unreadable) = self.s2ks();
        let mut error = if unreadable {
            Error::PasswordOrDisk
        } else {
            Error::Password
        };
        for s2k in s2ks.into_iter().filter(|s2k| s2k.params == Params::here()) {
            openpgp::kek(password, &s2k, &mut self.memory, crypto::set_key);
            match self.load(&s2k) {
                Ok((generation, image)) => {
                    self.open = Some(Open {
                        s2k,
                        generation,
                        image,
                        dirty: false,
                        read_only: false,
                    });
                    return Ok(());
                }
                Err(Error::PasswordOrDisk) => error = Error::PasswordOrDisk,
                Err(_) => {}
            }
        }
        self.lock();
        Err(error)
    }

    pub fn verify(&mut self, password: &[u8]) -> bool {
        self.open.as_ref().is_some_and(|open| {
            openpgp::kek(password, &open.s2k, &mut self.memory, crypto::matches)
        })
    }

    pub fn suspend(&mut self) {
        crypto::forget_key();
    }

    pub fn resume(&mut self, password: &[u8]) -> Result<(), Error> {
        let open = self.open.as_ref().ok_or(Error::Password)?;
        openpgp::kek(password, &open.s2k, &mut self.memory, crypto::set_key);
        if openpgp::unlocks(&open.image) {
            return Ok(());
        }
        crypto::forget_key();
        Err(Error::Password)
    }

    pub fn lock(&mut self) {
        crypto::forget_key();
        self.open = None;
    }

    pub fn create(&mut self, password: &[u8], fs: &Fs) -> Result<(), Error> {
        self.hold(password, fs)?;
        self.sync()
    }

    pub fn rekey(&mut self, password: &[u8]) -> Result<(), Error> {
        let fs = self.fs()?;
        self.hold(password, &fs)
    }

    fn hold(&mut self, password: &[u8], fs: &Fs) -> Result<(), Error> {
        let archive = self.archive(fs, 0)?;
        let s2k = S2k {
            salt: crate::rng::array(),
            params: Params::here(),
        };
        openpgp::kek(password, &s2k, &mut self.memory, crypto::set_key);
        self.open = Some(Open {
            s2k,
            generation: 0,
            image: self.seal(&s2k, &archive)?,
            dirty: true,
            read_only: false,
        });
        Ok(())
    }

    fn archive(&self, fs: &Fs, generation: u64) -> Result<Vec<u8>, Error> {
        let archive = fs.archive(generation).ok_or(Error::Name)?;
        self.bucket(archive.len())?;
        Ok(archive)
    }

    fn bucket(&self, length: usize) -> Result<usize, Error> {
        let region = self.region_bytes();
        (MIN_BUCKET.ilog2()..usize::BITS)
            .map(|bits| 1 << bits)
            .take_while(|&bucket| bucket <= region)
            .find(|&bucket| openpgp::capacity(bucket).is_some_and(|capacity| capacity >= length))
            .ok_or(Error::Full)
    }

    fn fits(&self, length: usize) -> bool {
        length.is_power_of_two() && (MIN_BUCKET..=self.region_bytes()).contains(&length)
    }

    fn seal(&self, s2k: &S2k, archive: &[u8]) -> Result<Vec<u8>, Error> {
        openpgp::encrypt(s2k, archive, self.bucket(archive.len())?).ok_or(Error::Full)
    }

    fn read_place(&mut self, place: u64, s2k: &S2k) -> Result<Option<(u64, Vec<u8>)>, Error> {
        let mut image = vec![0; PAGE];
        self.disk.read(self.page(place), &mut image)?;
        let Some(header) =
            openpgp::header(&image).filter(|header| header.s2k == *s2k && self.fits(header.length))
        else {
            return Ok(None);
        };
        image
            .try_reserve_exact(header.length - PAGE)
            .map_err(|_| Error::Disk)?;
        image.resize(header.length, 0);
        self.disk.read(self.page(place) + 1, &mut image[PAGE..])?;
        let generation = openpgp::decrypt(&image)
            .and_then(|archive| Fs::unarchive(&archive))
            .map(|(_, generation)| generation);
        Ok(generation.map(|generation| (generation, image)))
    }

    fn load(&mut self, s2k: &S2k) -> Result<(u64, Vec<u8>), Error> {
        let mut unreadable = false;
        let mut newest: Option<(u64, u64, Vec<u8>)> = None;
        for place in 0..SLOTS * COPIES {
            match self.read_place(place, s2k) {
                Ok(Some((generation, image)))
                    if newest.as_ref().is_none_or(|&(_, n, _)| generation > n) =>
                {
                    newest = Some((place, generation, image));
                }
                Ok(_) => {}
                Err(_) => unreadable = true,
            }
        }
        let Some((place, generation, image)) = newest else {
            return Err(if unreadable {
                Error::PasswordOrDisk
            } else {
                Error::Password
            });
        };
        for copy in (place % SLOTS..SLOTS * COPIES).step_by(SLOTS as usize) {
            if !matches!(self.read_place(copy, s2k), Ok(Some((_, other))) if other == image) {
                let _ = self.write_image(copy, &image);
            }
        }
        Ok((generation, image))
    }

    fn write_image(&mut self, place: u64, image: &[u8]) -> Result<(), Error> {
        self.disk.write(self.page(place), image)?;
        self.disk.flush()?;
        let mut back = vec![0; image.len()];
        self.disk.read(self.page(place), &mut back)?;
        if back != image {
            return Err(Error::Disk);
        }
        Ok(())
    }

    pub fn fs(&mut self) -> Result<Fs, Error> {
        let open = self.open.as_ref().ok_or(Error::Key)?;
        if let Some(fs) = open.fs() {
            return Ok(fs);
        }
        if open.dirty {
            return Err(Error::Key);
        }
        let s2k = open.s2k;
        let (generation, image) = self.load(&s2k).map_err(|_| Error::Key)?;
        let open = self.open.as_mut().ok_or(Error::Key)?;
        (open.generation, open.image) = (generation, image);
        open.fs().ok_or(Error::Key)
    }

    pub fn commit(&mut self, fs: &Fs) -> Result<(), Error> {
        let open = self.open.as_ref().ok_or(Error::Key)?;
        if open.read_only {
            return Err(Error::ReadOnly);
        }
        if !openpgp::unlocks(&open.image) {
            return Err(Error::Key);
        }
        let (s2k, mut generation) = (open.s2k, open.generation);
        for _ in 0..SLOTS {
            generation = generation.checked_add(1).ok_or(Error::Full)?;
            let image = self.seal(&s2k, &self.archive(fs, generation)?)?;
            let written = (0..COPIES)
                .try_for_each(|copy| self.write_image(copy * SLOTS + generation % SLOTS, &image));
            let open = self.open.as_mut().ok_or(Error::Key)?;
            if let Err(error) = written {
                open.dirty = true;
                return Err(error);
            }
            (open.generation, open.image) = (generation, image);
        }
        if let Some(open) = &mut self.open {
            open.dirty = false;
        }
        Ok(())
    }

    pub fn sync(&mut self) -> Result<(), Error> {
        let Some(open) = self.open.as_ref().filter(|open| open.dirty) else {
            return Ok(());
        };
        let fs = open.fs().ok_or(Error::Key)?;
        self.commit(&fs)
    }

    pub fn marker(&self) -> Option<Vec<u8>> {
        let open = self
            .open
            .as_ref()
            .filter(|open| !open.read_only && openpgp::unlocks(&open.image))?;
        let salt = open.s2k.salt;
        let sealed = crypto::seal(&marker_aad(&salt), &open.generation.to_le_bytes());
        Some([&salt[..], &sealed].concat())
    }

    pub fn marked(&self, marker: &[u8]) -> Marked {
        let Some(open) = &self.open else {
            return Marked::Damaged;
        };
        let salt = open.s2k.salt;
        match marker.split_at_checked(SALT) {
            Some((found, sealed)) if found == salt => crypto::open(&marker_aad(&salt), sealed)
                .and_then(|bytes| bytes.as_slice().try_into().ok())
                .map_or(Marked::Damaged, |bytes| {
                    Marked::Same(u64::from_le_bytes(bytes))
                }),
            Some(_) => Marked::Other,
            None => Marked::Damaged,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::fs::{Entry, MAX_PATH};

    const PAGES: u64 = 100_000;
    const SECTOR: usize = 512;
    const DAMAGED_PAGE: u64 = 7;
    const DAMAGED_OCTET: usize = 70;

    #[derive(Default, Clone)]
    struct Memory(BTreeMap<u64, [u8; PAGE]>);

    impl Disk for Memory {
        fn pages(&self) -> u64 {
            PAGES
        }

        fn sector(&self) -> usize {
            SECTOR
        }

        fn read(&mut self, page: u64, data: &mut [u8]) -> Result<(), Error> {
            for (page, chunk) in (page..).zip(data.chunks_mut(PAGE)) {
                chunk.copy_from_slice(self.0.get(&page).unwrap_or(&[0; PAGE]));
            }
            Ok(())
        }

        fn write(&mut self, page: u64, data: &[u8]) -> Result<(), Error> {
            for (page, chunk) in (page..).zip(data.chunks(PAGE)) {
                self.0.insert(page, chunk.try_into().expect("whole pages"));
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Flaky {
        memory: Memory,
        fail: bool,
        drop: bool,
        unreadable: bool,
    }

    impl Disk for Flaky {
        fn pages(&self) -> u64 {
            self.memory.pages()
        }

        fn sector(&self) -> usize {
            self.memory.sector()
        }

        fn read(&mut self, page: u64, data: &mut [u8]) -> Result<(), Error> {
            if self.unreadable {
                return Err(Error::Disk);
            }
            self.memory.read(page, data)
        }

        fn write(&mut self, page: u64, data: &[u8]) -> Result<(), Error> {
            match (self.fail, self.drop) {
                (true, _) => Err(Error::Disk),
                (false, true) => Ok(()),
                (false, false) => self.memory.write(page, data),
            }
        }

        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    const PW: &[u8] = b"correct horse battery staple";
    const NEW: &[u8] = b"another long passphrase here";

    fn file(text: &str) -> Fs {
        let mut fs = Fs::default();
        fs.insert(
            "/note".into(),
            Entry {
                time: 1,
                data: Some(text.into()),
            },
        );
        fs
    }

    fn two_saves() -> Store<Memory> {
        let mut store = Store::new(Memory::default());
        store.create(PW, &file("one")).expect("created");
        store.commit(&file("two")).expect("committed");
        store
    }

    #[test]
    fn only_the_current_password_opens() {
        let mut store = two_saves();
        assert!(!store.verify(b"not the password"));
        store.suspend();
        assert_eq!(store.resume(b"not the password"), Err(Error::Password));
        store.resume(PW).expect("resumed");
        store.rekey(NEW).expect("rekeyed");
        store.sync().expect("written");
        assert_eq!(Store::new(store.disk).unlock(PW), Err(Error::Password));
    }

    #[test]
    fn damaged_copies_heal_or_fall_back() {
        let store = two_saves();
        let (good, bad) = (store.page(0), store.page(2));
        let mut disk = store.disk;
        disk.0.entry(bad + DAMAGED_PAGE).or_insert([0; PAGE])[DAMAGED_OCTET] ^= 2;
        let mut store = Store::new(disk);
        store.unlock(PW).expect("unlocked");
        let pages = |s: &Store<Memory>, p: u64| {
            s.disk
                .0
                .range(p..p + (MIN_BUCKET / PAGE) as u64)
                .map(|(_, v)| *v)
                .collect::<Vec<_>>()
        };
        assert_eq!(pages(&store, bad), pages(&store, good));
        let newest: Vec<u64> = (0..SLOTS * COPIES)
            .step_by(SLOTS as usize)
            .map(|p| store.page(p))
            .collect();
        let mut disk = store.disk;
        for page in newest {
            disk.0.entry(page).or_insert([0; PAGE])[PAGE - 1] ^= 1;
        }
        let mut store = Store::new(disk);
        store.unlock(PW).expect("unlocked");
        assert_eq!(
            store.fs(),
            Ok(file("two")),
            "the other slot holds the same save"
        );
    }

    #[test]
    fn forged_garbage_and_blank_pages_never_lock_out_or_crash() {
        let store = two_saves();
        let places: Vec<u64> = (0..SLOTS * COPIES).map(|p| store.page(p)).collect();
        let genuine = store.disk.0[&places[0]];
        let mut forged = Memory(store.disk.0.clone());
        for (i, page) in places[..places.len() - 1].iter().enumerate() {
            forged.0.insert(*page, [b'A' + i as u8; PAGE]);
        }
        Store::new(forged)
            .unlock(PW)
            .expect("the genuine copy still opens");
        let (mut garbage, mut blank) = (Memory::default(), Memory::default());
        for page in &places {
            let mut noise = genuine;
            crate::rng::fill(&mut noise[PAGE / 2..]);
            garbage.0.insert(*page, noise);
            blank.0.insert(*page, [0; PAGE]);
        }
        assert_eq!(Store::new(garbage).unlock(PW), Err(Error::Password));
        assert_eq!(Store::new(blank).unlock(PW), Err(Error::Password));
    }

    #[test]
    fn refuses_what_does_not_fit_and_hides_sizes() {
        let mut store = two_saves();
        let mut fs = store.fs().expect("fs");
        fs.insert(
            format!("/{}", "x".repeat(MAX_PATH)),
            Entry {
                time: 1,
                data: None,
            },
        );
        assert_eq!(store.commit(&fs), Err(Error::Name));
        assert_eq!(
            store.commit(&file(&"a".repeat(store.region_bytes()))),
            Err(Error::Full)
        );
        assert_eq!(store.fs(), Ok(file("two")));
        assert_eq!(store.open.as_ref().expect("open").image.len(), MIN_BUCKET);
    }

    #[test]
    fn every_save_rewrites_both_slots() {
        let mut store = two_saves();
        let mut fs = file("kept");
        fs.insert(
            "/secret".into(),
            Entry {
                time: 1,
                data: Some(b"deleted text".to_vec()),
            },
        );
        store.commit(&fs).expect("saved");
        fs.remove("/secret");
        store.commit(&fs).expect("rm saved");
        let s2k = store.open.as_ref().expect("open").s2k;
        for place in 0..SLOTS * COPIES {
            let (_, image) = store
                .read_place(place, &s2k)
                .expect("read")
                .expect("a copy");
            let archive = openpgp::decrypt(&image).expect("decrypts");
            let (fs, _) = Fs::unarchive(&archive).expect("unarchives");
            assert!(fs.get("/secret").is_none());
        }
    }

    #[test]
    fn a_failed_password_change_keeps_the_texts_in_memory_until_written() {
        let mut store = Store::new(Flaky::default());
        store.create(PW, &file("years of diary")).expect("created");
        store.rekey(NEW).expect("sealed under the new key");
        store.disk().memory.0.clear();
        store.disk().fail = true;
        assert_eq!(store.sync(), Err(Error::Disk));
        assert_eq!(
            store.fs(),
            Ok(file("years of diary")),
            "nothing lost, nothing panics"
        );
        store.suspend();
        store.resume(NEW).expect("the new password resumes");
        store.disk().fail = false;
        store.sync().expect("written on the second try");
        let mut fresh = Store::new(store.disk.memory);
        fresh.unlock(NEW).expect("opens under the new password");
        assert_eq!(fresh.fs(), Ok(file("years of diary")));
    }

    #[test]
    fn lost_writes_are_errors() {
        let mut store = Store::new(Flaky::default());
        store.create(PW, &file("one")).expect("created");
        store.disk().drop = true;
        assert_eq!(store.commit(&file("two")), Err(Error::Disk));
        assert_eq!(store.fs(), Ok(file("one")));
    }

    #[test]
    fn markers_reveal_an_older_disk() {
        let mut store = Store::new(Memory::default());
        store.create(PW, &file("monday")).expect("created");
        let snapshot = store.disk.0.clone();
        store.commit(&file("tuesday")).expect("saved");
        let marker = store.marker().expect("marker");
        let latest = store.generation();
        let mut rolled = Store::new(Memory(snapshot));
        rolled.unlock(PW).expect("the old copy opens");
        assert_eq!(rolled.marked(&marker), Marked::Same(latest));
        assert!(rolled.generation() < latest);
        assert_eq!(store.marked(&marker[..marker.len() - 1]), Marked::Damaged);
    }

    #[test]
    fn a_disk_from_before_a_password_change_is_noticed() {
        let mut store = Store::new(Memory::default());
        store.create(PW, &file("before")).expect("created");
        let before = store.disk.0.clone();
        store.rekey(NEW).expect("rekeyed");
        store.sync().expect("written");
        let marker = store.marker().expect("marker");
        let mut rolled = Store::new(Memory(before));
        rolled
            .unlock(PW)
            .expect("the old password opens the old disk");
        assert_eq!(rolled.marked(&marker), Marked::Other);
        rolled.set_read_only(true);
        assert_eq!(rolled.commit(&file("after")), Err(Error::ReadOnly));
        assert_eq!(rolled.marker(), None, "the marker is evidence");
    }

    #[test]
    fn a_failing_drive_is_not_a_wrong_password() {
        let mut store = Store::new(Flaky::default());
        store.create(PW, &file("diary")).expect("created");
        let damaged = store.page(SLOTS) + DAMAGED_PAGE;
        store.disk().memory.0.entry(damaged).or_insert([0; PAGE])[DAMAGED_OCTET] ^= 1;
        store.disk().fail = true;
        let mut store = Store::new(store.disk);
        store
            .unlock(PW)
            .expect("opens though the damaged copy cannot be rewritten");
        store.disk().unreadable = true;
        let mut store = Store::new(store.disk);
        assert_eq!(store.unlock(PW), Err(Error::PasswordOrDisk));
        assert!(store.has_texts());
    }
}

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
use core::ops::Range;

use bytemuck::{Pod, Zeroable, bytes_of};
use gpt_disk_types::crc::Crc;
use gpt_disk_types::{
    Crc32, GptHeader, GptPartitionEntry, GptPartitionType, Guid, LbaLe, MasterBootRecord, U32Le,
    guid,
};

use crate::rng;
use crate::store::{Disk, Error, PAGE};

const MIB: u64 = (1 << 20) / PAGE as u64;
const ESP_END: u64 = 301;
const ESP: Range<u64> = MIB..ESP_END * MIB;
const HEADER_LBA: usize = 1;
const TABLE_LBA: usize = 2;
const OVERWRITE: u64 = 64;
const BACKUP_GPT: u64 = 8;
const ENTRIES: usize = 128;
const LINUX_DATA: GptPartitionType =
    GptPartitionType(guid!("0fc63daf-8483-4772-8e79-3d69d8477de4"));
const RESERVED_SECTORS: u16 = 32;
const MEDIA: u32 = 0x0FFF_FFF8;
const END_OF_CHAIN: u32 = 0x0FFF_FFFF;
const DIRECTORY: u8 = 0x10;
const ARCHIVE: u8 = 0x20;
const MONTH_SHIFT: u16 = 5;
const JANUARY: u16 = 1;
const FIRST_DAY: u16 = 1;
const DATE: u16 = JANUARY << MONTH_SHIFT | FIRST_DAY;
const JUMP: [u8; 3] = [0xEB, 0x58, 0x90];
const OEM: [u8; 8] = *b"MSWIN4.1";
const SHORT_NAME: usize = 11;
const LABEL: [u8; SHORT_NAME] = *b"NO NAME    ";
const FAT32: [u8; 8] = *b"FAT32   ";
const BOOT_RESERVED: usize = 12;
const VOLUME_ID: usize = 4;
const BOOT_CODE: usize = 420;
const FIXED_DISK: u8 = 0xF8;
const SECTORS_PER_TRACK: u16 = 63;
const HEADS: u16 = 255;
const FATS: usize = 2;
const FAT_ENTRY: usize = 4;
const INFO_SECTOR: u16 = 1;
const BACKUP_SECTOR: u16 = 6;
const HARD_DISK: u8 = 0x80;
const EXTENDED_BOOT_SIGNATURE: u8 = 0x29;
const BOOT_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const INFO_LEAD: [u8; 4] = *b"RRaA";
const INFO_SIGNATURE: [u8; 4] = *b"rrAA";
const INFO_TRAIL: [u8; 4] = [0, 0, BOOT_SIGNATURE[0], BOOT_SIGNATURE[1]];
const INFO_RESERVED: usize = 480;
const INFO_RESERVED_TOO: usize = 12;
const FIRST_CLUSTER: usize = 2;
const ROOT_CLUSTER: u16 = 2;
const EFI_CLUSTER: u16 = 3;
const BOOT_CLUSTER: u16 = 4;
const IMAGE_CLUSTER: u16 = 5;
const ROOT_AS_PARENT: u16 = 0;
const DIRECTORIES: usize = 3;

pub fn data(pages: u64) -> Range<u64> {
    ESP.end..(pages.saturating_sub(BACKUP_GPT) / MIB * MIB).max(ESP.end)
}

fn lba(page: u64, sector: usize) -> u64 {
    page * (PAGE / sector) as u64
}

fn put(buffer: &mut [u8], at: usize, bytes: &[u8]) {
    buffer[at..][..bytes.len()].copy_from_slice(bytes);
}

fn partition(disk: &mut impl Disk) -> Result<(), Error> {
    let (pages, sector) = (disk.pages(), disk.sector());
    if pages < ESP.end + BACKUP_GPT {
        return Err(Error::Full);
    }
    let last = lba(pages, sector) - 1;
    let mut entries = [
        (GptPartitionType::EFI_SYSTEM, ESP, "EFI system partition"),
        (LINUX_DATA, data(pages), ""),
    ]
    .map(|(kind, range, name)| GptPartitionEntry {
        partition_type_guid: kind,
        unique_partition_guid: Guid::from_random_bytes(rng::array()),
        starting_lba: LbaLe::from_u64(lba(range.start, sector)),
        ending_lba: LbaLe::from_u64(lba(range.end, sector) - 1),
        attributes: Default::default(),
        name: name.parse().expect("the name fits"),
    })
    .to_vec();
    entries.resize(ENTRIES, GptPartitionEntry::default());
    let table: &[u8] = bytemuck::cast_slice(&entries);
    let table_sectors = (table.len() / sector) as u64;
    let crc = Crc::<u32>::new(&Crc32::ALGORITHM).checksum(table);
    let disk_guid = Guid::from_random_bytes(rng::array());
    let header = |mine: u64, other: u64, table_at: u64| {
        let mut header = GptHeader {
            my_lba: LbaLe::from_u64(mine),
            alternate_lba: LbaLe::from_u64(other),
            first_usable_lba: LbaLe::from_u64(TABLE_LBA as u64 + table_sectors),
            last_usable_lba: LbaLe::from_u64(last - 1 - table_sectors),
            disk_guid,
            partition_entry_lba: LbaLe::from_u64(table_at),
            number_of_partition_entries: U32Le::from_u32(ENTRIES as u32),
            partition_entry_array_crc32: Crc32(U32Le::from_u32(crc)),
            ..Default::default()
        };
        header.update_header_crc32();
        header
    };
    let primary = header(HEADER_LBA as u64, last, TABLE_LBA as u64);
    let backup = header(last, HEADER_LBA as u64, last - table_sectors);
    let mbr = MasterBootRecord::protective_mbr(last + 1);
    let mut head = vec![0; (TABLE_LBA * sector + table.len()).next_multiple_of(PAGE)];
    put(&mut head, 0, bytes_of(&mbr));
    put(&mut head, HEADER_LBA * sector, bytes_of(&primary));
    put(&mut head, TABLE_LBA * sector, table);
    let mut tail = vec![0; BACKUP_GPT as usize * PAGE];
    let end = tail.len() - sector;
    put(&mut tail, end, bytes_of(&backup));
    put(&mut tail, end - table.len(), table);
    disk.write(0, &head)?;
    disk.write(pages - BACKUP_GPT, &tail)
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C, packed)]
struct BootSector {
    jump: [u8; JUMP.len()],
    oem: [u8; OEM.len()],
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    reserved_sectors: u16,
    fats: u8,
    root_entries: u16,
    small_sectors: u16,
    media: u8,
    small_sectors_per_fat: u16,
    sectors_per_track: u16,
    heads: u16,
    hidden_sectors: u32,
    sectors: u32,
    sectors_per_fat: u32,
    flags: u16,
    version: u16,
    root_cluster: u32,
    info_sector: u16,
    backup_sector: u16,
    reserved: [u8; BOOT_RESERVED],
    drive: u8,
    reserved_too: u8,
    extended_signature: u8,
    volume_id: [u8; VOLUME_ID],
    label: [u8; SHORT_NAME],
    file_system: [u8; FAT32.len()],
    boot_code: [u8; BOOT_CODE],
    signature: [u8; BOOT_SIGNATURE.len()],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C, packed)]
struct FsInfo {
    lead_signature: [u8; INFO_LEAD.len()],
    reserved: [u8; INFO_RESERVED],
    signature: [u8; INFO_SIGNATURE.len()],
    free_clusters: u32,
    next_free_cluster: u32,
    reserved_too: [u8; INFO_RESERVED_TOO],
    trail_signature: [u8; INFO_TRAIL.len()],
}

#[derive(Clone, Copy, Pod, Zeroable)]
#[repr(C, packed)]
struct DirectoryEntry {
    name: [u8; SHORT_NAME],
    attributes: u8,
    reserved: u8,
    created_tenths: u8,
    created_time: u16,
    created_date: u16,
    accessed_date: u16,
    cluster_high: u16,
    modified_time: u16,
    modified_date: u16,
    cluster_low: u16,
    size: u32,
}

fn directory_entry(name: &[u8; SHORT_NAME], cluster: u16, size: Option<usize>) -> DirectoryEntry {
    DirectoryEntry {
        name: *name,
        attributes: if size.is_some() { ARCHIVE } else { DIRECTORY },
        created_date: DATE,
        accessed_date: DATE,
        modified_date: DATE,
        cluster_low: cluster,
        size: size.unwrap_or(0) as u32,
        ..Zeroable::zeroed()
    }
}

fn esp(image: &[u8], sector: usize) -> Result<Vec<u8>, Error> {
    let pages = (ESP.end - ESP.start) as usize;
    let reserved = usize::from(RESERVED_SECTORS) * sector;
    let fat = (FAT_ENTRY * (pages + FIRST_CLUSTER)).next_multiple_of(PAGE);
    let cluster = |n: usize| reserved + FATS * fat + (n - FIRST_CLUSTER) * PAGE;
    let clusters = image.len().div_ceil(PAGE);
    let free = ((pages * PAGE - cluster(ROOT_CLUSTER.into())) / PAGE)
        .checked_sub(DIRECTORIES + clusters)
        .ok_or(Error::Full)?;
    let boot = BootSector {
        jump: JUMP,
        oem: OEM,
        bytes_per_sector: sector as u16,
        sectors_per_cluster: (PAGE / sector) as u8,
        reserved_sectors: RESERVED_SECTORS,
        fats: FATS as u8,
        media: FIXED_DISK,
        sectors_per_track: SECTORS_PER_TRACK,
        heads: HEADS,
        hidden_sectors: lba(ESP.start, sector) as u32,
        sectors: (pages * PAGE / sector) as u32,
        sectors_per_fat: (fat / sector) as u32,
        root_cluster: ROOT_CLUSTER.into(),
        info_sector: INFO_SECTOR,
        backup_sector: BACKUP_SECTOR,
        drive: HARD_DISK,
        extended_signature: EXTENDED_BOOT_SIGNATURE,
        volume_id: rng::array(),
        label: LABEL,
        file_system: FAT32,
        signature: BOOT_SIGNATURE,
        ..Zeroable::zeroed()
    };
    let info = FsInfo {
        lead_signature: INFO_LEAD,
        signature: INFO_SIGNATURE,
        free_clusters: free as u32,
        next_free_cluster: u32::from(IMAGE_CLUSTER) + clusters as u32,
        trail_signature: INFO_TRAIL,
        ..Zeroable::zeroed()
    };
    let chain: Vec<u32> = [MEDIA, END_OF_CHAIN]
        .into_iter()
        .chain([END_OF_CHAIN; DIRECTORIES])
        .chain(u32::from(IMAGE_CLUSTER) + 1..u32::from(IMAGE_CLUSTER) + clusters as u32)
        .chain([END_OF_CHAIN])
        .collect();
    let root = [directory_entry(b"EFI        ", EFI_CLUSTER, None)];
    let efi = [
        directory_entry(b".          ", EFI_CLUSTER, None),
        directory_entry(b"..         ", ROOT_AS_PARENT, None),
        directory_entry(b"BOOT       ", BOOT_CLUSTER, None),
    ];
    let efi_boot = [
        directory_entry(b".          ", BOOT_CLUSTER, None),
        directory_entry(b"..         ", EFI_CLUSTER, None),
        directory_entry(b"BOOTX64 EFI", IMAGE_CLUSTER, Some(image.len())),
    ];
    let mut esp = vec![0; cluster(usize::from(IMAGE_CLUSTER) + clusters)];
    for copy in [0, usize::from(BACKUP_SECTOR) * sector] {
        put(&mut esp, copy, bytes_of(&boot));
        put(
            &mut esp,
            copy + usize::from(INFO_SECTOR) * sector,
            bytes_of(&info),
        );
    }
    for copy in [reserved, reserved + fat] {
        put(&mut esp, copy, bytemuck::cast_slice(&chain));
    }
    put(
        &mut esp,
        cluster(ROOT_CLUSTER.into()),
        bytemuck::cast_slice(&root),
    );
    put(
        &mut esp,
        cluster(EFI_CLUSTER.into()),
        bytemuck::cast_slice(&efi),
    );
    put(
        &mut esp,
        cluster(BOOT_CLUSTER.into()),
        bytemuck::cast_slice(&efi_boot),
    );
    put(&mut esp, cluster(IMAGE_CLUSTER.into()), image);
    Ok(esp)
}

pub fn installed(disk: &mut impl Disk) -> bool {
    let sector = disk.sector();
    let mut head =
        vec![0; (TABLE_LBA * sector + size_of::<GptPartitionEntry>()).next_multiple_of(PAGE)];
    if disk.read(0, &mut head).is_err() {
        return false;
    }
    let header: &GptHeader =
        bytemuck::from_bytes(&head[HEADER_LBA * sector..][..size_of::<GptHeader>()]);
    let first: &GptPartitionEntry =
        bytemuck::from_bytes(&head[TABLE_LBA * sector..][..size_of::<GptPartitionEntry>()]);
    let (kind, start) = (first.partition_type_guid, first.starting_lba);
    header.is_signature_valid()
        && kind == GptPartitionType::EFI_SYSTEM
        && start == LbaLe::from_u64(lba(ESP.start, sector))
}

pub fn install(disk: &mut impl Disk, image: &[u8]) -> Result<(), Error> {
    partition(disk)?;
    update(disk, image)
}

pub fn update(disk: &mut impl Disk, image: &[u8]) -> Result<(), Error> {
    if !installed(disk) {
        partition(disk)?;
    }
    disk.write(ESP.start, &esp(image, disk.sector())?)?;
    disk.flush()
}

pub fn overwrite(disk: &mut impl Disk, pages: Range<u64>) -> Result<(), Error> {
    let mut noise = vec![0; OVERWRITE as usize * PAGE];
    for start in pages.clone().step_by(OVERWRITE as usize) {
        let chunk = &mut noise[..(pages.end - start).min(OVERWRITE) as usize * PAGE];
        rng::fill(chunk);
        disk.write(start, chunk)?;
    }
    disk.flush()
}

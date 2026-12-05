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

use core::ops::{Range, RangeInclusive};
use core::sync::atomic::{Ordering::SeqCst, fence};

use crate::{apic, heap, pci};

pub const PAGE: usize = 4096;
const CHUNK: usize = 16;
const DEPTH: u16 = 2;
const TIMEOUT: u64 = 30_000_000;
const PURGE_TIMEOUT: u64 = 4 * 3600 * 1_000_000;
const SANITIZE_POLL: u64 = 100_000;
const NVM_EXPRESS: u32 = 0x01_08_02;

const CAP: usize = 0x00;
const CC: usize = 0x14;
const CSTS: usize = 0x1C;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELLS: usize = 0x1000;
const CAP_HIGH: usize = CAP + size_of::<u32>();
const DOORBELLS_PER_QUEUE: usize = 2;
const DOORBELL_UNIT: usize = 4;
const DOORBELL_STRIDE: u32 = 0xF;
const READY_TIMEOUT_SHIFT: u32 = 24;
const READY_TIMEOUT: u32 = 0xFF;
const READY_TIMEOUT_UNIT: u64 = 500_000;
const QUEUE_SIZE_SHIFT: u32 = 16;
const COMPLETION_QUEUE_SHIFT: u32 = 16;
const PHASE: u16 = 1;
const NO_DATA: [usize; 2] = [0; 2];
const COMMAND_DWORDS: usize = 6;
const DMA_REGIONS: usize = 6;
const SECURE_ERASE_SHIFT: u32 = 9;
const FORMAT_HIGH_SHIFT: u32 = 12;
const SANITIZE_STATUS: usize = 2;
const SANITIZE_STATE: u8 = 7;
const POWER_STATE: usize = 32;
const POWER_STATE_FLAGS: usize = 3;
const FORMAT_LOW: u8 = 0xF;
const FORMAT_LOW_BITS: u8 = 4;
const FORMAT_HIGH_IN_FLBAS: u8 = 5;
const FORMAT_HIGH: u8 = 3;
const LBA_FORMAT: usize = 4;
const DATA_SIZE: usize = 2;
const SECTOR_SHIFTS: RangeInclusive<u8> = 9..=12;
const CC_ENABLE: u32 = 1;
const CC_QUEUE_ENTRY_SIZES: u32 = 6 << 16 | 4 << 20;
const CC_NORMAL_SHUTDOWN: u32 = 1 << 14;
const CSTS_READY: u32 = 1;
const CSTS_SHUTDOWN_STATUS: u32 = 3 << 2;
const CSTS_SHUTDOWN_COMPLETE: u32 = 2 << 2;

const CREATE_IO_SQ: u8 = 0x01;
const GET_LOG_PAGE: u8 = 0x02;
const CREATE_IO_CQ: u8 = 0x05;
const IDENTIFY: u8 = 0x06;
const SET_FEATURES: u8 = 0x09;
const FORMAT_NVM: u8 = 0x80;
const SANITIZE: u8 = 0x84;
const FLUSH: u8 = 0x00;
const WRITE: u8 = 0x01;
const READ: u8 = 0x02;

const ADMIN: usize = 0;
const IO: usize = 1;
const CONTIGUOUS: u32 = 1;
const NAMESPACE: u32 = 1;
const ALL_NAMESPACES: u32 = u32::MAX;
const IDENTIFY_NAMESPACE: u32 = 0;
const IDENTIFY_CONTROLLER: u32 = 1;
const POWER_MANAGEMENT: u32 = 0x02;
const SANITIZE_STATUS_LOG: u32 = 0x81;
const BLOCK_ERASE: u32 = 2;
const CRYPTO_ERASE: u32 = 4;
const EXIT_FAILURE_MODE: u32 = 1;
const UNRESTRICTED_EXIT: u32 = 1 << 3;
const ERASE_USER_DATA: u32 = 1;
const ERASE_CRYPTOGRAPHICALLY: u32 = 2;
const SANITIZED: u8 = 1;
const SANITIZING: u8 = 2;

const OACS: usize = 256;
const NPSS: usize = 263;
const SANICAP: usize = 328;
const POWER_STATES: usize = 2048;
const FORMAT_SUPPORTED: u8 = 1 << 1;
const CRYPTO_ERASE_SUPPORTED: u32 = 1;
const BLOCK_ERASE_SUPPORTED: u32 = 1 << 1;
const NON_OPERATIONAL: u8 = 1 << 1;
const NSZE: usize = 0;
const FLBAS: usize = 26;
const LBA_FORMATS: usize = 128;

pub struct Error;

#[derive(PartialEq)]
pub enum Purge {
    Done,
    Unsupported,
    Failed,
}

#[repr(C)]
#[derive(Default)]
struct Command {
    opcode: u8,
    flags: u8,
    id: u16,
    namespace: u32,
    reserved: u64,
    metadata: u64,
    data: [u64; 2],
    arguments: [u32; COMMAND_DWORDS],
}

#[repr(C)]
struct Completion {
    result: u32,
    reserved: u32,
    head: u16,
    queue: u16,
    id: u16,
    status: u16,
}

fn read(address: usize) -> u32 {
    // SAFETY: controller register.
    unsafe { (address as *const u32).read_volatile() }
}

fn write(address: usize, value: u32) {
    // SAFETY: as above.
    unsafe { (address as *mut u32).write_volatile(value) };
}

fn wait(micros: u64, done: impl Fn() -> bool) -> Result<(), Error> {
    apic::spin_until(micros, done).then_some(()).ok_or(Error)
}

struct Queue {
    submissions: *mut Command,
    completions: *mut Completion,
    slot: u16,
    phase: u16,
}

impl Queue {
    fn new() -> Self {
        Self {
            submissions: heap::pages(1).cast(),
            completions: heap::pages(1).cast(),
            slot: 0,
            phase: PHASE,
        }
    }

    fn reset(&mut self) {
        // SAFETY: our page, with the controller disabled.
        unsafe { self.completions.cast::<u8>().write_bytes(0, PAGE) };
        (self.slot, self.phase) = (0, PHASE);
    }
}

pub struct Nvme {
    registers: usize,
    doorbell_stride: usize,
    queues: [Queue; 2],
    buffer: *mut u8,
    list: *mut u64,
    rest: Option<u32>,
    sanitize: u32,
    format: Option<u32>,
    out_of_step: bool,
    pub(crate) device: u16,
    pub pages: u64,
    pub sector: usize,
}

impl Nvme {
    pub(crate) fn locate() -> Option<Self> {
        let device = pci::find(|_, class| class == NVM_EXPRESS)?;
        let registers = usize::try_from(pci::bar64(device))
            .ok()
            .filter(|&r| r != 0)?;
        let buffer = heap::pages(CHUNK);
        let list = heap::pages(1).cast::<u64>();
        for i in 1..CHUNK {
            // SAFETY: i - 1 < CHUNK < 512 entries.
            unsafe { list.add(i - 1).write((buffer.addr() + i * PAGE) as u64) };
        }
        Some(Self {
            registers,
            doorbell_stride: DOORBELL_UNIT << (read(registers + CAP_HIGH) & DOORBELL_STRIDE),
            queues: [Queue::new(), Queue::new()],
            buffer,
            list,
            rest: None,
            sanitize: 0,
            format: None,
            out_of_step: true,
            device,
            pages: 0,
            sector: PAGE,
        })
    }

    pub(crate) fn registers(&self) -> Range<u64> {
        let start = self.registers as u64;
        start
            ..start
                + (DOORBELLS + DOORBELLS_PER_QUEUE * self.queues.len() * self.doorbell_stride)
                    as u64
    }

    pub(crate) fn dma_regions(&self) -> [Range<u64>; DMA_REGIONS] {
        let pages = |start: usize, count: usize| start as u64..(start + count * PAGE) as u64;
        let [admin, io] = &self.queues;
        [
            pages(admin.submissions.addr(), 1),
            pages(admin.completions.addr(), 1),
            pages(io.submissions.addr(), 1),
            pages(io.completions.addr(), 1),
            pages(self.buffer.addr(), CHUNK),
            pages(self.list.addr(), 1),
        ]
    }

    pub(crate) fn start(mut self) -> Option<Self> {
        pci::enable_dma(self.device);
        self.initialize().ok()?;
        let controller = self.identify(IDENTIFY_CONTROLLER, 0)?;
        let namespace = self.identify(IDENTIFY_NAMESPACE, NAMESPACE)?;
        let deepest = usize::from(controller[NPSS]);
        self.rest = controller
            .get(POWER_STATES + POWER_STATE * deepest + POWER_STATE_FLAGS)
            .filter(|&&flags| flags & NON_OPERATIONAL != 0)
            .map(|_| deepest as u32);
        self.sanitize = u32::from_le_bytes(*controller[SANICAP..].first_chunk()?);
        let low = namespace[FLBAS] & FORMAT_LOW;
        let high = namespace[FLBAS] >> FORMAT_HIGH_IN_FLBAS & FORMAT_HIGH;
        self.format = (controller[OACS] & FORMAT_SUPPORTED != 0)
            .then_some(u32::from(low) | u32::from(high) << FORMAT_HIGH_SHIFT);
        let format = usize::from(high << FORMAT_LOW_BITS | low);
        let lbads = namespace[LBA_FORMATS + LBA_FORMAT * format + DATA_SIZE];
        if !SECTOR_SHIFTS.contains(&lbads) {
            return None;
        }
        self.sector = 1 << lbads;
        let blocks = u64::from_le_bytes(*namespace[NSZE..].first_chunk()?);
        self.pages = blocks / (PAGE / self.sector) as u64;
        Some(self)
    }

    fn initialize(&mut self) -> Result<(), Error> {
        let registers = self.registers;
        let units = read(registers + CAP) >> READY_TIMEOUT_SHIFT & READY_TIMEOUT;
        let ready = u64::from(units) * READY_TIMEOUT_UNIT;
        write(registers + CC, 0);
        wait(ready, || read(registers + CSTS) & CSTS_READY == 0)?;
        for queue in &mut self.queues {
            queue.reset();
        }
        let size = u32::from(DEPTH - 1);
        write(registers + AQA, size << QUEUE_SIZE_SHIFT | size);
        let admin = &self.queues[ADMIN];
        for (offset, address) in [
            (ASQ, admin.submissions.addr()),
            (ACQ, admin.completions.addr()),
        ] {
            write(registers + offset, address as u32);
            write(
                registers + offset + size_of::<u32>(),
                (address >> u32::BITS) as u32,
            );
        }
        write(registers + CC, CC_ENABLE | CC_QUEUE_ENTRY_SIZES);
        wait(ready, || read(registers + CSTS) & CSTS_READY != 0)?;
        self.out_of_step = false;
        let io = &self.queues[IO];
        let (cq, sq) = (io.completions.addr(), io.submissions.addr());
        let queue = size << QUEUE_SIZE_SHIFT | IO as u32;
        let paired = (IO as u32) << COMPLETION_QUEUE_SHIFT | CONTIGUOUS;
        self.submit(ADMIN, CREATE_IO_CQ, 0, [cq, 0], &[queue, CONTIGUOUS])?;
        self.submit(ADMIN, CREATE_IO_SQ, 0, [sq, 0], &[queue, paired])
    }

    fn identify(&mut self, structure: u32, namespace: u32) -> Option<[u8; PAGE]> {
        let buffer = [self.buffer.addr(), 0];
        self.command(ADMIN, IDENTIFY, namespace, buffer, &[structure])
            .ok()?;
        let mut data = [0; PAGE];
        // SAFETY: controller done with the buffer.
        unsafe { self.buffer.copy_to_nonoverlapping(data.as_mut_ptr(), PAGE) };
        Some(data)
    }

    fn command(
        &mut self,
        queue: usize,
        opcode: u8,
        namespace: u32,
        data: [usize; 2],
        arguments: &[u32],
    ) -> Result<(), Error> {
        if self.out_of_step {
            self.initialize()?;
        }
        self.submit(queue, opcode, namespace, data, arguments)
    }

    fn submit(
        &mut self,
        queue: usize,
        opcode: u8,
        namespace: u32,
        data: [usize; 2],
        arguments: &[u32],
    ) -> Result<(), Error> {
        let doorbell =
            self.registers + DOORBELLS + DOORBELLS_PER_QUEUE * queue * self.doorbell_stride;
        let micros = if (queue, opcode) == (ADMIN, FORMAT_NVM) {
            PURGE_TIMEOUT
        } else {
            TIMEOUT
        };
        let q = &mut self.queues[queue];
        let slot = q.slot;
        let mut command = Command {
            opcode,
            id: slot,
            namespace,
            data: data.map(|address| address as u64),
            ..Command::default()
        };
        command.arguments[..arguments.len()].copy_from_slice(arguments);
        // SAFETY: slot < DEPTH, ours until the doorbell.
        unsafe { q.submissions.add(slot.into()).write_volatile(command) };
        q.slot = (slot + 1) % DEPTH;
        fence(SeqCst);
        write(doorbell, q.slot.into());
        // SAFETY: slot < DEPTH.
        let entry = unsafe { q.completions.add(slot.into()) };
        // SAFETY: as above.
        let completion = || unsafe { entry.read_volatile() };
        let phase = q.phase;
        if wait(micros, || completion().status & PHASE == phase).is_err() {
            self.out_of_step = true;
            return Err(Error);
        }
        fence(SeqCst);
        let Completion {
            queue: from,
            id,
            status,
            ..
        } = completion();
        q.phase ^= u16::from(q.slot == 0);
        write(doorbell + self.doorbell_stride, q.slot.into());
        let ours = id == slot && usize::from(from) == queue;
        let failed = status & !PHASE != 0;
        self.out_of_step = !ours;
        if ours && !failed { Ok(()) } else { Err(Error) }
    }

    fn transfer(&mut self, opcode: u8, page: u64, pages: usize) -> Result<(), Error> {
        let per_page = PAGE / self.sector;
        let lba = page * per_page as u64;
        let second = match pages {
            1 => 0,
            2 => self.buffer.addr() + PAGE,
            _ => self.list.addr(),
        };
        let arguments = [
            lba as u32,
            (lba >> u32::BITS) as u32,
            (pages * per_page - 1) as u32,
        ];
        let data = [self.buffer.addr(), second];
        self.command(IO, opcode, NAMESPACE, data, &arguments)
    }

    pub fn read(&mut self, page: u64, data: &mut [u8]) -> Result<(), Error> {
        let (pages, []) = data.as_chunks_mut::<PAGE>() else {
            return Err(Error);
        };
        for (page, chunk) in (page..).step_by(CHUNK).zip(pages.chunks_mut(CHUNK)) {
            self.transfer(READ, page, chunk.len())?;
            let chunk = chunk.as_flattened_mut();
            // SAFETY: controller done with the buffer.
            unsafe {
                self.buffer
                    .copy_to_nonoverlapping(chunk.as_mut_ptr(), chunk.len())
            };
        }
        Ok(())
    }

    pub fn write(&mut self, page: u64, data: &[u8]) -> Result<(), Error> {
        let (pages, []) = data.as_chunks::<PAGE>() else {
            return Err(Error);
        };
        for (page, chunk) in (page..).step_by(CHUNK).zip(pages.chunks(CHUNK)) {
            let bytes = chunk.as_flattened();
            // SAFETY: controller idle between commands.
            unsafe {
                self.buffer
                    .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
            };
            self.transfer(WRITE, page, chunk.len())?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        self.command(IO, FLUSH, NAMESPACE, NO_DATA, &[])?;
        if let Some(state) = self.rest {
            let arguments = [POWER_MANAGEMENT, state];
            let _ = self.command(ADMIN, SET_FEATURES, 0, NO_DATA, &arguments);
        }
        Ok(())
    }

    pub fn can_purge(&self) -> bool {
        self.sanitize & (BLOCK_ERASE_SUPPORTED | CRYPTO_ERASE_SUPPORTED) != 0
            || self.format.is_some()
    }

    pub fn purge(&mut self) -> Purge {
        let sanitize = [
            (BLOCK_ERASE, BLOCK_ERASE_SUPPORTED),
            (CRYPTO_ERASE, CRYPTO_ERASE_SUPPORTED),
        ];
        for (action, supported) in sanitize {
            if self.sanitize & supported != 0 && self.sanitize_with(action).is_ok() {
                return Purge::Done;
            }
        }
        if let Some(format) = self.format {
            for erase in [ERASE_USER_DATA, ERASE_CRYPTOGRAPHICALLY] {
                let arguments = [format | erase << SECURE_ERASE_SHIFT];
                let erased = self.command(ADMIN, FORMAT_NVM, NAMESPACE, NO_DATA, &arguments);
                if erased.is_ok() {
                    return Purge::Done;
                }
            }
        }
        if self.can_purge() {
            Purge::Failed
        } else {
            Purge::Unsupported
        }
    }

    fn sanitize_with(&mut self, action: u32) -> Result<(), Error> {
        let arguments = [action | UNRESTRICTED_EXIT];
        self.command(ADMIN, SANITIZE, 0, NO_DATA, &arguments)?;
        for _ in (0..PURGE_TIMEOUT).step_by(SANITIZE_POLL as usize) {
            apic::spin_until(SANITIZE_POLL, || false);
            let log = [self.buffer.addr(), 0];
            let arguments = [SANITIZE_STATUS_LOG];
            self.command(ADMIN, GET_LOG_PAGE, ALL_NAMESPACES, log, &arguments)?;
            // SAFETY: controller wrote the log's first dword.
            match unsafe { self.buffer.add(SANITIZE_STATUS).read() } & SANITIZE_STATE {
                SANITIZED => return Ok(()),
                SANITIZING => {}
                _ => break,
            }
        }
        let arguments = [EXIT_FAILURE_MODE];
        let _ = self.command(ADMIN, SANITIZE, 0, NO_DATA, &arguments);
        Err(Error)
    }

    pub fn shutdown(&self) {
        let registers = self.registers;
        write(registers + CC, read(registers + CC) | CC_NORMAL_SHUTDOWN);
        let _ = wait(TIMEOUT, || {
            read(registers + CSTS) & CSTS_SHUTDOWN_STATUS == CSTS_SHUTDOWN_COMPLETE
        });
    }
}

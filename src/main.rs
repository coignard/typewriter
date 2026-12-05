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

#![cfg_attr(not(test), no_std, no_main)]
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(dead_code))]

extern crate alloc;

mod app;
mod config;
mod crypto;
mod disk;
mod editor;
mod fs;
mod keyboard;
mod openpgp;
mod rng;
mod sb;
mod screen;
mod shell;
mod store;
mod terminal;

use hal::boot::Machine;

use crate::sb::Boot;

const INSECURE: bool = cfg!(feature = "insecure-dev");
const MEMORY_MARGIN: usize = 128 << 20;
const PANIC_MESSAGE: usize = 200;

#[cfg(not(test))]
#[uefi::entry]
fn main() -> uefi::Status {
    hal::boot::start(run)
}

fn run(machine: Machine) -> ! {
    let self_tested = rng::self_test() && openpgp::self_test();
    let boot = sb::judge(&machine.secure_boot, sb::KEYS.as_ref());
    let image = machine.image.filter(|_| machine.image_verified || INSECURE);
    if let Some(problem) = problem(&machine, &boot, self_tested, image) {
        die(problem)
    }
    let disk = machine.disk.unwrap_or_else(|why| die(why));
    let screen = screen::Screen::new(machine.framebuffer);
    let setup = boot == Boot::Setup;
    let mut app = app::App::new(screen, disk, image, machine.stick, machine.tpm, setup);
    loop {
        while let Some(byte) = hal::keyboard::poll() {
            app.feed(byte);
        }
        app.idle();
        app.draw();
        hal::cpu::wipe_stack();
        hal::apic::sleep(app.deadline());
    }
}

fn problem(
    machine: &Machine,
    boot: &Boot,
    self_tested: bool,
    image: Option<&[u8]>,
) -> Option<&'static str> {
    let unowned = match boot {
        Boot::Open(why) if !INSECURE => Some(*why),
        _ => None,
    };
    let unscrubbed = !machine.memory_scrub && !hal::cpu::in_vm();
    let small = machine.heap_bytes < crypto::Params::here().bytes() + MEMORY_MARGIN;
    let setup = *boot == Boot::Setup;
    [
        (!self_tested).then_some("Self-test failed"),
        machine.debug_enabled.then_some("Silicon debug is on"),
        unowned,
        (!machine.stick && image.is_none() && !setup).then_some("No image"),
        machine.disk.as_ref().err().copied(),
        (unscrubbed && !setup).then_some("No MOR"),
        small.then_some("Not enough memory"),
    ]
    .into_iter()
    .flatten()
    .next()
}

pub fn die(message: &str) -> ! {
    hal::firmware::wipe_n_halt(|| screen::panic(message))
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    use core::fmt::Write;

    struct Line {
        bytes: [u8; PANIC_MESSAGE],
        length: usize,
    }

    impl Write for Line {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let fit = text.floor_char_boundary(self.bytes.len() - self.length);
            self.bytes[self.length..][..fit].copy_from_slice(&text.as_bytes()[..fit]);
            self.length += fit;
            Ok(())
        }
    }

    let mut line = Line {
        bytes: [0; _],
        length: 0,
    };
    let _ = write!(line, "{}", info.message());
    if let Some(location) = info.location() {
        let _ = write!(line, " at {location}");
    }
    die(core::str::from_utf8(&line.bytes[..line.length]).unwrap_or("Panic"))
}

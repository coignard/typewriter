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

use core::ops::Range;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use x86_64::instructions::interrupts::without_interrupts;

use crate::pci;

const BACKLIGHT_CONTROL: u64 = 0xC8250;
const BACKLIGHT_PWM: u64 = 0xC8254;
const BACKLIGHT_INVERTED: u32 = 1 << 29;
const BACKLIGHT_MAXIMUM_SHIFT: u32 = 16;
const INTEL: u16 = 0x8086;
const VGA: u32 = 0x03_00;
const INTERFACE_BITS: u32 = 8;
const GLYPH_WIDTH: usize = 16;
const GLYPH_HEIGHT: usize = 32;
const ROW_BYTES: usize = GLYPH_WIDTH / u8::BITS as usize;
const GLYPH_BYTES: usize = ROW_BYTES * GLYPH_HEIGHT;
const LEFTMOST: u16 = 1 << (u16::BITS - 1);

#[derive(Clone, Copy)]
pub struct Framebuffer {
    pixels: *const [AtomicU32],
    stride: usize,
    bgr: bool,
    pub width: usize,
    pub height: usize,
}

static mut SCREEN: Option<Framebuffer> = None;

impl Framebuffer {
    pub(crate) unsafe fn new(
        base: *mut u32,
        width: usize,
        height: usize,
        stride: usize,
        bgr: bool,
    ) -> Self {
        let screen = Self {
            pixels: ptr::slice_from_raw_parts(base.cast(), stride * height),
            stride,
            bgr,
            width,
            height,
        };
        // SAFETY: caller: once, before interrupts.
        unsafe { (&raw mut SCREEN).write(Some(screen)) };
        screen
    }

    pub fn screen() -> Option<Self> {
        // SAFETY: written once, before any reader.
        unsafe { (&raw const SCREEN).read() }
    }

    pub(crate) fn range(&self) -> Range<u64> {
        let start = self.pixels.addr() as u64;
        start..start + (self.pixels.len() * size_of::<AtomicU32>()) as u64
    }

    fn pixel(&self, rgb: u32) -> u32 {
        if self.bgr {
            rgb
        } else {
            rgb.swap_bytes() >> u8::BITS
        }
    }

    fn rows(&self, x: Range<usize>, y: Range<usize>) -> impl Iterator<Item = &[AtomicU32]> {
        let fits = x.end <= self.width && y.end <= self.height;
        // SAFETY: stride * height mapped pixels, per `new`'s caller.
        let pixels = unsafe { &*self.pixels };
        (if fits { y } else { 0..0 }).map(move |row| &pixels[row * self.stride..][x.clone()])
    }

    pub fn fill(&self, rgb: u32) {
        self.rect(0, 0, self.width, self.height, rgb);
    }

    pub fn rect(&self, x: usize, y: usize, width: usize, height: usize, rgb: u32) {
        let color = self.pixel(rgb);
        for row in self.rows(x..x + width, y..y + height) {
            for pixel in row {
                pixel.store(color, Relaxed);
            }
        }
    }

    pub fn glyph(&self, x: usize, y: usize, bits: &[u8; GLYPH_BYTES], (ink, paper): (u32, u32)) {
        let (ink, paper) = (self.pixel(ink), self.pixel(paper));
        for (row, bits) in self
            .rows(x..x + GLYPH_WIDTH, y..y + GLYPH_HEIGHT)
            .zip(bits.as_chunks::<ROW_BYTES>().0)
        {
            let bits = u16::from_be_bytes(*bits);
            for (col, pixel) in row.iter().enumerate() {
                let lit = bits << col & LEFTMOST != 0;
                pixel.store(if lit { ink } else { paper }, Relaxed);
            }
        }
    }
}

pub struct Spinner {
    pub x: usize,
    pub y: usize,
    pub ink: u32,
    pub paper: u32,
    pub frames: &'static [(&'static [u8; GLYPH_BYTES], u32)],
}

impl Spinner {
    fn paint(&self, frame: &[u8; GLYPH_BYTES]) {
        if let Some(screen) = Framebuffer::screen() {
            screen.glyph(self.x, self.y, frame, (self.ink, self.paper));
        }
    }
}

static mut SPINNING: Option<(Spinner, usize)> = None;

pub fn spin<T>(spinner: Spinner, work: impl FnOnce() -> T) -> T {
    let spinning = &raw mut SPINNING;
    // SAFETY: interrupts off: `tick` can't run.
    without_interrupts(|| unsafe { spinning.write(Some((spinner, 0))) });
    let result = work();
    // SAFETY: as above.
    if let Some((spinner, _)) = without_interrupts(|| unsafe { spinning.replace(None) })
        && let Some(&(frame, _)) = spinner.frames.first()
    {
        spinner.paint(frame);
    }
    result
}

pub(crate) fn next_delay() -> Option<u32> {
    // SAFETY: interrupts off: `tick` can't run.
    let (spinner, step) = unsafe { (&raw const SPINNING).as_ref() }?.as_ref()?;
    spinner
        .frames
        .get(*step)
        .map(|&(_, milliseconds)| milliseconds)
}

pub(crate) fn tick() -> Option<u32> {
    // SAFETY: others touch it only with interrupts off.
    let (spinner, step) = unsafe { (&raw mut SPINNING).as_mut() }?.as_mut()?;
    *step = (*step + 1).checked_rem(spinner.frames.len())?;
    let (frame, milliseconds) = spinner.frames[*step];
    spinner.paint(frame);
    Some(milliseconds)
}

pub(crate) unsafe fn full_brightness() {
    let gpu = pci::find(|vendor, class| vendor == INTEL && class >> INTERFACE_BITS == VGA);
    let Some(registers) = gpu.map(pci::bar64).filter(|&registers| registers != 0) else {
        return;
    };
    let control = (registers + BACKLIGHT_CONTROL) as *const u32;
    let pwm = (registers + BACKLIGHT_PWM) as *mut u32;
    // SAFETY: caller: boot services run, so the GPU's BAR is mapped.
    unsafe {
        let max = pwm.read_volatile() >> BACKLIGHT_MAXIMUM_SHIFT;
        let inverted = control.read_volatile() & BACKLIGHT_INVERTED != 0;
        pwm.write_volatile(max << BACKLIGHT_MAXIMUM_SHIFT | if inverted { 0 } else { max });
    }
}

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
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};

use hal::display::{Framebuffer, Spinner};

const FONT: &[u8] = include_bytes!("../assets/font.psf");
const HEADER: usize = 32;
pub const WIDTH: usize = 16;
pub const HEIGHT: usize = 32;
const GLYPH: usize = WIDTH / u8::BITS as usize * HEIGHT;
const GLYPHS: usize = 256;
const UNICODE: usize = HEADER + GLYPHS * GLYPH;
const SEPARATOR: u8 = 0xFF;
const BAR_FROM_BOTTOM: usize = 2;
const OPEN: &str = "[ ";
const CLOSE: &str = " ]";
const MENU_PADDING: usize = 4;
const BORDERS: usize = 2;
const GAP: usize = 1;
const SCALE: usize = 2;
const ROW_BYTES: usize = GLYPH / HEIGHT;
const NIBBLE: u32 = 4;
const LOW_NIBBLE: u8 = 0xF;
const NIBBLE_TOP: u8 = 1 << (NIBBLE - 1);
const WIDE_PIXEL: u8 = 0b1100_0000;
const BEAT: u32 = 70;

const BLACK: u32 = 0x000000;
const GRAY: u32 = 0xAAAAAA;
const WHITE: u32 = 0xFFFFFF;
const RED: u32 = 0xAA0000;
const YELLOW: u32 = 0xF5C542;

const FACE: [&[u8; 21]; 17] = [
    b"..#####.......#......",
    b".#.....#.....#..###..",
    b"#..###.......#.#...#.",
    b"#.#...#......#.#.#..#",
    b"#.#.#.#......#.#..#.#",
    b"#..#..#......#..##..#",
    b".#...#........#....#.",
    b"..###..........####..",
    b".....................",
    b".....................",
    b".............######..",
    b".........####........",
    b"....#####..#.#.......",
    b".###....#..#.#.......",
    b"........#..#.#.......",
    b".........#...#.......",
    b"..........###........",
];
const FACE_PIXEL: usize = 4;

const SIGN: [&[u8; 42]; 37] = [
    b"...................####...................",
    b"..................######..................",
    b"..................######..................",
    b".................########.................",
    b".................########.................",
    b"................##########................",
    b"................####..####................",
    b"...............####....####...............",
    b"..............#####....#####..............",
    b"..............####......####..............",
    b".............#####......#####.............",
    b".............####..####..####.............",
    b"............####...####...####............",
    b"............####...####...####............",
    b"...........####....####....####...........",
    b"..........#####....####....#####..........",
    b"..........####.....####.....####..........",
    b".........#####.....####.....#####.........",
    b".........####......####......####.........",
    b"........####.......####.......####........",
    b".......#####.......####.......#####.......",
    b".......####........####........####.......",
    b"......#####........####........#####......",
    b"......####.........####.........####......",
    b".....#####......................#####.....",
    b".....####........................####.....",
    b"....####..........................####....",
    b"...#####...........####...........#####...",
    b"...####............####............####...",
    b"..#####............####............#####..",
    b"..####.............####.............####..",
    b".#####.............####.............#####.",
    b".####................................####.",
    b"##########################################",
    b"##########################################",
    b"##########################################",
    b".########################################.",
];

const SIGN_PIXEL: usize = 2;

pub const KEY_ICON: char = '\u{E000}';

static KEY_FRAMES: [[u8; GLYPH]; 6] = [
    double([
        0x00, 0x00, 0x78, 0xCC, 0xCC, 0xCC, 0x78, 0x30, 0x30, 0x3C, 0x30, 0x38, 0, 0, 0, 0,
    ]),
    double([
        0x00, 0x30, 0x48, 0x48, 0x48, 0x30, 0x30, 0x30, 0x38, 0x30, 0x30, 0, 0, 0, 0, 0,
    ]),
    double([
        0x00, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0, 0, 0, 0, 0,
    ]),
    double([
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0, 0, 0, 0, 0, 0,
    ]),
    double([
        0x30, 0x48, 0x48, 0x48, 0x30, 0x30, 0x30, 0x70, 0x30, 0x30, 0, 0, 0, 0, 0, 0,
    ]),
    double([
        0x78, 0xCC, 0xCC, 0xCC, 0x78, 0x30, 0x30, 0xF0, 0x30, 0x70, 0, 0, 0, 0, 0, 0,
    ]),
];

static TURN: [(&[u8; GLYPH], u32); 11] = [
    (&KEY_FRAMES[0], 2 * BEAT),
    (&KEY_FRAMES[1], BEAT),
    (&KEY_FRAMES[2], 2 * BEAT),
    (&KEY_FRAMES[3], BEAT),
    (&KEY_FRAMES[4], BEAT),
    (&KEY_FRAMES[5], 3 * BEAT),
    (&KEY_FRAMES[4], BEAT),
    (&KEY_FRAMES[3], BEAT),
    (&KEY_FRAMES[2], 2 * BEAT),
    (&KEY_FRAMES[1], BEAT),
    (&KEY_FRAMES[0], BEAT),
];

const fn double(rows: [u8; HEIGHT / SCALE]) -> [u8; GLYPH] {
    let mut glyph = [0; GLYPH];
    let mut i = 0;
    while i < GLYPH {
        let half = if i % ROW_BYTES == 0 {
            rows[i / (ROW_BYTES * SCALE)] >> NIBBLE
        } else {
            rows[i / (ROW_BYTES * SCALE)] & LOW_NIBBLE
        };
        let mut bit = 0;
        while bit < NIBBLE {
            if half & NIBBLE_TOP >> bit != 0 {
                glyph[i] |= WIDE_PIXEL >> (SCALE as u32 * bit);
            }
            bit += 1;
        }
        i += 1;
    }
    glyph
}

#[derive(Clone, Copy, PartialEq)]
pub enum Paint {
    Text,
    Inverse,
    Error,
}

pub type Cell = (char, Paint);

const BLANK: Cell = (' ', Paint::Text);

pub struct Row {
    pub x: usize,
    pub y: usize,
    pub cells: Vec<Cell>,
}

impl Row {
    pub fn new(x: usize, y: usize, cols: usize, text: impl IntoIterator<Item = char>) -> Self {
        let mut cells: Vec<Cell> = text.into_iter().map(|c| (c, Paint::Text)).collect();
        cells.resize(cols, BLANK);
        Self { x, y, cells }
    }
}

fn characters() -> impl Iterator<Item = &'static str> {
    FONT[UNICODE..]
        .split(|&b| b == SEPARATOR)
        .map(|entry| core::str::from_utf8(entry).unwrap_or_default())
}

fn find_glyph(c: char) -> usize {
    let shows = |wanted| characters().position(|text| text.contains(wanted));
    shows(c).or_else(|| shows('?')).unwrap_or_default()
}

fn glyph(index: usize) -> &'static [u8; GLYPH] {
    &FONT[HEADER..].as_chunks().0[index]
}

fn colors((c, paint): Cell) -> (u32, u32) {
    match paint {
        Paint::Text if c == KEY_ICON => (WHITE, BLACK),
        Paint::Text => (GRAY, BLACK),
        Paint::Inverse => (BLACK, GRAY),
        Paint::Error => (WHITE, RED),
    }
}

pub struct Screen {
    framebuffer: Framebuffer,
    glyphs: BTreeMap<char, usize>,
    shown: Vec<Row>,
}

impl Screen {
    pub fn new(framebuffer: Framebuffer) -> Self {
        let glyphs = characters()
            .enumerate()
            .flat_map(|(index, text)| text.chars().map(move |c| (c, index)))
            .collect();
        Self {
            framebuffer,
            glyphs,
            shown: Vec::new(),
        }
    }

    pub fn width(&self) -> usize {
        self.framebuffer.width
    }

    pub fn height(&self) -> usize {
        self.framebuffer.height
    }

    pub fn bar(&self) -> usize {
        self.height() - BAR_FROM_BOTTOM * HEIGHT
    }

    fn bitmap(&self, c: char) -> &'static [u8; GLYPH] {
        match self.glyphs.get(&c) {
            _ if c == KEY_ICON => &KEY_FRAMES[0],
            Some(&index) => glyph(index),
            None => glyph(find_glyph(c)),
        }
    }

    pub fn warning(&mut self, text: &str) {
        self.shown.clear();
        alert(
            YELLOW,
            BLACK,
            &SIGN,
            SIGN_PIXEL,
            &text.lines().collect::<Vec<_>>(),
        );
    }

    pub fn clear(&mut self) {
        self.framebuffer.fill(BLACK);
        self.shown.clear();
    }

    pub fn show(&mut self, rows: Vec<Row>) {
        let mut old = core::mem::replace(&mut self.shown, rows);
        let layout = |row: &Row| (row.x, row.y, row.cells.len());
        if !old.iter().map(layout).eq(self.shown.iter().map(layout)) {
            self.framebuffer.fill(BLACK);
            old.clear();
        }
        for (i, row) in self.shown.iter().enumerate() {
            for (col, &cell) in row.cells.iter().enumerate() {
                if cell != old.get(i).map_or(BLANK, |old| old.cells[col]) {
                    let (x, bitmap) = (row.x + col * WIDTH, self.bitmap(cell.0));
                    self.framebuffer.glyph(x, row.y, bitmap, colors(cell));
                }
            }
        }
    }

    pub fn status(&self, message: &str, paint: Paint) -> Row {
        let cols = self.width() / WIDTH;
        let mut row = Row::new(0, self.bar(), cols, []);
        let start = cols.saturating_sub(OPEN.len() + message.chars().count() + CLOSE.len()) / 2;
        let text = OPEN.chars().chain(message.chars()).chain(CLOSE.chars());
        for (cell, c) in row.cells[start..].iter_mut().zip(text) {
            *cell = (c, paint);
        }
        row
    }

    pub fn menu(&self, items: &[&str], selected: usize) -> Vec<Row> {
        let inner = items
            .iter()
            .map(|item| item.chars().count())
            .max()
            .unwrap_or(0)
            + MENU_PADDING;
        let left = (self.width() / WIDTH).saturating_sub(inner + BORDERS) / 2 * WIDTH;
        let top = (self.height() / HEIGHT).saturating_sub(items.len() + BORDERS) / 2;
        let row = |i: usize, text: String| {
            Row::new(left, (top + i) * HEIGHT, inner + BORDERS, text.chars())
        };
        let edge = "─".repeat(inner);
        let mut rows = vec![row(0, format!("┌{edge}┐"))];
        for (i, item) in items.iter().enumerate() {
            let mut line = row(i + 1, format!("│{item:^inner$}│"));
            if i == selected {
                for cell in &mut line.cells[1..=inner] {
                    cell.1 = Paint::Inverse;
                }
            }
            rows.push(line);
        }
        rows.push(row(items.len() + 1, format!("└{edge}┘")));
        rows
    }

    pub fn centered(&self, lines: &[String]) -> Vec<Row> {
        let cols = self.width() / WIDTH;
        let top = (self.height() / HEIGHT).saturating_sub(lines.len()) / 2;
        let row = |(i, line): (usize, &String)| {
            let count = line.chars().count().min(cols);
            Row::new(
                (cols - count) / 2 * WIDTH,
                (top + i) * HEIGHT,
                count,
                line.chars(),
            )
        };
        lines.iter().enumerate().map(row).collect()
    }

    pub fn turn<T>(&self, work: impl FnOnce() -> T) -> T {
        let key = self.shown.iter().find_map(|row| {
            let col = row.cells.iter().position(|&(c, _)| c == KEY_ICON)?;
            Some((row.x + col * WIDTH, row.y))
        });
        let Some((x, y)) = key else {
            return work();
        };
        let spinner = Spinner {
            x,
            y,
            ink: WHITE,
            paper: BLACK,
            frames: &TURN,
        };
        hal::display::spin(spinner, work)
    }
}

pub fn panic(message: &str) {
    let lines: &[&str] = if message.is_empty() { &[] } else { &[message] };
    alert(RED, WHITE, &FACE, FACE_PIXEL, lines);
}

fn alert<const N: usize>(
    paper: u32,
    ink: u32,
    picture: &[&[u8; N]],
    pixel: usize,
    lines: &[impl AsRef<str>],
) {
    let Some(screen) = Framebuffer::screen() else {
        return;
    };
    let size = (N * pixel, picture.len() * pixel);
    let text = if lines.is_empty() {
        0
    } else {
        (GAP + lines.len()) * HEIGHT
    };
    let top = screen.height.saturating_sub(size.1 + text) / 2;
    let left = screen.width.saturating_sub(size.0) / 2;
    screen.fill(paper);
    for (y, row) in picture.iter().enumerate() {
        for (x, _) in row.iter().enumerate().filter(|&(_, &c)| c == b'#') {
            screen.rect(left + x * pixel, top + y * pixel, pixel, pixel, ink);
        }
    }
    for (i, line) in lines.iter().enumerate() {
        let line = line.as_ref().trim_end();
        let count = line.chars().count().min(screen.width / WIDTH);
        let (start, y) = (
            (screen.width - count * WIDTH) / 2,
            top + size.1 + (GAP + i) * HEIGHT,
        );
        for (c, x) in line.chars().take(count).zip((start..).step_by(WIDTH)) {
            screen.glyph(x, y, glyph(find_glyph(c)), (ink, paper));
        }
    }
}

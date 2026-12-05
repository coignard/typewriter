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

use crate::crypto::Sealed;
use crate::keyboard::{Key, Press};
use crate::screen::{HEIGHT, KEY_ICON, Paint, Row, Screen, WIDTH};

const SCROLLBACK: usize = 100;
const MAX_INPUT: usize = 4096;

#[derive(Default)]
pub struct Input {
    pub text: Vec<char>,
    pub cursor: usize,
    recalled: Option<(usize, String)>,
}

impl Input {
    pub fn new(text: &str) -> Self {
        let text: Vec<char> = text.chars().collect();
        Self {
            cursor: text.len(),
            text,
            recalled: None,
        }
    }

    pub fn take(&mut self) -> String {
        core::mem::take(self).text.into_iter().collect()
    }

    pub fn recall(&mut self, history: &[Sealed], older: bool) {
        let at = self.recalled.as_ref().map_or(history.len(), |&(at, _)| at);
        let next = if older {
            at.checked_sub(1)
        } else {
            (at < history.len()).then_some(at + 1)
        };
        let Some(next) = next else {
            return;
        };
        let draft = match self.recalled.take() {
            Some((_, draft)) => draft,
            None => self.take(),
        };
        *self = match history.get(next) {
            Some(line) => Self {
                recalled: Some((next, draft)),
                ..Self::new(&line.open())
            },
            None => Self::new(&draft),
        };
    }

    pub fn put(&mut self, c: char) {
        if self.text.len() < MAX_INPUT {
            self.text.insert(self.cursor, c);
            self.cursor += 1;
        }
    }

    pub fn key(&mut self, press: Press) {
        match (press.ctrl, press.key) {
            (false, Key::Char(c)) => self.put(c),
            (_, Key::Backspace) if self.cursor > 0 => {
                self.cursor -= 1;
                self.text.remove(self.cursor);
            }
            (_, Key::Delete) if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            (_, Key::Left) => self.cursor = self.cursor.saturating_sub(1),
            (_, Key::Right) => self.cursor = (self.cursor + 1).min(self.text.len()),
            (_, Key::Home) | (true, Key::Char('a')) => self.cursor = 0,
            (_, Key::End) | (true, Key::Char('e')) => self.cursor = self.text.len(),
            _ => {}
        }
    }
}

#[derive(Default)]
pub struct Secret(Option<Sealed>);

impl Secret {
    pub fn key(&mut self, press: Press) {
        let mut text = self.take();
        match (press.ctrl, press.key) {
            (false, Key::Char(c)) if text.chars().count() < MAX_INPUT => text.push(c),
            (_, Key::Backspace) => {
                text.pop();
            }
            (true, Key::Char('u')) => text.clear(),
            _ => {}
        }
        self.0 = Some(Sealed::new(&text));
    }

    pub fn take(&mut self) -> String {
        self.0.take().map_or_default(|sealed| sealed.open())
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Typing {
    Visible,
    Hidden,
    Busy,
}

enum Lines {
    Plain(String),
    Sealed(Sealed),
}

pub struct Terminal {
    lines: Lines,
    pub input: Input,
    pub secret: Secret,
}

impl Terminal {
    pub fn plain() -> Self {
        Self::with(Lines::Plain(String::new()))
    }

    pub fn sealed() -> Self {
        Self::with(Lines::Sealed(Sealed::new("")))
    }

    fn with(lines: Lines) -> Self {
        Self {
            lines,
            input: Input::default(),
            secret: Secret::default(),
        }
    }

    pub fn text(&self) -> String {
        match &self.lines {
            Lines::Plain(text) => text.clone(),
            Lines::Sealed(sealed) => sealed.open(),
        }
    }

    pub fn set_text(&mut self, text: &str) {
        self.lines = match self.lines {
            Lines::Plain(_) => Lines::Plain(text.into()),
            Lines::Sealed(_) => Lines::Sealed(Sealed::new(text)),
        };
    }

    pub fn print(&mut self, text: &str) {
        let mut all = self.text();
        for line in text.lines() {
            all.push_str(line);
            all.push('\n');
        }
        let excess = all.lines().count().saturating_sub(SCROLLBACK);
        let kept: String = all.split_inclusive('\n').skip(excess).collect();
        self.set_text(&kept);
    }

    pub fn clear(&mut self) {
        self.set_text("");
    }

    pub fn rows(&self, label: &str, typing: Typing, cursor_on: bool, screen: &Screen) -> Vec<Row> {
        let (cols, rows) = (screen.width() / WIDTH, screen.height() / HEIGHT);
        let input = if typing == Typing::Visible {
            &self.input
        } else {
            &Input::default()
        };
        let mut prompt: Vec<char> = label.chars().collect();
        let cursor = prompt.len() + input.cursor;
        prompt.extend(&input.text);
        prompt.push(' ');
        let mut lines: Vec<Vec<char>> = Vec::new();
        for line in self.text().lines() {
            let line: Vec<char> = line.chars().collect();
            lines.extend(line.chunks(cols).map(<[char]>::to_vec));
            if line.is_empty() {
                lines.push(Vec::new());
            }
        }
        let cursor_row = lines.len() + cursor / cols;
        lines.extend(prompt.chunks(cols).map(<[char]>::to_vec));
        let first = lines.len().saturating_sub(rows).min(cursor_row);
        let mut shown: Vec<Row> = (0..rows)
            .map(|i| {
                let text = lines.get(first + i).into_iter().flatten().copied();
                Row::new(0, i * HEIGHT, cols, text)
            })
            .collect();
        let cell = &mut shown[cursor_row - first].cells[cursor % cols];
        match typing {
            Typing::Hidden => *cell = (KEY_ICON, Paint::Text),
            Typing::Visible if cursor_on => cell.1 = Paint::Inverse,
            Typing::Visible | Typing::Busy => {}
        }
        shown
    }
}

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
use alloc::vec;
use alloc::vec::Vec;

use crate::config::Config;
use crate::crypto::Sealed;
use crate::keyboard::{Key, Press};
use crate::screen::{HEIGHT, Paint, Row, Screen, WIDTH};
use crate::terminal::Input;

const MESSAGE_KEYS: u8 = 20;
const TAB: &str = "    ";
const PAGE_OVERLAP: usize = 2;

const ALIASES: [(char, Key); 10] = [
    ('a', Key::Home),
    ('e', Key::End),
    ('b', Key::Left),
    ('f', Key::Right),
    ('p', Key::Up),
    ('n', Key::Down),
    ('y', Key::PageUp),
    ('v', Key::PageDown),
    ('d', Key::Delete),
    ('h', Key::Backspace),
];

fn is_blank(c: &char) -> bool {
    matches!(c, ' ' | '\t')
}

fn is_word(c: Option<&char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric())
}

fn edges(line: &[char], config: &Config) -> Vec<usize> {
    let atblanks = config.softwrap && config.atblanks;
    let mut edges = vec![0];
    let mut start = 0;
    loop {
        let rest = line.len() - start;
        start = if rest > config.fill {
            line[start..start + config.fill]
                .iter()
                .rposition(|c| atblanks && is_blank(c))
                .map_or(start + config.fill, |i| start + i + 1)
        } else if rest == config.fill && config.softwrap {
            line.len()
        } else {
            break;
        };
        edges.push(start);
    }
    edges.push(line.len());
    edges
}

fn chunk_of(edges: &[usize], x: usize) -> usize {
    edges[..edges.len() - 1].partition_point(|&start| start <= x) - 1
}

fn rightmost(edges: &[usize], chunk: usize) -> usize {
    edges[chunk + 1] - usize::from(chunk + 2 < edges.len())
}

fn break_at(text: &[char], goal: usize) -> Option<usize> {
    if text.len() <= goal {
        return None;
    }
    let after = || Some(goal + 1 + text[goal + 1..].iter().position(is_blank)?);
    let blank = text[..=goal].iter().rposition(is_blank).or_else(after)?;
    Some(blank + text[blank + 1..].iter().take_while(|c| is_blank(c)).count())
}

pub fn counted(verb: &str, text: &str) -> String {
    let lines = text.lines().count();
    format!("{verb} {lines} line{}", if lines == 1 { "" } else { "s" })
}

fn line_height(config: &Config) -> usize {
    (HEIGHT as f32 * config.spacing) as usize
}

pub fn text_rows(screen: &Screen, config: &Config) -> usize {
    (screen.bar() / line_height(config)).max(1)
}

#[derive(Clone, Copy, PartialEq)]
enum Ask {
    Write { exit: bool },
    Insert,
    SaveModified,
}

impl Ask {
    fn label(self) -> &'static str {
        match self {
            Self::Write { .. } => "Write to File: ",
            Self::Insert => "File to insert [from ./]: ",
            Self::SaveModified => "Save modified buffer? ",
        }
    }
}

pub enum Request {
    Save { name: String, exit: bool },
    Insert(String),
    Exit,
}

type Chunk = (usize, usize);

pub struct Editor {
    path: Sealed,
    lines: Vec<Sealed>,
    line: usize,
    x: usize,
    goal_x: usize,
    top: Chunk,
    spill: Option<usize>,
    modified: bool,
    prompt: Option<(Ask, Input)>,
    message: Option<(String, Paint)>,
    keys_since_message: u8,
    cutting: bool,
}

impl Editor {
    pub fn new(path: &str, content: &str, at_end: bool) -> Self {
        let lines: Vec<Sealed> = content.lines().chain([""]).map(Sealed::new).collect();
        Self {
            path: Sealed::new(path),
            line: if at_end { lines.len() - 1 } else { 0 },
            lines,
            x: 0,
            goal_x: 0,
            top: (0, 0),
            spill: None,
            modified: false,
            prompt: None,
            message: None,
            keys_since_message: 0,
            cutting: false,
        }
    }

    pub fn path(&self) -> String {
        self.path.open()
    }

    pub fn set_path(&mut self, path: &str) {
        self.path = Sealed::new(path);
    }

    pub fn modified(&self) -> bool {
        self.modified
    }

    pub fn content(&self) -> String {
        let lines: Vec<String> = self.lines.iter().map(Sealed::open).collect();
        lines.join("\n")
    }

    pub fn say(&mut self, text: impl Into<String>, paint: Paint) {
        self.message = Some((text.into(), paint));
        self.keys_since_message = 0;
    }

    pub fn saved(&mut self) {
        self.modified = false;
        self.say(counted("Wrote", &self.content()), Paint::Inverse);
    }

    pub fn dismiss(&mut self) {
        (self.prompt, self.message) = (None, None);
    }

    pub fn press(
        &mut self,
        press: Press,
        config: &Config,
        rows: usize,
        cutbuffer: &mut Option<Sealed>,
    ) -> Option<Request> {
        self.keys_since_message = self.keys_since_message.saturating_add(1);
        if self.keys_since_message > MESSAGE_KEYS {
            self.message = None;
        }
        let cutting = core::mem::take(&mut self.cutting);
        if self.prompt.is_some() {
            return self.answer(press);
        }
        match (press.ctrl, press.key) {
            (true, Key::Char('s')) => {
                return Some(Request::Save {
                    name: self.path(),
                    exit: false,
                });
            }
            (true, Key::Char('o')) => {
                self.prompt = Some((Ask::Write { exit: false }, Input::new(&self.path())));
            }
            (true, Key::Char('r')) => self.prompt = Some((Ask::Insert, Input::default())),
            (true, Key::Char('x')) if self.modified => {
                self.prompt = Some((Ask::SaveModified, Input::default()));
            }
            (true, Key::Char('x')) => return Some(Request::Exit),
            (true, Key::Char('k')) => {
                self.cutting = true;
                let Some(text) = self.cut() else {
                    self.say("Nothing was cut", Paint::Inverse);
                    return None;
                };
                let kept = cutbuffer.as_ref().filter(|_| cutting).map(Sealed::open);
                *cutbuffer = Some(Sealed::new(&(kept.unwrap_or_default() + &text)));
                self.message = None;
            }
            (true, Key::Char('u')) => {
                let Some(cut) = cutbuffer else {
                    self.say("Cutbuffer is empty", Paint::Error);
                    return None;
                };
                self.type_in(&cut.open(), config);
                self.message = None;
            }
            (ctrl, key) => self.key(key, ctrl, config, rows),
        }
        None
    }

    fn answer(&mut self, press: Press) -> Option<Request> {
        let (ask, input) = self.prompt.as_mut()?;
        let ask = *ask;
        let question = ask == Ask::SaveModified;
        match (press.ctrl, press.key) {
            (true, Key::Char('c')) | (_, Key::Escape) => {
                self.prompt = None;
                self.say("Cancelled", Paint::Inverse);
            }
            (false, Key::Char('y' | 'Y' | 'н' | 'Н')) if question => {
                self.prompt = Some((Ask::Write { exit: true }, Input::new(&self.path())));
            }
            (false, Key::Char('n' | 'N' | 'т' | 'Т')) if question => return Some(Request::Exit),
            (_, Key::Enter) if !question => {
                let name = input.take();
                self.prompt = None;
                match ask {
                    _ if name.is_empty() => self.say("Cancelled", Paint::Inverse),
                    Ask::Insert => return Some(Request::Insert(name)),
                    Ask::Write { exit } => return Some(Request::Save { name, exit }),
                    Ask::SaveModified => {}
                }
            }
            _ if !question => input.key(press),
            _ => {}
        }
        None
    }

    pub fn rows(&self, screen: &Screen, config: &Config, cursor_on: bool) -> Vec<Row> {
        let line = line_height(config);
        let left = if config.center {
            screen.width().saturating_sub(config.fill * WIDTH) / 2
        } else {
            0
        };
        let width = (config.fill + 1).min((screen.width() - left) / WIDTH);
        let (texts, row, column) = self.view(text_rows(screen, config), config);
        let mut rows: Vec<Row> = texts
            .into_iter()
            .enumerate()
            .map(|(i, text)| Row::new(left, i * line, width, text))
            .collect();
        if self.prompt.is_none()
            && cursor_on
            && let Some(cell) = rows.get_mut(row).and_then(|row| row.cells.get_mut(column))
        {
            cell.1 = Paint::Inverse;
        }
        rows.push(self.bar(screen, cursor_on));
        rows
    }

    fn bar(&self, screen: &Screen, cursor_on: bool) -> Row {
        let (cols, y) = (screen.width() / WIDTH, screen.bar());
        match (&self.prompt, &self.message) {
            (Some((ask, input)), _) => {
                let label = ask.label();
                let mut row = Row::new(0, y, cols, label.chars().chain(input.text.iter().copied()));
                for cell in &mut row.cells {
                    cell.1 = Paint::Inverse;
                }
                let cursor = label.chars().count() + input.cursor;
                if let Some(cell) = row.cells.get_mut(cursor).filter(|_| cursor_on) {
                    cell.1 = Paint::Text;
                }
                row
            }
            (None, Some((text, paint))) => screen.status(text, *paint),
            (None, None) => Row::new(0, y, cols, []),
        }
    }

    fn text(&self, line: usize) -> Vec<char> {
        self.lines[line].open().chars().collect()
    }

    fn layout(&self, line: usize, config: &Config) -> (Vec<char>, Vec<usize>) {
        let text = self.text(line);
        let edges = edges(&text, config);
        (text, edges)
    }

    fn chunks(&self, line: usize, config: &Config) -> usize {
        edges(&self.text(line), config).len() - 1
    }

    fn clamp(&self, (line, chunk): Chunk, config: &Config) -> Chunk {
        let line = line.min(self.last());
        (line, chunk.min(self.chunks(line, config) - 1))
    }

    fn set(&mut self, line: usize, text: &[char]) {
        self.lines[line] = Sealed::new(&String::from_iter(text));
        self.modified = true;
    }

    fn insert_line(&mut self, at: usize, text: &[char]) {
        self.lines.insert(at, Sealed::new(&String::from_iter(text)));
        self.spill = self.spill.map(|s| if s >= at { s + 1 } else { s });
    }

    fn remove_line(&mut self, at: usize) {
        self.lines.remove(at);
        self.spill = self
            .spill
            .filter(|&s| s != at)
            .map(|s| if s > at { s - 1 } else { s });
    }

    fn last(&self) -> usize {
        self.lines.len() - 1
    }

    fn keep_magic_line(&mut self) {
        if !self.lines[self.last()].open().is_empty() {
            self.lines.push(Sealed::new(""));
        }
    }

    pub fn insert(&mut self, inserted: &str) {
        let text = self.text(self.line);
        let (before, after) = text.split_at(self.x);
        let mut parts: Vec<Vec<char>> = inserted.split('\n').map(|p| p.chars().collect()).collect();
        let last = parts.len() - 1;
        parts[0].splice(0..0, before.iter().copied());
        self.x = parts[last].len();
        parts[last].extend(after);
        self.set(self.line, &parts[0]);
        for (i, part) in parts.iter().enumerate().skip(1) {
            self.insert_line(self.line + i, part);
        }
        self.line += last;
        self.goal_x = self.x;
        self.keep_magic_line();
    }

    fn type_in(&mut self, typed: &str, config: &Config) {
        let line = self.line;
        self.insert(typed);
        if self.line == line && !config.softwrap {
            self.wrap(config.fill);
        }
    }

    fn cut(&mut self) -> Option<String> {
        if self.line == self.last() {
            return None;
        }
        let text = self.lines[self.line].open() + "\n";
        self.remove_line(self.line);
        (self.x, self.goal_x, self.modified) = (0, 0, true);
        Some(text)
    }

    fn view(&self, rows: usize, config: &Config) -> (Vec<Vec<char>>, usize, usize) {
        let edges = self.layout(self.line, config).1;
        let cursor = (self.line, chunk_of(&edges, self.x));
        let (top, blank) = if config.typewriter {
            let line = (rows / 2)
                .saturating_add_signed(config.offset)
                .min(rows - 1);
            self.walk(cursor, true, line, config)
        } else {
            (self.fit(self.top, rows, config, false), 0)
        };
        let mut view = vec![Vec::new(); blank];
        let mut row = 0;
        for line in top.0..=self.last() {
            let (text, edges) = self.layout(line, config);
            let skip = if line == top.0 { top.1 } else { 0 };
            for (chunk, edge) in edges.windows(2).enumerate().skip(skip) {
                if (line, chunk) == cursor {
                    row = view.len();
                }
                view.push(text[edge[0]..edge[1]].to_vec());
            }
            if view.len() >= rows {
                break;
            }
        }
        view.resize(rows, Vec::new());
        (view, row, self.x - edges[cursor.1])
    }

    fn fit(&self, top: Chunk, rows: usize, config: &Config, center: bool) -> Chunk {
        let top = self.clamp(top, config);
        let edges = self.layout(self.line, config).1;
        let cursor = (self.line, chunk_of(&edges, self.x));
        let (bottom, _) = self.walk(top, false, rows - 1, config);
        if (top..=bottom).contains(&cursor) {
            return top;
        }
        let back = match (center, cursor < top) {
            (true, _) => rows / 2,
            (false, true) => 0,
            (false, false) => rows - 1,
        };
        self.walk(cursor, true, back, config).0
    }

    fn walk(&self, from: Chunk, up: bool, count: usize, config: &Config) -> (Chunk, usize) {
        let chunks = |line| self.chunks(line, config);
        let mut at = self.clamp(from, config);
        for left in (1..=count).rev() {
            at = match (up, at) {
                (true, (0, 0)) => return (at, left),
                (true, (line, 0)) => (line - 1, chunks(line - 1) - 1),
                (true, (line, chunk)) => (line, chunk - 1),
                (false, (line, chunk)) if chunk + 1 < chunks(line) => (line, chunk + 1),
                (false, (line, _)) if line == self.last() => return (at, left),
                (false, (line, _)) => (line + 1, 0),
            };
        }
        (at, 0)
    }

    fn key(&mut self, key: Key, ctrl: bool, config: &Config, rows: usize) {
        let (key, ctrl) = match (key, ctrl) {
            (Key::Char(c), true) => {
                let Some(&(_, key)) = ALIASES.iter().find(|&&(alias, _)| alias == c) else {
                    return;
                };
                (key, false)
            }
            pair => pair,
        };
        let (text, edges) = self.layout(self.line, config);
        let chunk = chunk_of(&edges, self.x);
        match (key, ctrl) {
            (Key::Up | Key::Down, false) => return self.vertical(key == Key::Up, 1, config, rows),
            (Key::PageUp | Key::PageDown, false) => {
                let page = rows.saturating_sub(PAGE_OVERLAP).max(1);
                return self.vertical(key == Key::PageUp, page, config, rows);
            }
            (Key::Char(c), false) => self.type_in(&String::from(c), config),
            (Key::Tab, _) => self.type_in(TAB, config),
            (Key::Enter, _) => self.insert("\n"),
            (Key::Backspace, _) if self.x > 0 || self.line > 0 => {
                self.left();
                self.delete();
            }
            (Key::Delete, _) => self.delete(),
            (Key::Left, false) => self.left(),
            (Key::Right, false) if self.x < text.len() => self.x += 1,
            (Key::Right, false) if self.line < self.last() => {
                (self.line, self.x) = (self.line + 1, 0);
            }
            (Key::Home, false) => {
                let left = edges[chunk];
                self.x = if self.x == left { 0 } else { left };
            }
            (Key::End, false) => {
                let right = rightmost(&edges, chunk);
                self.x = if self.x == right { text.len() } else { right };
            }
            (Key::Home, true) => (self.line, self.x) = (0, 0),
            (Key::End, true) => {
                self.line = self.last();
                self.x = self.text(self.line).len();
            }
            (Key::Left, true) => self.previous_word(),
            (Key::Right, true) => self.next_word(),
            (Key::Up, true) => self.previous_block(),
            (Key::Down, true) => self.next_block(),
            _ => {}
        }
        self.goal_x = self.x;
        let jumped = ctrl && matches!(key, Key::Up | Key::Down);
        self.top = self.fit(self.top, rows, config, jumped);
    }

    fn vertical(&mut self, up: bool, count: usize, config: &Config, rows: usize) {
        let edges = self.layout(self.line, config).1;
        let chunk = chunk_of(&edges, self.x);
        let column = self.goal_x.saturating_sub(edges[chunk]) % config.fill;
        match self.walk((self.line, chunk), up, count, config) {
            ((line, chunk), 0) => {
                let edges = self.layout(line, config).1;
                self.line = line;
                self.goal_x = edges[chunk] + column;
                self.x = self.goal_x.min(rightmost(&edges, chunk));
                if count > 1 {
                    self.top = self.walk(self.top, up, count, config).0;
                }
            }
            _ if count > 1 => {
                self.line = if up { 0 } else { self.last() };
                (self.x, self.goal_x) = (0, 0);
            }
            _ => {}
        }
        self.top = self.fit(self.top, rows, config, false);
    }

    fn left(&mut self) {
        if self.x > 0 {
            self.x -= 1;
        } else if self.line > 0 {
            self.line -= 1;
            self.x = self.text(self.line).len();
        }
    }

    fn wrap(&mut self, fill: usize) {
        let mut text = self.text(self.line);
        let lead = text.iter().take_while(|c| is_blank(c)).count();
        let Some(at) = break_at(&text[lead..], fill.saturating_sub(lead))
            .map(|blank| lead + blank + 1)
            .filter(|&at| at < text.len())
        else {
            return;
        };
        if self.spill == Some(self.line + 1) {
            let next = self.text(self.line + 1);
            if text.len() - at + next.len() <= fill {
                if !text.last().is_some_and(is_blank) {
                    text.push(' ');
                }
                text.extend(next.iter().skip_while(|c| is_blank(c)));
                self.remove_line(self.line + 1);
            }
        }
        let rest = text.split_off(at);
        self.set(self.line, &text);
        self.insert_line(self.line + 1, &rest);
        self.spill = Some(self.line + 1);
        if self.x >= at {
            self.line += 1;
            self.x -= at;
        }
    }

    fn delete(&mut self) {
        let mut text = self.text(self.line);
        if self.x < text.len() {
            text.remove(self.x);
        } else if self.line < self.last() && (self.line + 1 < self.last() || text.is_empty()) {
            text.extend(self.text(self.line + 1));
            self.remove_line(self.line + 1);
        } else {
            return;
        }
        self.set(self.line, &text);
    }

    fn previous_word(&mut self) {
        let mut text = self.text(self.line);
        let mut seen_word = false;
        loop {
            if self.x == 0 {
                if self.line == 0 {
                    return;
                }
                self.line -= 1;
                text = self.text(self.line);
                self.x = text.len();
            }
            self.x = self.x.saturating_sub(1);
            if is_word(text.get(self.x)) {
                seen_word = true;
                if self.x == 0 {
                    return;
                }
            } else if seen_word {
                self.x += 1;
                return;
            }
        }
    }

    fn next_word(&mut self) {
        let mut text = self.text(self.line);
        let mut seen_space = !is_word(text.get(self.x));
        loop {
            if self.x == text.len() {
                if self.line == self.last() {
                    return;
                }
                self.line += 1;
                text = self.text(self.line);
                self.x = 0;
                seen_space = true;
            } else {
                self.x += 1;
            }
            if !is_word(text.get(self.x)) {
                seen_space = true;
            } else if seen_space {
                return;
            }
        }
    }

    fn is_white(&self, line: usize) -> bool {
        self.text(line).iter().all(is_blank)
    }

    fn previous_block(&mut self) {
        let (mut is_text, mut seen_text) = (false, false);
        while self.line > 0 && (!seen_text || is_text) {
            self.line -= 1;
            is_text = !self.is_white(self.line);
            seen_text |= is_text;
        }
        if seen_text && self.line < self.last() && self.is_white(self.line) {
            self.line += 1;
        }
        self.x = 0;
    }

    fn next_block(&mut self) {
        let mut is_white = self.is_white(self.line);
        let mut seen_white = is_white;
        while self.line < self.last() && (!seen_white || is_white) {
            self.line += 1;
            is_white = self.is_white(self.line);
            seen_white |= is_white;
        }
        self.x = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XORSHIFT: [u32; 3] = [13, 7, 17];
    const GOLDEN_RATIO: u64 = 0x9E37_79B9_7F4A_7C15;
    const SEEDS: u64 = 40;
    const STEPS: usize = 800;
    const MAX_FILL: u64 = 90;
    const MAX_ROWS: u64 = 30;
    const PERCENT: u64 = 100;
    const TYPE: u64 = 44;
    const PRESS: u64 = 79;
    const NEXT_LINE: u64 = 87;
    const CUT: u64 = 91;
    const PASTE: u64 = 94;
    const INSERT: u64 = 96;
    const CTRL_ODDS: u64 = 3;

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << XORSHIFT[0];
            self.0 ^= self.0 >> XORSHIFT[1];
            self.0 ^= self.0 << XORSHIFT[2];
            self.0 % n
        }
    }

    fn random_config(rng: &mut Rng) -> Config {
        Config {
            fill: 1 + rng.below(MAX_FILL) as usize,
            softwrap: rng.below(2) == 0,
            atblanks: rng.below(2) == 0,
            typewriter: rng.below(2) == 0,
            ..Config::default()
        }
    }

    #[test]
    fn random_keys_and_configurations_never_panic() {
        const CHARS: [char; 8] = ['a', ' ', 'x', 'я', 'Ж', '.', '1', ','];
        const KEYS: [Key; 12] = [
            Key::Enter,
            Key::Backspace,
            Key::Delete,
            Key::Tab,
            Key::Up,
            Key::Down,
            Key::Left,
            Key::Right,
            Key::Home,
            Key::End,
            Key::PageUp,
            Key::PageDown,
        ];
        for seed in 1..=SEEDS {
            let mut rng = Rng(seed.wrapping_mul(GOLDEN_RATIO) | 1);
            let mut config = random_config(&mut rng);
            let mut editor = Editor::new("/f", "one\ntwo three\n", rng.below(2) == 0);
            let mut cut = String::new();
            for _ in 0..STEPS {
                let rows = 1 + rng.below(MAX_ROWS) as usize;
                match rng.below(PERCENT) {
                    roll if roll <= TYPE => {
                        let c = CHARS[rng.below(CHARS.len() as u64) as usize];
                        editor.key(Key::Char(c), false, &config, rows);
                    }
                    roll if roll <= PRESS => {
                        let key = KEYS[rng.below(KEYS.len() as u64) as usize];
                        editor.key(key, rng.below(CTRL_ODDS) == 0, &config, rows);
                    }
                    roll if roll <= NEXT_LINE => editor.key(Key::Char('n'), true, &config, rows),
                    roll if roll <= CUT => cut.extend(editor.cut()),
                    roll if roll <= PASTE => {
                        if !cut.is_empty() {
                            editor.type_in(&cut, &config);
                        }
                    }
                    roll if roll <= INSERT => editor.insert("ab\ncd ef\n"),
                    _ => config = random_config(&mut rng),
                }
                let _ = editor.view(rows, &config);
            }
        }
    }
}

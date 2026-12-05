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

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};

use crate::fs::{self, Entry, Fs};
use crate::store::{Disk, Store};
use crate::terminal::Input;

const NAME_COLUMN: usize = 12;
const SIZE_COLUMN: usize = 10;
const COUNT_COLUMN: usize = 9;
const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3600;
const SECONDS_PER_DAY: u64 = 86_400;
const DAYS_TO_UNIX_EPOCH: u64 = 719_468;
const DAYS_PER_YEAR: u64 = 365;
const DAYS_PER_LEAP_CYCLE: u64 = 1460;
const DAYS_PER_CENTURY: u64 = 36_524;
const DAYS_PER_ERA: u64 = 146_097;
const LEAP_CYCLE: u64 = 4;
const CENTURY: u64 = 100;
const ERA: u64 = 400;
const MONTHS: u64 = 12;
const MARCH: u64 = 3;
const DAYS_PER_FIVE_MONTHS: u64 = 153;
const FIVE_MONTHS: u64 = 5;
const MONTH_ROUNDING: u64 = 2;

#[derive(Clone, Copy)]
pub enum Command {
    Clear,
    Install,
    Logout,
    Passwd,
    Reboot,
    Seal,
    Shutdown,
    Sync,
    Trust,
    Uninstall,
    Update,
}

#[derive(Clone, Copy)]
pub enum Verb {
    Help,
    Cd,
    Dir,
    Mkdir,
    Rmdir,
    Rm,
    Run(Command),
}

pub const COMMANDS: [(&str, Verb); 17] = [
    ("?", Verb::Help),
    ("cd", Verb::Cd),
    ("clear", Verb::Run(Command::Clear)),
    ("dir", Verb::Dir),
    ("install", Verb::Run(Command::Install)),
    ("logout", Verb::Run(Command::Logout)),
    ("mkdir", Verb::Mkdir),
    ("passwd", Verb::Run(Command::Passwd)),
    ("reboot", Verb::Run(Command::Reboot)),
    ("rm", Verb::Rm),
    ("rmdir", Verb::Rmdir),
    ("seal", Verb::Run(Command::Seal)),
    ("shutdown", Verb::Run(Command::Shutdown)),
    ("sync", Verb::Run(Command::Sync)),
    ("trust", Verb::Run(Command::Trust)),
    ("uninstall", Verb::Run(Command::Uninstall)),
    ("update", Verb::Run(Command::Update)),
];

pub enum Action {
    Print(String),
    Open(String),
    Cd(String),
    Run(Command),
    Nothing,
}

pub fn run<D: Disk>(
    line: &str,
    commands: &[(&str, Verb)],
    cwd: &str,
    store: &mut Store<D>,
    time: u64,
) -> Result<Action, String> {
    let words = words(line).ok_or("Unmatched quote")?;
    let [word, arguments @ ..] = words.as_slice() else {
        return Ok(Action::Nothing);
    };
    let verb = commands
        .iter()
        .find(|(name, _)| name == word)
        .map(|&(_, verb)| verb);
    let path = |argument| fs::resolve(cwd, argument);
    match (verb, arguments) {
        (None, []) => open(&load(store)?, path(word)),
        (None, _) => Err("Bad command or file name".into()),
        (Some(Verb::Help), []) => {
            let names: Vec<&str> = commands.iter().map(|&(name, _)| name).collect();
            Ok(Action::Print(names.join("  ")))
        }
        (Some(Verb::Cd), []) => cd(&load(store)?, "/".into()),
        (Some(Verb::Cd), [argument]) => cd(&load(store)?, path(argument)),
        (Some(Verb::Dir), []) => dir(&load(store)?, cwd, store.free()),
        (Some(Verb::Dir), [argument]) => dir(&load(store)?, &path(argument), store.free()),
        (Some(Verb::Mkdir), [argument]) => change(store, |fs| mkdir(fs, path(argument), time)),
        (Some(Verb::Rmdir), [argument]) => change(store, |fs| rmdir(fs, &path(argument))),
        (Some(Verb::Rm), [argument]) => change(store, |fs| rm(fs, &path(argument))),
        (Some(Verb::Mkdir | Verb::Rmdir | Verb::Rm), []) => {
            Err("Required parameter missing".into())
        }
        (Some(Verb::Run(command)), []) => Ok(Action::Run(command)),
        (Some(_), _) => Err("Too many parameters".into()),
    }
}

fn words(line: &str) -> Option<Vec<&str>> {
    let mut words = Vec::new();
    let mut rest = line.trim_start();
    while let Some(first) = rest.chars().next() {
        let (word, tail) = match first {
            '\'' | '"' => rest[1..].split_once(first)?,
            _ => rest.split_once(' ').unwrap_or((rest, "")),
        };
        words.push(word);
        rest = tail.trim_start();
    }
    Some(words)
}

fn load<D: Disk>(store: &mut Store<D>) -> Result<Fs, String> {
    store.fs().map_err(|error| error.to_string())
}

fn change<D: Disk>(
    store: &mut Store<D>,
    edit: impl FnOnce(&mut Fs) -> Result<(), &'static str>,
) -> Result<Action, String> {
    let mut fs = load(store)?;
    edit(&mut fs)?;
    store.commit(&fs).map_err(|error| error.to_string())?;
    Ok(Action::Nothing)
}

fn open(fs: &Fs, path: String) -> Result<Action, String> {
    if fs.is_dir(&path) {
        Err("Is a directory".into())
    } else if fs.is_dir(fs::parent(&path)) {
        Ok(Action::Open(path))
    } else {
        Err("No such directory".into())
    }
}

fn cd(fs: &Fs, path: String) -> Result<Action, String> {
    if fs.is_dir(&path) {
        Ok(Action::Cd(path))
    } else {
        Err("No such directory".into())
    }
}

fn dir(fs: &Fs, path: &str, free: u64) -> Result<Action, String> {
    if !fs.is_dir(path) {
        return Err("No such directory".into());
    }
    let time = fs.get(path).map_or(0, |entry| entry.time);
    let mut entries: Vec<(String, Option<usize>, u64)> = Vec::new();
    if path != "/" {
        entries.extend([(".".into(), None, time), ("..".into(), None, time)]);
    }
    entries.extend(fs.children(path).map(|(name, entry)| {
        let name = match (name.contains(' '), name.contains('\'')) {
            (false, _) => name.into(),
            (true, false) => format!("'{name}'"),
            (true, true) => format!("\"{name}\""),
        };
        (name, entry.data.as_ref().map(Vec::len), entry.time)
    }));
    let width = entries
        .iter()
        .map(|(name, ..)| name.chars().count())
        .fold(NAME_COLUMN, usize::max);
    let mut lines = vec![format!(" Directory of  {path}"), String::new()];
    lines.extend(entries.iter().map(|(name, size, time)| {
        let size = size.map_or_else(
            || format!("{:<SIZE_COLUMN$}", " <DIR>"),
            |size| format!("{size:>SIZE_COLUMN$}"),
        );
        format!("{name:<width$}{size} {}", stamp(*time))
    }));
    let files = entries.len();
    lines.push(format!(
        "{files:>COUNT_COLUMN$} File(s) {free:>SIZE_COLUMN$} bytes free"
    ));
    Ok(Action::Print(lines.join("\n")))
}

fn stamp(time: u64) -> String {
    let (days, seconds) = (
        time / SECONDS_PER_DAY + DAYS_TO_UNIX_EPOCH,
        time % SECONDS_PER_DAY,
    );
    let (era, day) = (days / DAYS_PER_ERA, days % DAYS_PER_ERA);
    let year = (day - day / DAYS_PER_LEAP_CYCLE + day / DAYS_PER_CENTURY
        - day / (DAYS_PER_ERA - 1))
        / DAYS_PER_YEAR;
    let day_of_year = day - (DAYS_PER_YEAR * year + year / LEAP_CYCLE - year / CENTURY);
    let from_march = (FIVE_MONTHS * day_of_year + MONTH_ROUNDING) / DAYS_PER_FIVE_MONTHS;
    let month = if from_march + MARCH <= MONTHS {
        from_march + MARCH
    } else {
        from_march + MARCH - MONTHS
    };
    format!(
        "{}-{month:02}-{:02} {:02}:{:02}",
        era * ERA + year + u64::from(month < MARCH),
        day_of_year - (DAYS_PER_FIVE_MONTHS * from_march + MONTH_ROUNDING) / FIVE_MONTHS + 1,
        seconds / SECONDS_PER_HOUR,
        seconds / SECONDS_PER_MINUTE % MINUTES_PER_HOUR
    )
}

fn mkdir(fs: &mut Fs, path: String, time: u64) -> Result<(), &'static str> {
    if path == "/" || fs.get(&path).is_some() {
        return Err("Already exists");
    }
    if !fs::valid_path(&path) {
        return Err("Name too long");
    }
    if !fs.is_dir(fs::parent(&path)) {
        return Err("No such directory");
    }
    fs.insert(path, Entry { time, data: None });
    Ok(())
}

fn rmdir(fs: &mut Fs, path: &str) -> Result<(), &'static str> {
    if path == "/" || !fs.is_dir(path) {
        return Err("No such directory");
    }
    if fs.children(path).next().is_some() {
        return Err("Directory not empty");
    }
    fs.remove(path);
    Ok(())
}

fn rm(fs: &mut Fs, path: &str) -> Result<(), &'static str> {
    fs.file(path).ok_or("No such file")?;
    fs.remove(path);
    Ok(())
}

pub fn complete(
    input: &mut Input,
    fs: &Fs,
    cwd: &str,
    commands: &[(&str, Verb)],
) -> Option<String> {
    let typed: String = input.text[..input.cursor].iter().collect();
    let (mut start, mut quote) = (0, None);
    for (i, c) in typed.char_indices() {
        match (quote, c) {
            (None, ' ') => start = i + 1,
            (None, '\'' | '"') if i == start => quote = Some(c),
            (Some(open), _) if c == open => quote = None,
            _ => {}
        }
    }
    let word = &typed[start + quote.map_or(0, char::len_utf8)..];
    let (prefix, base) = word.split_at(word.rfind('/').map_or(0, |i| i + 1));
    let first = typed[..start].trim().is_empty() && prefix.is_empty();
    let commands = if first { commands } else { &[] };
    let found = completions(fs, &fs::resolve(cwd, prefix), commands, base);
    let mut added: Vec<char> = common_prefix(&found).get(base.len()..)?.chars().collect();
    let quote = match quote {
        None if added.contains(&' ') => {
            input.text.insert(typed[..start].chars().count(), '\'');
            input.cursor += 1;
            Some('\'')
        }
        quote => quote,
    };
    if let [only] = found.as_slice()
        && !only.ends_with('/')
    {
        added.extend(quote);
        added.push(' ');
    }
    for &c in &added {
        input.put(c);
    }
    (added.is_empty() && found.len() > 1).then(|| found.join("  "))
}

fn completions(fs: &Fs, dir: &str, commands: &[(&str, Verb)], base: &str) -> Vec<String> {
    let files = fs.children(dir).map(|(name, entry)| {
        let slash = if entry.data.is_none() { "/" } else { "" };
        format!("{name}{slash}")
    });
    let commands = commands.iter().map(|&(name, _)| String::from(name));
    commands
        .chain(files)
        .filter(|name| name.starts_with(base))
        .collect()
}

fn common_prefix(words: &[String]) -> &str {
    let first = words.first().map_or("", String::as_str);
    words.iter().fold(first, |prefix, word| {
        let shared = prefix.chars().zip(word.chars()).take_while(|(a, b)| a == b);
        &prefix[..shared.map(|(c, _)| c.len_utf8()).sum()]
    })
}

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

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use hal::firmware;
use hal::nvme::{Nvme, Purge};
use hal::tpm;

use crate::config::Config;
use crate::crypto::{self, SALT, Sealed};
use crate::editor::{self, Editor, Request};
use crate::fs::{self, Entry, Fs};
use crate::keyboard::{Key, Keyboard, Press};
use crate::screen::{HEIGHT, Paint, Screen, WIDTH};
use crate::shell::{self, Action, Command, Verb};
use crate::store::{self, Disk, Marked, Store};
use crate::terminal::{Terminal, Typing};
use crate::{die, disk, sb};

const BANNER: &str = concat!("typewriter ", env!("CARGO_PKG_VERSION"));
const CONFIG: &str = "/config";
const MIN_PASSWORD: usize = 15;
const PASSWORD_ATTEMPTS: u8 = 3;
const WRITE_ATTEMPTS: usize = 3;
const PERCENT: u64 = 100;
const QUIET_MILLISECONDS: u64 = 50;
const MILLISECONDS_PER_SECOND: u64 = 1000;
const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const HOURS_PER_DAY: u64 = 24;
const DAYS_PER_YEAR: u64 = 365;
const LEAP_CYCLE: u64 = 4;
const CENTURY: u64 = 100;
const ERA: u64 = 400;
const MONTHS: u64 = 12;
const MARCH: u64 = 3;
const DAYS_PER_FIVE_MONTHS: u64 = 153;
const FIVE_MONTHS: u64 = 5;
const MONTH_ROUNDING: u64 = 2;
const DAYS_TO_UNIX_EPOCH: u64 = 719_468;
const WARNING: &str = "\nWARNING!\n========\nThis will overwrite data on the disk irrevocably.\n\n";
const CONFIRMATION: &str = "YES";
const MISTYPED: &str = "Sorry, passwords do not match.";
const AUTHENTICATION: &str = "passwd: Authentication token manipulation error";
const UNCHANGED: &str = "passwd: password unchanged";
const ENROLL_KEYS: usize = 0;
const SHOW_KEY_DATA: usize = 1;
const MENU: [&str; 3] = ["Enroll keys", "Show key data", "Shutdown"];
const MACHINE_CHECK: &str = "typewriter couldn't unseal the code.\n\n\
    If you have just updated the system, or just reflashed your BIOS,\n\
    you should type 'seal' again.\n\n\
    If you have not just updated the system or reflashed your BIOS,\n\
    THIS COULD INDICATE TAMPERING!";
const OLDER_DISK: &str = "Information kept by this machine is newer than the disk -\n\
    this is either an attack or unsafe (multiple copies of the same texts)";
const CHANGED_DISK: &str = "WARNING: DISK IDENTIFICATION HAS CHANGED!\n\
    IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n\
    Someone could have put back the disk from before your password change!\n\
    It is also possible that the disk has just been changed.";
const UNKNOWN_DISK: &str = "The authenticity of the disk can't be established.";
const UNTRUSTED: &str = "Saving is disabled because the disk is not trusted.\n\
    Type 'trust' to get rid of this message.";

enum Guarded {
    Passwd,
    Uninstall,
    Install,
    Update,
}

enum Mode {
    Enroll(usize),
    Keys(usize),
    Login,
    Create(Option<Sealed>),
    Locked(Box<Mode>, Terminal),
    Shell,
    Reauth(Guarded),
    Uninstall,
    Reinstall(Sealed),
    Passwd(Option<Sealed>),
    Edit(Editor),
    Warning(Box<Mode>),
}

struct Session {
    history: Vec<Sealed>,
    cwd: Sealed,
    cutbuffer: Option<Sealed>,
}

pub struct App {
    screen: Screen,
    keyboard: Keyboard,
    store: Store<Nvme>,
    image: Option<&'static [u8]>,
    stick: bool,
    seal: tpm::Check,
    commands: Vec<(&'static str, Verb)>,
    config: Config,
    mode: Mode,
    terminal: Terminal,
    session: Option<Session>,
    pressed_at: u64,
    wrong_passwords: u8,
    power_warned: bool,
    disk_warned: bool,
}

fn now() -> u64 {
    let t = hal::rtc::now();
    let (year, month, day) = (u64::from(t.year), u64::from(t.month), u64::from(t.day));
    let (year, from_march) = if month >= MARCH {
        (year, month - MARCH)
    } else {
        (year - 1, month + MONTHS - MARCH)
    };
    let month_start = DAYS_PER_YEAR * year + year / LEAP_CYCLE - year / CENTURY
        + year / ERA
        + (DAYS_PER_FIVE_MONTHS * from_march + MONTH_ROUNDING) / FIVE_MONTHS;
    let days = month_start + day - 1 - DAYS_TO_UNIX_EPOCH;
    let hours = days * HOURS_PER_DAY + u64::from(t.hour);
    let minutes = hours * MINUTES_PER_HOUR + u64::from(t.minute);
    minutes * SECONDS_PER_MINUTE + u64::from(t.second)
}

fn ticks(minutes: u64) -> u64 {
    minutes
        .saturating_mul(SECONDS_PER_MINUTE)
        .saturating_mul(hal::apic::tsc_hz())
}

fn fresh() -> Fs {
    let mut fs = Fs::default();
    fs.insert(
        CONFIG.into(),
        Entry {
            time: now(),
            data: Some(Config::default().to_string().into()),
        },
    );
    fs
}

impl App {
    pub fn new(
        screen: Screen,
        disk: Nvme,
        image: Option<&'static [u8]>,
        stick: bool,
        seal: tpm::Check,
        setup: bool,
    ) -> Self {
        let commands = shell::COMMANDS
            .into_iter()
            .filter(|&(_, verb)| match verb {
                Verb::Run(Command::Install) => image.is_some(),
                Verb::Run(Command::Update) => image.is_some() && stick,
                _ => true,
            })
            .collect();
        let mut app = Self {
            screen,
            keyboard: Keyboard::default(),
            store: Store::new(disk),
            image,
            stick,
            seal,
            commands,
            config: Config::default(),
            mode: Mode::Enroll(ENROLL_KEYS),
            terminal: Terminal::plain(),
            session: None,
            pressed_at: hal::cpu::tsc(),
            wrong_passwords: 0,
            power_warned: false,
            disk_warned: false,
        };
        if !setup {
            app.ask_password();
        }
        app
    }

    fn ask_password(&mut self) {
        let texts = self.store.has_texts();
        self.mode = if texts {
            Mode::Login
        } else {
            Mode::Create(None)
        };
        self.disk_warned = false;
        let disk = texts.then(|| self.disk_before_password()).flatten();
        self.warn([self.machine_check(), disk].into_iter().flatten().collect());
    }

    fn disk_before_password(&mut self) -> Option<String> {
        let marker = firmware::marker();
        let warning = match marker.as_deref().map(<[u8]>::first_chunk::<SALT>) {
            None | Some(None) => Some(UNKNOWN_DISK),
            Some(Some(salt)) => self
                .store
                .salts()
                .filter(|salts| !salts.contains(salt))
                .map(|_| CHANGED_DISK),
        };
        self.disk_warned = warning.is_some();
        warning.map(|warning| format!("{warning}\n{UNTRUSTED}"))
    }

    fn open(&self) -> bool {
        self.session.is_some() && !matches!(self.mode, Mode::Locked(..))
    }

    fn hidden(&self) -> bool {
        matches!(
            self.mode,
            Mode::Login | Mode::Create(_) | Mode::Locked(..) | Mode::Reauth(_) | Mode::Passwd(_)
        )
    }

    fn cwd(&self) -> String {
        self.session
            .as_ref()
            .map_or_else(|| "/".into(), |session| session.cwd.open())
    }

    fn label(&self) -> String {
        match &self.mode {
            Mode::Login | Mode::Locked(..) | Mode::Reauth(_) => "Password: ".into(),
            Mode::Create(None) | Mode::Passwd(None) => "New password: ".into(),
            Mode::Create(Some(_)) | Mode::Passwd(Some(_)) => "Retype new password: ".into(),
            Mode::Shell => format!("{} % ", self.cwd()),
            Mode::Uninstall | Mode::Reinstall(_) => {
                "Are you sure? (Type 'yes' in capital letters): ".into()
            }
            Mode::Enroll(_) | Mode::Keys(_) | Mode::Edit(_) | Mode::Warning(_) => String::new(),
        }
    }

    fn busy(&mut self, text: &str) {
        let rows = self.terminal.rows(text, Typing::Busy, false, &self.screen);
        self.screen.show(rows);
    }

    pub fn feed(&mut self, byte: u8) {
        if let Some(press) = self.keyboard.feed(byte, self.hidden()) {
            crate::rng::stir();
            self.press(press);
        }
    }

    fn press(&mut self, press: Press) {
        self.pressed_at = hal::cpu::tsc();
        if press.ctrl && press.alt && press.key == Key::Delete {
            return self.shutdown(true);
        }
        if press.win && press.key == Key::Char('l')
            || press.ctrl && press.alt && press.key == Key::Char('q')
        {
            return self.lock();
        }
        if let Mode::Enroll(_) | Mode::Keys(_) | Mode::Warning(_) = self.mode {
            return self.choose(press.key);
        }
        let request = match (&mut self.mode, &mut self.session) {
            (Mode::Edit(editor), Some(session)) => {
                let rows = editor::text_rows(&self.screen, &self.config);
                editor.press(press, &self.config, rows, &mut session.cutbuffer)
            }
            _ => return self.terminal_key(press),
        };
        match request {
            Some(Request::Save { name, exit }) => self.write_out(&name, exit),
            Some(Request::Insert(name)) => self.insert(&name),
            Some(Request::Exit) => self.mode = Mode::Shell,
            None => {}
        }
    }

    fn terminal_key(&mut self, press: Press) {
        let shell = matches!(self.mode, Mode::Shell);
        match (press.ctrl, press.key) {
            (false, Key::Up | Key::Down) if shell => {
                if let Some(session) = &self.session {
                    let older = press.key == Key::Up;
                    self.terminal.input.recall(&session.history, older);
                }
            }
            (false, Key::Tab) if shell => self.complete(),
            (true, Key::Char('d')) if shell && self.terminal.input.text.is_empty() => self.logout(),
            (false, Key::Enter) => self.enter(),
            (true, Key::Char('c')) => self.cancel(),
            _ if self.hidden() => self.terminal.secret.key(press),
            _ => self.terminal.input.key(press),
        }
    }

    fn cancel(&mut self) {
        let label = self.label();
        (self.terminal.input, self.terminal.secret) = Default::default();
        match self.mode {
            Mode::Login | Mode::Locked(..) => self.terminal.clear(),
            Mode::Create(_) => {
                self.terminal.clear();
                self.mode = Mode::Create(None);
            }
            Mode::Reauth(_) | Mode::Uninstall | Mode::Reinstall(_) | Mode::Passwd(_) => {
                self.terminal.print(&format!("{label}^C"));
                self.mode = Mode::Shell;
            }
            _ => self.terminal.print(&format!("{label}^C")),
        }
    }

    fn enter(&mut self) {
        let label = self.label();
        if self.hidden() {
            let password = self.terminal.secret.take();
            self.terminal.print(&label);
            if !password.is_empty() {
                self.password(&password);
                self.discard_typeahead();
            }
            return;
        }
        let line = self.terminal.input.take();
        self.terminal.print(&format!("{label}{line}"));
        let line = line.trim();
        match core::mem::replace(&mut self.mode, Mode::Shell) {
            Mode::Shell => {
                if let Some(session) = self.session.as_mut().filter(|_| !line.is_empty()) {
                    session.history.push(Sealed::new(line));
                }
                self.execute(line);
            }
            Mode::Uninstall if line == CONFIRMATION => self.uninstall(),
            Mode::Reinstall(password) if line == CONFIRMATION => {
                self.reinstall(&password.open());
                self.discard_typeahead();
            }
            Mode::Uninstall | Mode::Reinstall(_) => self.terminal.print("Operation aborted."),
            other => self.mode = other,
        }
    }

    fn discard_typeahead(&mut self) {
        let quiet = hal::apic::tsc_hz() * QUIET_MILLISECONDS / MILLISECONDS_PER_SECOND;
        let mut last = hal::cpu::tsc();
        while hal::cpu::tsc() - last < quiet {
            match hal::keyboard::poll() {
                Some(byte) => {
                    let _ = self.keyboard.feed(byte, false);
                    last = hal::cpu::tsc();
                }
                None => core::hint::spin_loop(),
            }
        }
    }

    fn password(&mut self, password: &str) {
        match core::mem::replace(&mut self.mode, Mode::Shell) {
            Mode::Login => self.login(password),
            Mode::Locked(previous, terminal) => self.resume(*previous, terminal, password),
            Mode::Create(None) => {
                let first = self.strong(password).then(|| Sealed::new(password));
                self.mode = Mode::Create(first);
            }
            Mode::Create(Some(first)) if first.open() == password => self.create(password),
            Mode::Create(Some(_)) => {
                self.mode = Mode::Create(None);
                self.terminal.print(MISTYPED);
            }
            Mode::Reauth(guarded) => self.reauthed(guarded, password),
            Mode::Passwd(None) if self.strong(password) => {
                self.mode = Mode::Passwd(Some(Sealed::new(password)));
            }
            Mode::Passwd(None) => self
                .terminal
                .print(&format!("{AUTHENTICATION}\n{UNCHANGED}")),
            Mode::Passwd(Some(first)) if first.open() == password => self.change_password(password),
            Mode::Passwd(Some(_)) => {
                self.terminal
                    .print(&format!("{MISTYPED}\n{AUTHENTICATION}\n{UNCHANGED}"));
            }
            other => self.mode = other,
        }
    }

    fn strong(&mut self, password: &str) -> bool {
        let strong = password.chars().count() >= MIN_PASSWORD;
        if !strong {
            self.terminal.print("BAD PASSWORD: it is too short");
        }
        strong
    }

    fn wrong_password(&mut self) {
        self.wrong_passwords += 1;
        if self.wrong_passwords == PASSWORD_ATTEMPTS {
            die("3 incorrect password attempts")
        }
    }

    fn refused(&mut self, error: &store::Error) {
        if matches!(error, store::Error::Password | store::Error::PasswordOrDisk) {
            self.wrong_password();
        }
        self.terminal.print(&error.to_string());
    }

    fn login(&mut self, password: &str) {
        match self.screen.turn(|| self.store.unlock(password.as_bytes())) {
            Ok(()) => {
                self.wrong_passwords = 0;
                self.open_session();
                let warning = self.report_saves();
                self.warn(warning.into_iter().collect());
            }
            Err(error) => {
                self.mode = Mode::Login;
                self.refused(&error);
            }
        }
    }

    fn banner(&self) -> String {
        match self.seal.code {
            Some(code) => format!("{BANNER} {code:0digits$x}", digits = tpm::CODE_DIGITS),
            None => BANNER.into(),
        }
    }

    fn open_session(&mut self) {
        self.terminal = Terminal::sealed();
        self.terminal.print(&self.banner());
        self.session = Some(Session {
            history: Vec::new(),
            cwd: Sealed::new("/"),
            cutbuffer: None,
        });
        self.screen.clear();
        self.mode = Mode::Shell;
        match self.store.fs() {
            Ok(fs) => {
                if let Some(text) = fs.file(CONFIG)
                    && let Err(error) = self.apply(&String::from_utf8_lossy(text))
                {
                    self.terminal.print(&error);
                }
            }
            Err(error) => self.terminal.print(&error.to_string()),
        }
    }

    fn machine_check(&self) -> Option<String> {
        (self.seal.sealed && self.seal.code.is_none()).then(|| MACHINE_CHECK.into())
    }

    fn report_saves(&mut self) -> Option<String> {
        if self.disk_warned {
            self.store.set_read_only(true);
            return None;
        }
        let warning = match firmware::marker().map(|marker| self.store.marked(&marker)) {
            Some(Marked::Same(marked)) if self.store.generation() >= marked => return None,
            Some(Marked::Same(_)) => OLDER_DISK,
            Some(Marked::Other) => CHANGED_DISK,
            Some(Marked::Damaged) | None => UNKNOWN_DISK,
        };
        self.store.set_read_only(true);
        Some(format!("{warning}\n{UNTRUSTED}"))
    }

    fn warn(&mut self, warnings: Vec<String>) {
        if !warnings.is_empty() {
            self.screen.warning(&warnings.join("\n\n"));
            let next = core::mem::replace(&mut self.mode, Mode::Shell);
            self.mode = Mode::Warning(Box::new(next));
        }
    }

    fn write_marker(&mut self) {
        if let Some(marker) = self.store.marker() {
            firmware::write_marker(&marker);
        }
    }

    fn lock(&mut self) {
        if !self.open() {
            return;
        }
        if let Mode::Edit(editor) = &self.mode
            && editor.modified()
        {
            self.save();
        }
        self.write_marker();
        let mode = match core::mem::replace(&mut self.mode, Mode::Shell) {
            Mode::Edit(mut editor) => {
                editor.dismiss();
                Mode::Edit(editor)
            }
            _ => Mode::Shell,
        };
        let mut terminal = core::mem::replace(&mut self.terminal, Terminal::plain());
        (terminal.input, terminal.secret) = Default::default();
        self.store.suspend();
        self.screen.clear();
        self.mode = Mode::Locked(Box::new(mode), terminal);
    }

    fn resume(&mut self, previous: Mode, terminal: Terminal, password: &str) {
        if let Err(error) = self.screen.turn(|| self.store.resume(password.as_bytes())) {
            self.mode = Mode::Locked(Box::new(previous), terminal);
            return self.refused(&error);
        }
        self.wrong_passwords = 0;
        self.terminal = terminal;
        self.screen.clear();
        self.mode = previous;
    }

    fn logout(&mut self) {
        if let Err(error) = self.store.sync() {
            return self.terminal.print(&error.to_string());
        }
        self.write_marker();
        self.store.lock();
        self.session = None;
        self.terminal = Terminal::plain();
        self.screen.clear();
        self.ask_password();
    }

    fn create(&mut self, password: &str) {
        let result = self.erase_disk(true).and_then(|purged| {
            if let (false, Some(image)) = (self.stick, self.image) {
                disk::install(self.store.disk(), image)?;
            }
            self.store.create(password.as_bytes(), &fresh())?;
            Ok(purged)
        });
        match result {
            Ok(purged) => {
                self.open_session();
                self.write_marker();
                self.erased("", purged);
            }
            Err(error) => {
                self.store.lock();
                self.terminal.print(&error.to_string());
                self.ask_password();
            }
        }
    }

    fn erase_disk(&mut self, overwrite: bool) -> Result<Purge, store::Error> {
        self.store.shred()?;
        self.purge_disk(overwrite)
    }

    fn purge_disk(&mut self, overwrite: bool) -> Result<Purge, store::Error> {
        self.busy("Erasing...");
        let purged = self.store.disk().purge();
        if purged != Purge::Done && overwrite {
            let pages = self.store.disk().pages();
            for percent in 0..PERCENT {
                self.busy(&format!("Erasing... {percent}%"));
                let range = pages * percent / PERCENT..pages * (percent + 1) / PERCENT;
                disk::overwrite(self.store.disk(), range)?;
            }
        }
        Ok(purged)
    }

    fn erased(&mut self, program: &str, purged: Purge) {
        let reason = match purged {
            Purge::Done => return,
            Purge::Unsupported => "Operation not supported",
            Purge::Failed => "Input/output error",
        };
        self.terminal
            .print(&format!("{program}secure erase: {reason}"));
    }

    fn reseal<T>(&mut self, change: impl FnOnce(&mut Store<Nvme>) -> T) -> T {
        let Some(session) = &mut self.session else {
            return self.screen.turn(|| change(&mut self.store));
        };
        let lines = self.terminal.text();
        let history: Vec<String> = session.history.iter().map(Sealed::open).collect();
        let cwd = session.cwd.open();
        let cutbuffer = session.cutbuffer.as_ref().map(Sealed::open);
        let result = self.screen.turn(|| change(&mut self.store));
        self.terminal.set_text(&lines);
        session.history = history.iter().map(|line| Sealed::new(line)).collect();
        session.cwd = Sealed::new(&cwd);
        session.cutbuffer = cutbuffer.map(|cut| Sealed::new(&cut));
        result
    }

    fn reauthed(&mut self, guarded: Guarded, password: &str) {
        if !self.screen.turn(|| self.store.verify(password.as_bytes())) {
            self.wrong_password();
            return match guarded {
                Guarded::Passwd => self
                    .terminal
                    .print(&format!("{AUTHENTICATION}\n{UNCHANGED}")),
                guarded => {
                    self.terminal.print("Sorry, try again.");
                    self.mode = Mode::Reauth(guarded);
                }
            };
        }
        self.wrong_passwords = 0;
        match guarded {
            Guarded::Passwd => self.mode = Mode::Passwd(None),
            Guarded::Uninstall => {
                self.terminal.print(WARNING);
                self.mode = Mode::Uninstall;
            }
            Guarded::Install => {
                self.terminal.print(WARNING);
                self.mode = Mode::Reinstall(Sealed::new(password));
            }
            Guarded::Update => self.update(),
        }
    }

    fn change_password(&mut self, password: &str) {
        let purge = self.store.disk().can_purge();
        let installed = purge && disk::installed(self.store.disk());
        if let Err(error) = self.reseal(|store| store.rekey(password.as_bytes())) {
            return self
                .terminal
                .print(&format!("passwd: {error}\n{UNCHANGED}"));
        }
        let purged = if purge {
            self.erase_disk(false).unwrap_or(Purge::Failed)
        } else {
            Purge::Unsupported
        };
        let reinstalled = match (installed, self.image) {
            (true, Some(image)) => disk::install(self.store.disk(), image),
            (true, None) => Err(store::Error::Disk),
            (false, _) => Ok(()),
        };
        let written = (1..WRITE_ATTEMPTS).fold(self.store.sync(), |written, _| {
            written.or_else(|_| self.store.sync())
        });
        if let Err(error) = written {
            return self.terminal.print(&error.to_string());
        }
        self.write_marker();
        self.terminal.print("passwd: password updated successfully");
        self.erased("passwd: ", purged);
        if let Err(error) = reinstalled {
            self.terminal.print(&format!("passwd: {error}"));
        }
    }

    fn reinstall(&mut self, password: &str) {
        let Some(image) = self.image else {
            return;
        };
        self.reseal(|_| crypto::forget_key());
        let result = self.erase_disk(true).and_then(|purged| {
            disk::install(self.store.disk(), image)?;
            self.reseal(|store| store.create(password.as_bytes(), &fresh()))?;
            Ok(purged)
        });
        let Ok(purged) = result else {
            die("Reinstallation failed")
        };
        self.terminal.clear();
        self.terminal.print(&self.banner());
        if let Some(session) = &mut self.session {
            (session.history, session.cwd) = (Vec::new(), Sealed::new("/"));
        }
        self.config = Config::default();
        self.write_marker();
        self.erased("install: ", purged);
    }

    fn uninstall(&mut self) {
        self.reseal(|_| crypto::forget_key());
        if self.store.shred().is_err() {
            die("Erasing failed")
        }
        match self.purge_disk(true) {
            Ok(Purge::Done) => {
                self.store.disk().shutdown();
                firmware::power_off()
            }
            Ok(_) => die("Erased"),
            Err(_) => die("Uninstallation failed"),
        }
    }

    fn update(&mut self) {
        let (Some(image), true) = (self.image, self.stick) else {
            return;
        };
        self.busy("Installing updates...");
        if let Err(error) = disk::update(self.store.disk(), image) {
            self.terminal.print(&error.to_string());
        }
    }

    fn enroll(&mut self) {
        let Some(keys) = sb::KEYS.as_ref() else {
            die("No owner key")
        };
        if !firmware::enroll(keys.pk_auth, keys.kek_auth, keys.db_auth) {
            die("Enroll failed")
        }
        firmware::reboot()
    }

    fn choose(&mut self, key: Key) {
        if let Mode::Warning(_) = self.mode {
            if let Mode::Warning(next) = core::mem::replace(&mut self.mode, Mode::Shell) {
                self.mode = *next;
            }
            return;
        }
        self.mode = match (&self.mode, key) {
            (Mode::Enroll(item), Key::Up) => Mode::Enroll(item.saturating_sub(1)),
            (Mode::Enroll(item), Key::Down) => Mode::Enroll((item + 1).min(MENU.len() - 1)),
            (Mode::Enroll(ENROLL_KEYS), Key::Enter) => return self.enroll(),
            (Mode::Enroll(SHOW_KEY_DATA), Key::Enter) => Mode::Keys(0),
            (Mode::Enroll(_), Key::Enter) => return self.shutdown(true),
            (Mode::Keys(key), _) if key + 1 < sb::NAMES.len() => Mode::Keys(key + 1),
            (Mode::Keys(_), _) => Mode::Enroll(SHOW_KEY_DATA),
            _ => return,
        };
    }

    fn apply(&mut self, text: &str) -> Result<(), String> {
        let (columns, rows) = (self.screen.width() / WIDTH, self.screen.bar() / HEIGHT);
        self.config = Config::parse(text, columns, rows)?;
        Ok(())
    }

    fn execute(&mut self, line: &str) {
        if line == "hcf" {
            die("")
        }
        let cwd = self.cwd();
        match shell::run(line, &self.commands, &cwd, &mut self.store, now()) {
            Ok(Action::Print(text)) => self.terminal.print(text.trim_end()),
            Ok(Action::Open(path)) => self.open_file(&path),
            Ok(Action::Cd(path)) => {
                if let Some(session) = &mut self.session {
                    session.cwd = Sealed::new(&path);
                }
            }
            Ok(Action::Run(command)) => self.run(command),
            Ok(Action::Nothing) => {}
            Err(error) => self.terminal.print(&error),
        }
    }

    fn run(&mut self, command: Command) {
        match command {
            Command::Install => self.mode = Mode::Reauth(Guarded::Install),
            Command::Update => self.mode = Mode::Reauth(Guarded::Update),
            Command::Passwd => self.mode = Mode::Reauth(Guarded::Passwd),
            Command::Uninstall => self.mode = Mode::Reauth(Guarded::Uninstall),
            Command::Clear => self.terminal.clear(),
            Command::Trust => {
                self.store.set_read_only(false);
                self.write_marker();
            }
            Command::Seal => self.seal(),
            Command::Logout => self.logout(),
            Command::Reboot => {
                if self.ready_to_stop(true) {
                    self.store.disk().shutdown();
                    firmware::reboot()
                }
            }
            Command::Shutdown => self.shutdown(true),
            Command::Sync => {
                if let Err(error) = self.store.sync() {
                    self.terminal.print(&error.to_string());
                }
            }
        }
    }

    fn seal(&mut self) {
        let answer = match &self.seal.fresh {
            None => "Nothing to seal".into(),
            Some(fresh) if !firmware::write_seal(&fresh.blob) => {
                "The firmware did not keep the sealed code.".into()
            }
            Some(fresh) => format!("{:0digits$x}", fresh.code, digits = tpm::CODE_DIGITS),
        };
        self.terminal.print(&answer);
    }

    fn complete(&mut self) {
        let Ok(fs) = self.store.fs() else {
            return;
        };
        let cwd = self.cwd();
        if let Some(names) = shell::complete(&mut self.terminal.input, &fs, &cwd, &self.commands) {
            let line: String = self.terminal.input.text.iter().collect();
            self.terminal.print(&format!("{}{line}", self.label()));
            self.terminal.print(&names);
        }
    }

    fn open_file(&mut self, path: &str) {
        let fs = match self.store.fs() {
            Ok(fs) => fs,
            Err(error) => return self.terminal.print(&error.to_string()),
        };
        let text = fs.file(path).map(String::from_utf8_lossy);
        let mut editor = Editor::new(path, text.as_deref().unwrap_or_default(), self.config.atend);
        match text {
            Some(text) => editor.say(editor::counted("Read", &text), Paint::Inverse),
            None => editor.say("New File", Paint::Inverse),
        }
        self.mode = Mode::Edit(editor);
    }

    fn write_out(&mut self, name: &str, exit: bool) {
        let path = fs::resolve(&self.cwd(), name);
        if let Mode::Edit(editor) = &mut self.mode {
            editor.set_path(&path);
        }
        if self.save() && exit {
            self.mode = Mode::Shell;
        }
    }

    fn save(&mut self) -> bool {
        let Mode::Edit(editor) = &self.mode else {
            return false;
        };
        let (path, content) = (editor.path(), editor.content());
        let failed = |error: store::Error| format!("Error writing {path}: {error}");
        let written = self.store.fs().map_err(failed).and_then(|mut fs| {
            if !fs::valid_path(&path) {
                return Err(failed(store::Error::Name));
            }
            if fs.is_dir(&path) {
                return Err(format!("'{path}' is a directory"));
            }
            if !fs.is_dir(fs::parent(&path)) {
                return Err(format!("Directory '{}' does not exist", fs::parent(&path)));
            }
            fs.insert(
                path.clone(),
                Entry {
                    time: now(),
                    data: Some(content.as_bytes().to_vec()),
                },
            );
            self.store.commit(&fs).map_err(failed)
        });
        let applied = match written {
            Ok(()) if path == CONFIG => self.apply(&content).err(),
            _ => None,
        };
        let Mode::Edit(editor) = &mut self.mode else {
            return false;
        };
        let saved = written.is_ok();
        match written {
            Ok(()) => editor.saved(),
            Err(error) => editor.say(error, Paint::Error),
        }
        if let Some(error) = applied {
            editor.say(error, Paint::Error);
        }
        saved
    }

    fn insert(&mut self, name: &str) {
        let path = fs::resolve(&self.cwd(), name);
        let fs = self.store.fs();
        let Mode::Edit(editor) = &mut self.mode else {
            return;
        };
        match fs.as_ref().map(|fs| fs.file(&path)) {
            Ok(Some(data)) => {
                let text = String::from_utf8_lossy(data);
                editor.insert(&text);
                editor.say(editor::counted("Read", &text), Paint::Inverse);
            }
            Ok(None) => editor.say(
                format!("File \"{}\" not found", fs::name(&path)),
                Paint::Error,
            ),
            Err(error) => editor.say(error.to_string(), Paint::Error),
        }
    }

    fn ready_to_stop(&mut self, explicit: bool) -> bool {
        if !self.open() {
            return true;
        }
        if let Mode::Edit(editor) = &self.mode
            && editor.modified()
        {
            self.save();
        }
        if let Err(error) = self.store.sync()
            && (!explicit || !self.power_warned)
        {
            self.power_warned |= explicit;
            match &mut self.mode {
                Mode::Edit(editor) => editor.say(error.to_string(), Paint::Error),
                _ => self.terminal.print(&error.to_string()),
            }
            return false;
        }
        self.write_marker();
        true
    }

    fn shutdown(&mut self, explicit: bool) {
        if self.ready_to_stop(explicit) {
            self.store.disk().shutdown();
            firmware::power_off()
        }
    }

    fn blinks(&self) -> Option<(u64, u64)> {
        let period =
            self.config.blink.saturating_mul(hal::apic::tsc_hz()) / MILLISECONDS_PER_SECOND;
        let elapsed = hal::cpu::tsc().saturating_sub(self.pressed_at);
        (period > 0).then(|| (period, elapsed / period))
    }

    fn cursor_on(&self) -> bool {
        self.blinks()
            .is_none_or(|(_, passed)| passed.is_multiple_of(2))
    }

    fn next_blink(&self) -> Option<u64> {
        let (period, passed) = self.blinks()?;
        Some(self.pressed_at.saturating_add((passed + 1) * period))
    }

    fn lock_at(&self) -> Option<u64> {
        let after = ticks(self.config.autolock);
        self.open().then(|| self.pressed_at.saturating_add(after))
    }

    fn switch_off_at(&self) -> Option<u64> {
        let after = ticks(self.config.autoshutdown);
        (self.config.autoshutdown > 0).then(|| self.pressed_at.saturating_add(after))
    }

    pub fn idle(&mut self) {
        let now = hal::cpu::tsc();
        if self.lock_at().is_some_and(|at| now >= at) {
            self.lock();
        }
        if self.switch_off_at().is_some_and(|at| now >= at) {
            self.shutdown(false);
        }
    }

    pub fn deadline(&self) -> Option<u64> {
        [self.next_blink(), self.lock_at(), self.switch_off_at()]
            .into_iter()
            .flatten()
            .min()
    }

    pub fn draw(&mut self) {
        let cursor_on = self.cursor_on();
        let rows = match &self.mode {
            Mode::Edit(editor) => editor.rows(&self.screen, &self.config, cursor_on),
            Mode::Enroll(item) => self.screen.menu(&MENU, *item),
            Mode::Keys(key) => self.screen.centered(&sb::describe(*key)),
            Mode::Warning(_) => return,
            _ => {
                let typing = if self.hidden() {
                    Typing::Hidden
                } else {
                    Typing::Visible
                };
                self.terminal
                    .rows(&self.label(), typing, cursor_on, &self.screen)
            }
        };
        self.screen.show(rows);
    }
}

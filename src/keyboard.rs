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

use pc_keyboard::layouts::Us104Key;
use pc_keyboard::{
    DecodedKey, HandleControl, KeyCode, KeyEvent, KeyState, KeyboardLayout, Modifiers, ScancodeSet,
    ScancodeSet1,
};

#[derive(Clone, Copy, PartialEq)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
}

#[derive(Clone, Copy)]
pub struct Press {
    pub key: Key,
    pub ctrl: bool,
    pub alt: bool,
    pub win: bool,
}

#[rustfmt::skip]
const RUSSIAN: &[(KeyCode, char, char)] = &[
    (KeyCode::Oem8, 'ё', 'Ё'), (KeyCode::Key2, '2', '"'), (KeyCode::Key3, '3', '№'),
    (KeyCode::Key4, '4', ';'), (KeyCode::Key6, '6', ':'), (KeyCode::Key7, '7', '?'),
    (KeyCode::Q, 'й', 'Й'), (KeyCode::W, 'ц', 'Ц'), (KeyCode::E, 'у', 'У'), (KeyCode::R, 'к', 'К'),
    (KeyCode::T, 'е', 'Е'), (KeyCode::Y, 'н', 'Н'), (KeyCode::U, 'г', 'Г'), (KeyCode::I, 'ш', 'Ш'),
    (KeyCode::O, 'щ', 'Щ'), (KeyCode::P, 'з', 'З'), (KeyCode::Oem4, 'х', 'Х'), (KeyCode::Oem6, 'ъ', 'Ъ'),
    (KeyCode::Oem7, '\\', '/'),
    (KeyCode::A, 'ф', 'Ф'), (KeyCode::S, 'ы', 'Ы'), (KeyCode::D, 'в', 'В'), (KeyCode::F, 'а', 'А'),
    (KeyCode::G, 'п', 'П'), (KeyCode::H, 'р', 'Р'), (KeyCode::J, 'о', 'О'), (KeyCode::K, 'л', 'Л'),
    (KeyCode::L, 'д', 'Д'), (KeyCode::Oem1, 'ж', 'Ж'), (KeyCode::Oem3, 'э', 'Э'),
    (KeyCode::Z, 'я', 'Я'), (KeyCode::X, 'ч', 'Ч'), (KeyCode::C, 'с', 'С'), (KeyCode::V, 'м', 'М'),
    (KeyCode::B, 'и', 'И'), (KeyCode::N, 'т', 'Т'), (KeyCode::M, 'ь', 'Ь'),
    (KeyCode::OemComma, 'б', 'Б'), (KeyCode::OemPeriod, 'ю', 'Ю'), (KeyCode::Oem2, '.', ','),
];

#[derive(Default)]
pub struct Keyboard {
    scancodes: ScancodeSet1,
    modifiers: Modifiers,
    lwin: bool,
    rwin: bool,
    russian: bool,
    lone_alt: Option<KeyCode>,
}

impl Keyboard {
    pub fn feed(&mut self, byte: u8, latin: bool) -> Option<Press> {
        let KeyEvent { code, state } = self.scancodes.advance_state(byte).ok()??;
        let down = state != KeyState::Up;
        let modifiers = &mut self.modifiers;
        match code {
            KeyCode::LShift => modifiers.lshift = down,
            KeyCode::RShift => modifiers.rshift = down,
            KeyCode::LControl => modifiers.lctrl = down,
            KeyCode::RControl => modifiers.rctrl = down,
            KeyCode::LAlt => modifiers.lalt = down,
            KeyCode::RAltGr => modifiers.ralt = down,
            KeyCode::CapsLock => modifiers.capslock ^= down,
            KeyCode::LWin => self.lwin = down,
            KeyCode::RWin => self.rwin = down,
            _ => {}
        }
        self.switch_layout(code, down);
        if down { self.press(code, latin) } else { None }
    }

    fn switch_layout(&mut self, code: KeyCode, down: bool) {
        let alt = matches!(code, KeyCode::LAlt | KeyCode::RAltGr);
        if down {
            let shift = matches!(code, KeyCode::LShift | KeyCode::RShift);
            let chord = alt && self.modifiers.is_shifted() || shift && self.modifiers.is_alt();
            self.russian ^= chord;
            self.lone_alt = (alt && !chord).then_some(code);
        } else if alt && self.lone_alt.take() == Some(code) {
            self.russian = code == KeyCode::RAltGr;
        }
    }

    fn press(&self, code: KeyCode, latin: bool) -> Option<Press> {
        let win = self.lwin || self.rwin;
        let key = match code {
            KeyCode::Return | KeyCode::NumpadEnter => Key::Enter,
            KeyCode::Backspace => Key::Backspace,
            KeyCode::Delete => Key::Delete,
            KeyCode::Tab => Key::Tab,
            KeyCode::Escape => Key::Escape,
            KeyCode::ArrowUp => Key::Up,
            KeyCode::ArrowDown => Key::Down,
            KeyCode::ArrowLeft => Key::Left,
            KeyCode::ArrowRight => Key::Right,
            KeyCode::Home => Key::Home,
            KeyCode::End => Key::End,
            KeyCode::PageUp => Key::PageUp,
            KeyCode::PageDown => Key::PageDown,
            _ => Key::Char(self.character(code, latin || win)?),
        };
        Some(Press {
            key,
            ctrl: self.modifiers.is_ctrl(),
            alt: self.modifiers.is_alt(),
            win,
        })
    }

    fn character(&self, code: KeyCode, latin: bool) -> Option<char> {
        let ctrl = self.modifiers.is_ctrl();
        if self.russian
            && !latin
            && !ctrl
            && let Some(&(_, lower, upper)) = RUSSIAN.iter().find(|&&(key, ..)| key == code)
        {
            let shifted = if lower.is_alphabetic() {
                self.modifiers.is_caps()
            } else {
                self.modifiers.is_shifted()
            };
            return Some(if shifted { upper } else { lower });
        }
        let plain = Modifiers::default();
        let modifiers = if ctrl { &plain } else { &self.modifiers };
        match Us104Key.map_keycode(code, modifiers, HandleControl::Ignore) {
            DecodedKey::Unicode(c) if !c.is_control() => Some(c),
            _ => None,
        }
    }
}

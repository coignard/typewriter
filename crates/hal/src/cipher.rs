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

use core::arch::{asm, naked_asm};

const KEY: usize = 32;
const BLOCK: usize = 16;
const NO_BREAKPOINTS: u64 = 0x400;
const QWORD: usize = size_of::<u64>();
const DWORD: usize = size_of::<u32>();
const RCON_1: u8 = 0x01;
const RCON_2: u8 = 0x02;
const RCON_3: u8 = 0x04;
const RCON_4: u8 = 0x08;
const RCON_5: u8 = 0x10;
const RCON_6: u8 = 0x20;
const RCON_7: u8 = 0x40;
const ROT_SUB_WORD: u8 = 0xff;
const SUB_WORD: u8 = 0xaa;

pub fn set_key(key: &[u8; KEY]) {
    // SAFETY: DR7 = NO_BREAKPOINTS arms no breakpoint.
    unsafe {
        asm!(
            "mov rax, {dr7}", "mov dr7, rax",
            "mov rax, [{k}]", "mov dr0, rax",
            "mov rax, [{k} + {second}]", "mov dr1, rax",
            "mov rax, [{k} + {third}]", "mov dr2, rax",
            "mov rax, [{k} + {fourth}]", "mov dr3, rax",
            "xor eax, eax",
            k = in(reg) key,
            dr7 = const NO_BREAKPOINTS,
            second = const QWORD,
            third = const 2 * QWORD,
            fourth = const KEY - QWORD,
            out("rax") _,
            options(readonly, nostack),
        );
    }
}

pub(crate) fn clear_key() {
    set_key(&[0; KEY]);
}

pub fn matches(key: &[u8; KEY]) -> bool {
    let equal: u8;
    // SAFETY: reads `key` and DR0-DR3 only.
    unsafe {
        asm!(
            "mov rax, dr0", "xor rax, [{k}]",
            "mov rcx, dr1", "xor rcx, [{k} + {second}]", "or rax, rcx",
            "mov rcx, dr2", "xor rcx, [{k} + {third}]", "or rax, rcx",
            "mov rcx, dr3", "xor rcx, [{k} + {fourth}]", "or rax, rcx",
            "setz {e}",
            "xor eax, eax",
            "xor ecx, ecx",
            k = in(reg) key,
            second = const QWORD,
            third = const 2 * QWORD,
            fourth = const KEY - QWORD,
            e = out(reg_byte) equal,
            out("rax") _,
            out("rcx") _,
            options(readonly, nostack),
        );
    }
    equal == 1
}

/// FIPS 197's key expansion: round key `key` from the two before it, with `AESKEYGENASSIST`'s
/// `RotWord`, `SubWord` and `Rcon` of `previous` (word 0xff), or its `SubWord` alone (word 0xaa).
#[rustfmt::skip]
macro_rules! expand {
    ($key:literal, $previous:literal, $before:literal, $rcon:literal, $word:literal) => {
        concat!(
            "aeskeygenassist ", $key, ", ", $previous, ", ", $rcon, "\n",
            "pshufd ", $key, ", ", $key, ", ", $word, "\n",
            "movdqa xmm15, ", $before, "\n",
            "pslldq xmm15, {dword}\n", "pxor ", $key, ", xmm15\n",
            "pslldq xmm15, {dword}\n", "pxor ", $key, ", xmm15\n",
            "pslldq xmm15, {dword}\n", "pxor ", $key, ", xmm15\n",
            "pxor ", $key, ", ", $before, "\n",
        )
    };
}

/// The 15 round keys of the AES-256 key at rsi, or else of the key in DR0–DR3, in xmm0 to xmm14.
#[rustfmt::skip]
macro_rules! schedule {
    () => {
        concat!(
            "test rsi, rsi\n",
            "jz 2f\n",
            "movdqu xmm0, [rsi]\n",
            "movdqu xmm1, [rsi + {second_half}]\n",
            "jmp 3f\n",
            "2:\n",
            "mov rax, dr0\n", "movq xmm0, rax\n",
            "mov rax, dr1\n", "movq xmm15, rax\n", "punpcklqdq xmm0, xmm15\n",
            "mov rax, dr2\n", "movq xmm1, rax\n",
            "mov rax, dr3\n", "movq xmm15, rax\n", "punpcklqdq xmm1, xmm15\n",
            "xor eax, eax\n",
            "3:\n",
            expand!("xmm2", "xmm1", "xmm0", "{rcon1}", "{rot_sub_word}"),
            expand!("xmm3", "xmm2", "xmm1", "0x00", "{sub_word}"),
            expand!("xmm4", "xmm3", "xmm2", "{rcon2}", "{rot_sub_word}"),
            expand!("xmm5", "xmm4", "xmm3", "0x00", "{sub_word}"),
            expand!("xmm6", "xmm5", "xmm4", "{rcon3}", "{rot_sub_word}"),
            expand!("xmm7", "xmm6", "xmm5", "0x00", "{sub_word}"),
            expand!("xmm8", "xmm7", "xmm6", "{rcon4}", "{rot_sub_word}"),
            expand!("xmm9", "xmm8", "xmm7", "0x00", "{sub_word}"),
            expand!("xmm10", "xmm9", "xmm8", "{rcon5}", "{rot_sub_word}"),
            expand!("xmm11", "xmm10", "xmm9", "0x00", "{sub_word}"),
            expand!("xmm12", "xmm11", "xmm10", "{rcon6}", "{rot_sub_word}"),
            expand!("xmm13", "xmm12", "xmm11", "0x00", "{sub_word}"),
            expand!("xmm14", "xmm13", "xmm12", "{rcon7}", "{rot_sub_word}"),
        )
    };
}

macro_rules! wipe {
    () => {
        concat!(
            ".irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15\n",
            "pxor xmm\\i, xmm\\i\n",
            ".endr\n",
        )
    };
}

/// Encrypts `block` with AES-256 under `key`, or else under the key in DR0–DR3.
// SAFETY: reads `key`, reads and writes `block`, clobbers only caller-saved registers and leaves
// them zero.
#[unsafe(naked)]
pub extern "sysv64" fn encrypt(block: &mut [u8; BLOCK], key: Option<&[u8; KEY]>) {
    naked_asm!(
        "pushfq",
        "cli",
        schedule!(),
        "movdqu xmm15, [rdi]",
        "pxor xmm15, xmm0",
        ".irp i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13",
        "aesenc xmm15, xmm\\i",
        ".endr",
        "aesenclast xmm15, xmm14",
        "movdqu [rdi], xmm15",
        wipe!(),
        "popfq",
        "ret",
        dword = const DWORD,
        second_half = const BLOCK,
        rcon1 = const RCON_1,
        rcon2 = const RCON_2,
        rcon3 = const RCON_3,
        rcon4 = const RCON_4,
        rcon5 = const RCON_5,
        rcon6 = const RCON_6,
        rcon7 = const RCON_7,
        rot_sub_word = const ROT_SUB_WORD,
        sub_word = const SUB_WORD,
    )
}

/// Decrypts `block` with AES-256 under `key`, or else under the key in DR0–DR3, by FIPS 197's
/// equivalent inverse cipher.
// SAFETY: as for `encrypt`.
#[unsafe(naked)]
pub extern "sysv64" fn decrypt(block: &mut [u8; BLOCK], key: Option<&[u8; KEY]>) {
    naked_asm!(
        "pushfq",
        "cli",
        schedule!(),
        ".irp i, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13",
        "aesimc xmm\\i, xmm\\i",
        ".endr",
        "movdqu xmm15, [rdi]",
        "pxor xmm15, xmm14",
        ".irp i, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1",
        "aesdec xmm15, xmm\\i",
        ".endr",
        "aesdeclast xmm15, xmm0",
        "movdqu [rdi], xmm15",
        wipe!(),
        "popfq",
        "ret",
        dword = const DWORD,
        second_half = const BLOCK,
        rcon1 = const RCON_1,
        rcon2 = const RCON_2,
        rcon3 = const RCON_3,
        rcon4 = const RCON_4,
        rcon5 = const RCON_5,
        rcon6 = const RCON_6,
        rcon7 = const RCON_7,
        rot_sub_word = const ROT_SUB_WORD,
        sub_word = const SUB_WORD,
    )
}

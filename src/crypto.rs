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
use alloc::vec;
use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Version};
use cipher::consts::{U1, U15, U16};
use cipher::inout::InOut;
use cipher::{
    Block, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, ParBlocksSizeUser,
};
use ocb3::Ocb3;
use ocb3::aead::{Aead, Payload};
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(test))]
use hal::cipher::{decrypt, encrypt};
#[cfg(not(test))]
pub use hal::cipher::{matches, set_key};
#[cfg(test)]
use tests::{decrypt, encrypt};
#[cfg(test)]
pub use tests::{matches, set_key};

pub const KEY: usize = 32;
pub const SALT: usize = 16;
pub const NONCE: usize = 15;
pub const TAG: usize = 16;
pub const OVERHEAD: usize = NONCE + TAG;
const KIB: usize = 1024;
const TEST_MEMORY: u8 = 6;
const LIGHT_MEMORY: u8 = 16;

#[derive(Clone, Copy, PartialEq)]
pub struct Params {
    pub passes: u8,
    pub lanes: u8,
    pub memory: u8,
}

impl Params {
    const SECURE: Self = Self {
        passes: 1,
        lanes: 4,
        memory: 21,
    };

    pub fn here() -> Self {
        let memory = if cfg!(test) {
            TEST_MEMORY
        } else if cfg!(feature = "insecure-dev") && hal::cpu::in_vm() {
            LIGHT_MEMORY
        } else {
            Self::SECURE.memory
        };
        Self {
            memory,
            ..Self::SECURE
        }
    }

    pub fn bytes(self) -> usize {
        KIB << self.memory
    }

    fn argon2(self) -> argon2::Params {
        argon2::Params::new(
            1 << self.memory,
            self.passes.into(),
            self.lanes.into(),
            Some(KEY),
        )
        .expect("valid parameters")
    }
}

pub struct Memory(Vec<argon2::Block>);

impl Memory {
    pub fn new(params: Params) -> Self {
        Self(vec![argon2::Block::new(); params.argon2().block_count()])
    }
}

pub fn derive<T>(
    password: &[u8],
    salt: &[u8; SALT],
    params: Params,
    memory: &mut Memory,
    use_key: impl FnOnce(&[u8; KEY]) -> T,
) -> T {
    let params = params.argon2();
    let memory = &mut memory.0[..params.block_count()];
    let mut key = Zeroizing::new([0; KEY]);
    hal::apic::interruptible(|| {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(password, salt, key.as_mut(), &mut *memory)
            .expect("valid inputs");
    });
    let result = use_key(&key);
    drop(key);
    hal::cpu::wipe_stack();
    hal::apic::interruptible(|| memory.iter_mut().for_each(Zeroize::zeroize));
    result
}

pub fn forget_key() {
    set_key(&crate::rng::array());
}

pub struct Aes(Option<Zeroizing<[u8; KEY]>>);

pub type Ocb = Ocb3<Aes, U15>;

impl BlockSizeUser for Aes {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Aes {
    type ParBlocksSize = U1;
}

impl BlockCipherEncBackend for Aes {
    fn encrypt_block(&self, block: InOut<'_, '_, Block<Self>>) {
        encrypt(block.into_out_with_copied_in().as_mut(), self.0.as_deref());
    }
}

impl BlockCipherDecBackend for Aes {
    fn decrypt_block(&self, block: InOut<'_, '_, Block<Self>>) {
        decrypt(block.into_out_with_copied_in().as_mut(), self.0.as_deref());
    }
}

impl BlockCipherEncrypt for Aes {
    fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
        f.call(self);
    }
}

impl BlockCipherDecrypt for Aes {
    fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = U16>) {
        f.call(self);
    }
}

pub fn ocb(key: Zeroizing<[u8; KEY]>) -> Ocb {
    Aes(Some(key)).into()
}

fn cpu() -> Ocb {
    Aes(None).into()
}

pub fn seal(aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE] = crate::rng::array();
    let sealed = cpu()
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("under OCB's length limit");
    [&nonce[..], &sealed].concat()
}

pub fn open(aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, ciphertext) = sealed.split_first_chunk::<NONCE>()?;
    cpu()
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

pub struct Sealed([Vec<u8>; 2]);

impl Sealed {
    pub fn new(text: &str) -> Self {
        let copy = seal(b"ram", text.as_bytes());
        Self([copy.clone(), copy])
    }

    pub fn open(&self) -> String {
        let bytes = self
            .0
            .iter()
            .find_map(|copy| open(b"ram", copy))
            .expect("sealed memory is readable");
        String::from_utf8(bytes).expect("sealed text")
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use aes::Aes256;
    use cipher::KeyInit;

    use super::*;

    const BLOCK: usize = 16;
    const TEST_KEY: [u8; KEY] = [7; KEY];

    thread_local!(static CPU_KEY: Cell<[u8; KEY]> = const { Cell::new([0; KEY]) });

    pub fn set_key(key: &[u8; KEY]) {
        CPU_KEY.set(*key);
    }

    pub fn matches(key: &[u8; KEY]) -> bool {
        CPU_KEY.get() == *key
    }

    pub fn encrypt(block: &mut [u8; BLOCK], key: Option<&[u8; KEY]>) {
        let key = key.copied().unwrap_or_else(|| CPU_KEY.get());
        Aes256::new(&key.into()).encrypt_block(block.into());
    }

    pub fn decrypt(block: &mut [u8; BLOCK], key: Option<&[u8; KEY]>) {
        let key = key.copied().unwrap_or_else(|| CPU_KEY.get());
        Aes256::new(&key.into()).decrypt_block(block.into());
    }

    #[test]
    fn the_key_in_the_cpu_seals_with_aes_256_ocb() {
        set_key(&TEST_KEY);
        let sealed = seal(b"aad", b"text");
        let (nonce, ciphertext) = sealed.split_at(NONCE);
        let reference = Ocb3::<Aes256, U15>::new(&TEST_KEY.into())
            .encrypt(
                nonce.try_into().expect("a nonce"),
                Payload {
                    msg: b"text",
                    aad: b"aad",
                },
            )
            .expect("encrypts");
        assert_eq!(ciphertext, reference);
        let mut flipped = sealed.clone();
        flipped[NONCE] ^= 1;
        assert_eq!(open(b"aad", &flipped), None);
        assert_eq!(open(b"other", &sealed), None);
        let mut ram = Sealed::new("draft");
        ram.0[0][NONCE] ^= 1;
        assert_eq!(ram.open(), "draft");
    }
}

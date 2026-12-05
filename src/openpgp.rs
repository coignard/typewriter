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

use alloc::vec::Vec;

use hkdf::Hkdf;
use ocb3::Nonce;
use ocb3::aead::AeadInOut;
use ocb3::aead::consts::U15;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{self, KEY, Memory, NONCE, OVERHEAD, Ocb, Params, SALT, TAG};

const NEW_FORMAT: u8 = 0xC0;

const fn tag(id: u8) -> u8 {
    NEW_FORMAT | id
}

const SKESK: u8 = tag(3);
const LITERAL_DATA: u8 = tag(11);
const SEIPD: u8 = tag(18);
const PADDING: u8 = tag(21);
const SKESK_VERSION: u8 = 6;
const SKESK_FIELDS: u8 = 38;
const S2K_LENGTH: u8 = 20;
const SEIPD_VERSION: u8 = 2;
const AES_256: u8 = 9;
const OCB: u8 = 2;
const ARGON2: u8 = 4;
const ARGON2_PARAMETERS: usize = 3;
const CHUNK_SIZE: u8 = 16;
const MAX_CHUNK_SIZE: u8 = 16;
const CHUNK_SIZE_BIAS: u8 = 6;
const CHUNK: usize = 1 << (CHUNK_SIZE + CHUNK_SIZE_BIAS);
const IV: usize = NONCE - size_of::<u64>();
const SEIPD_SALT: usize = 32;
const HEADER: usize = 6;
const PACKETS: usize = 4;
const TWO_OCTET_LENGTH: u8 = 192;
const PARTIAL_LENGTH: u8 = 224;
const FIVE_OCTET_LENGTH: u8 = 0xFF;
const BINARY: u8 = b'b';
const NO_FILE_NAME: u8 = 0;
const DATE: usize = 4;
const SEIPD_INFO: usize = 5;

const SKESK_START: [u8; 6] = [
    SKESK_VERSION,
    SKESK_FIELDS,
    AES_256,
    OCB,
    S2K_LENGTH,
    ARGON2,
];
const SKESK_INFO: [u8; 4] = [SKESK, SKESK_VERSION, AES_256, OCB];
const SEIPD_START: [u8; 4] = [SEIPD_VERSION, AES_256, OCB, CHUNK_SIZE];
const LITERAL_START: [u8; 2] = [BINARY, NO_FILE_NAME];
const NO_DATE: [u8; DATE] = [0; DATE];
const SKESK_LENGTH: usize = SKESK_START.len() + SALT + ARGON2_PARAMETERS + OVERHEAD + KEY;
const FRAMING: usize = PACKETS * HEADER
    + SKESK_LENGTH
    + SEIPD_START.len()
    + SEIPD_SALT
    + TAG
    + LITERAL_START.len()
    + DATE;

const KNOWN: [u8; 181] = [
    0xc3, 0x58, 0x06, 0x26, 0x09, 0x02, 0x14, 0x04, 0xaf, 0x45, 0x89, 0xee, 0xe6, 0x63, 0x45, 0xd0,
    0x84, 0x80, 0x86, 0x3e, 0x9b, 0xa5, 0x7e, 0x57, 0x01, 0x04, 0x06, 0x21, 0x62, 0x91, 0xb2, 0xfc,
    0xef, 0x82, 0xde, 0x2d, 0x43, 0xf0, 0x20, 0x52, 0x5d, 0xfc, 0x8b, 0x90, 0xb7, 0x2d, 0xab, 0xc2,
    0x08, 0x0d, 0xce, 0x0b, 0x75, 0x1d, 0xc0, 0xcd, 0x24, 0x3c, 0x8f, 0xe8, 0x40, 0x24, 0x47, 0x20,
    0xa1, 0x52, 0x03, 0xe8, 0xc6, 0x38, 0x5f, 0x38, 0x60, 0x25, 0x3a, 0x3f, 0xce, 0xa7, 0xd7, 0x20,
    0xd6, 0xc9, 0x90, 0x83, 0xd3, 0x12, 0xcb, 0x39, 0xc1, 0xfd, 0xd2, 0x59, 0x02, 0x09, 0x02, 0x10,
    0xed, 0x94, 0x4b, 0xd0, 0xb3, 0xc6, 0x4a, 0x10, 0xc9, 0x5d, 0x48, 0xd2, 0x97, 0xc7, 0xe5, 0x4e,
    0xbb, 0x21, 0xf3, 0x36, 0xf9, 0x53, 0x29, 0xc1, 0x3b, 0xe8, 0x4e, 0x30, 0x4a, 0xaf, 0x3a, 0x97,
    0xb4, 0x00, 0xe8, 0x8b, 0xc3, 0xbf, 0x1f, 0xd7, 0x19, 0x06, 0xa6, 0x7a, 0x06, 0xd1, 0x05, 0x5f,
    0x45, 0x18, 0x13, 0xa7, 0x2d, 0xae, 0x50, 0xbd, 0xfa, 0x4d, 0x7d, 0x12, 0x53, 0x0e, 0x7c, 0x6b,
    0x2d, 0x68, 0xb7, 0xf5, 0x02, 0xd9, 0x0c, 0xca, 0xbc, 0x10, 0xb1, 0xbf, 0x37, 0x33, 0x65, 0x9e,
    0x4b, 0x10, 0xe2, 0x1d, 0x99,
];

#[derive(Clone, Copy, PartialEq)]
pub struct S2k {
    pub salt: [u8; SALT],
    pub params: Params,
}

pub struct Header {
    pub s2k: S2k,
    pub length: usize,
}

pub fn kek<T>(
    password: &[u8],
    s2k: &S2k,
    memory: &mut Memory,
    use_kek: impl FnOnce(&[u8; KEY]) -> T,
) -> T {
    crypto::derive(password, &s2k.salt, s2k.params, memory, |key| {
        let mut kek = Zeroizing::new([0; KEY]);
        Hkdf::<Sha256>::new(None, key)
            .expand(&SKESK_INFO, kek.as_mut())
            .expect("a key's length");
        use_kek(&kek)
    })
}

pub fn header(bytes: &[u8]) -> Option<Header> {
    let (skesk, rest) = packet(SKESK, bytes)?;
    let (s2k, _) = skesk_fields(skesk)?;
    let (length, body) = body_length(SEIPD, rest)?;
    Some(Header {
        s2k,
        length: bytes.len() - body.len() + length,
    })
}

pub fn unlocks(message: &[u8]) -> bool {
    packet(SKESK, message).is_some_and(|(skesk, _)| session_key(skesk).is_some())
}

pub fn capacity(length: usize) -> Option<usize> {
    let chunks = length.is_multiple_of(CHUNK).then_some(length / CHUNK)?;
    length.checked_sub(FRAMING + TAG * chunks)
}

pub fn encrypt(s2k: &S2k, data: &[u8], length: usize) -> Option<Vec<u8>> {
    let padding = capacity(length)?.checked_sub(data.len())?;
    let mut plaintext = [
        &packet_header(LITERAL_DATA, LITERAL_START.len() + DATE + data.len())?[..],
        &LITERAL_START,
        &NO_DATE,
        data,
        &packet_header(PADDING, padding)?,
    ]
    .concat();
    plaintext.resize(plaintext.len() + padding, 0);
    let session_key = Zeroizing::new(crate::rng::array());
    let salt = crate::rng::array();
    let Params {
        passes,
        lanes,
        memory,
    } = s2k.params;
    let skesk = [
        &SKESK_START[..],
        &s2k.salt,
        &[passes, lanes, memory],
        &crypto::seal(&SKESK_INFO, &*session_key),
    ]
    .concat();
    let mut message = [
        &packet_header(SKESK, skesk.len())?[..],
        &skesk,
        &packet_header(SEIPD, length - HEADER - skesk.len() - HEADER)?,
        &SEIPD_START,
        &salt,
    ]
    .concat();
    let info = seipd_info(CHUNK_SIZE);
    let (cipher, iv) = message_cipher(&session_key, &salt, info);
    let chunks = plaintext.chunks(CHUNK);
    let count = chunks.len() as u64;
    for (index, chunk) in (0..).zip(chunks) {
        let start = message.len();
        message.extend(chunk);
        let tag = cipher
            .encrypt_inout_detached(&nonce(iv, index), &info, (&mut message[start..]).into())
            .ok()?;
        message.extend(tag);
    }
    let last = final_info(info, plaintext.len());
    let tag = cipher
        .encrypt_inout_detached(&nonce(iv, count), &last, (&mut [][..]).into())
        .ok()?;
    message.extend(tag);
    Some(message)
}

pub fn decrypt(message: &[u8]) -> Option<Vec<u8>> {
    let (skesk, rest) = packet(SKESK, message)?;
    let session_key = session_key(skesk)?;
    let (seipd, []) = packet(SEIPD, rest)? else {
        return None;
    };
    let [
        SEIPD_VERSION,
        AES_256,
        OCB,
        chunk_size @ 0..=MAX_CHUNK_SIZE,
        rest @ ..,
    ] = seipd
    else {
        return None;
    };
    let (salt, rest) = rest.split_first_chunk()?;
    let (chunks, final_tag) = rest.split_last_chunk::<TAG>()?;
    let info = seipd_info(*chunk_size);
    let (cipher, iv) = message_cipher(&session_key, salt, info);
    let chunks = chunks.chunks((1 << (chunk_size + CHUNK_SIZE_BIAS)) + TAG);
    let count = chunks.len() as u64;
    let mut plaintext = Vec::new();
    for (index, chunk) in (0..).zip(chunks) {
        let (ciphertext, tag) = chunk.split_last_chunk::<TAG>()?;
        let start = plaintext.len();
        plaintext.extend(ciphertext);
        let ciphertext = (&mut plaintext[start..]).into();
        cipher
            .decrypt_inout_detached(&nonce(iv, index), &info, ciphertext, tag.into())
            .ok()?;
    }
    let last = final_info(info, plaintext.len());
    cipher
        .decrypt_inout_detached(
            &nonce(iv, count),
            &last,
            (&mut [][..]).into(),
            final_tag.into(),
        )
        .ok()?;
    literal_data(&plaintext).map(<[u8]>::to_vec)
}

pub fn self_test() -> bool {
    let mut forged = KNOWN;
    forged[KNOWN.len() - TAG - TAG - 1] ^= 1;
    let known = header(&KNOWN).is_some_and(|header| {
        let mut memory = Memory::new(header.s2k.params);
        kek(b"password", &header.s2k, &mut memory, crypto::set_key);
        decrypt(&KNOWN).as_deref() == Some(b"Hello, world!")
    }) && decrypt(&forged).is_none();
    crypto::forget_key();
    known
}

fn packet_header(tag: u8, length: usize) -> Option<[u8; HEADER]> {
    let [a, b, c, d] = u32::try_from(length).ok()?.to_be_bytes();
    Some([tag, FIVE_OCTET_LENGTH, a, b, c, d])
}

fn body_length(tag: u8, bytes: &[u8]) -> Option<(usize, &[u8])> {
    let [found, first, rest @ ..] = bytes else {
        return None;
    };
    let (length, rest) = match *first {
        0..TWO_OCTET_LENGTH => (usize::from(*first), rest),
        TWO_OCTET_LENGTH..PARTIAL_LENGTH => {
            let (&[second], rest) = rest.split_first_chunk()?;
            (
                (usize::from(*first - TWO_OCTET_LENGTH) << u8::BITS)
                    + usize::from(second)
                    + usize::from(TWO_OCTET_LENGTH),
                rest,
            )
        }
        FIVE_OCTET_LENGTH => {
            let (length, rest) = rest.split_first_chunk()?;
            (u32::from_be_bytes(*length) as usize, rest)
        }
        _ => return None,
    };
    (*found == tag).then_some((length, rest))
}

fn packet(tag: u8, bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = body_length(tag, bytes)?;
    rest.split_at_checked(length)
}

fn skesk_fields(body: &[u8]) -> Option<(S2k, &[u8])> {
    let (salt, rest) = body.strip_prefix(&SKESK_START)?.split_first_chunk()?;
    let (&[passes, lanes, memory], sealed) = rest.split_first_chunk()?;
    let params = Params {
        passes,
        lanes,
        memory,
    };
    Some((
        S2k {
            salt: *salt,
            params,
        },
        sealed,
    ))
}

fn session_key(skesk: &[u8]) -> Option<Zeroizing<[u8; KEY]>> {
    let (_, sealed) = skesk_fields(skesk)?;
    Some(Zeroizing::new(
        crypto::open(&SKESK_INFO, sealed)?.try_into().ok()?,
    ))
}

fn seipd_info(chunk_size: u8) -> [u8; SEIPD_INFO] {
    [SEIPD, SEIPD_VERSION, AES_256, OCB, chunk_size]
}

fn final_info(info: [u8; SEIPD_INFO], length: usize) -> Vec<u8> {
    [&info[..], &(length as u64).to_be_bytes()].concat()
}

fn message_cipher(
    session_key: &[u8; KEY],
    salt: &[u8; SEIPD_SALT],
    info: [u8; SEIPD_INFO],
) -> (Ocb, [u8; IV]) {
    let mut okm = Zeroizing::new([0; KEY + IV]);
    Hkdf::<Sha256>::new(Some(salt), session_key)
        .expand(&info, okm.as_mut())
        .expect("a key's and an IV's length");
    let (key, iv) = okm.split_at(KEY);
    let key = Zeroizing::new(key.try_into().expect("a key"));
    (crypto::ocb(key), iv.try_into().expect("an IV"))
}

fn nonce(iv: [u8; IV], index: u64) -> Nonce<U15> {
    let mut nonce = [0; NONCE];
    nonce[..IV].copy_from_slice(&iv);
    nonce[IV..].copy_from_slice(&index.to_be_bytes());
    nonce.into()
}

fn literal_data(message: &[u8]) -> Option<&[u8]> {
    let (literal, padding) = packet(LITERAL_DATA, message)?;
    if !padding.is_empty() {
        let (_, []) = packet(PADDING, padding)? else {
            return None;
        };
    }
    let [BINARY, name, rest @ ..] = literal else {
        return None;
    };
    rest.get(usize::from(*name) + DATE..)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILLER: u8 = 7;

    fn keyed() -> S2k {
        let s2k = S2k {
            salt: [FILLER; SALT],
            params: Params::here(),
        };
        kek(
            b"password",
            &s2k,
            &mut Memory::new(s2k.params),
            crypto::set_key,
        );
        s2k
    }

    #[test]
    fn reads_rpgp_and_fills_lengths_exactly() {
        assert!(self_test());
        let s2k = keyed();
        for length in [CHUNK, 2 * CHUNK] {
            let room = capacity(length).expect("whole chunks");
            for data in [Vec::new(), b"text".to_vec(), vec![FILLER; room]] {
                let message = encrypt(&s2k, &data, length).expect("fits");
                let header = header(&message).expect("a header");
                assert!(header.s2k == s2k && header.length == length && message.len() == length);
                assert_eq!(decrypt(&message), Some(data));
            }
            assert_eq!(encrypt(&s2k, &vec![FILLER; room + 1], length), None);
        }
        assert_eq!(capacity(CHUNK + 1), None);
    }

    #[test]
    fn refuses_forgeries_and_other_keys() {
        let s2k = keyed();
        let message = encrypt(&s2k, b"text", CHUNK).expect("fits");
        let iv = HEADER + SKESK_START.len() + SALT + ARGON2_PARAMETERS;
        let chunk = iv + OVERHEAD + KEY + HEADER + SEIPD_START.len() + SEIPD_SALT;
        for at in [
            iv,
            iv + NONCE,
            iv + NONCE + KEY,
            chunk - SEIPD_SALT,
            chunk,
            CHUNK - 2 * TAG,
            CHUNK - TAG,
        ] {
            let mut forged = message.clone();
            forged[at] ^= 1;
            assert_eq!(decrypt(&forged), None, "octet {at}");
        }
        crypto::forget_key();
        assert_eq!(decrypt(&message), None, "another key");
    }
}

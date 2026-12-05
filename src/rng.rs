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

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};

use blake2::{Blake2b512, Digest};

static LAST: AtomicU64 = AtomicU64::new(0);
static BLOCKS: AtomicU64 = AtomicU64::new(0);
const BLOCK: usize = 64;
const HEALTH_SAMPLES: usize = 1024;
const SEED_WORDS: usize = 4;

static POOL: [AtomicU8; BLOCK] = [const { AtomicU8::new(0) }; BLOCK];

fn sample() -> Option<u64> {
    let value = hal::cpu::rdseed64().or_else(hal::cpu::rdrand64)?;
    let repeated = LAST.swap(value, Relaxed) == value;
    let stuck = value == 0 || value == u64::MAX;
    (!repeated && !stuck).then_some(value)
}

pub fn self_test() -> bool {
    (0..HEALTH_SAMPLES).all(|_| sample().is_some())
}

fn mix(words: impl IntoIterator<Item = u64>) -> [u8; BLOCK] {
    let pool = POOL.each_ref().map(|byte| byte.load(Relaxed));
    let mut hash = Blake2b512::new_with_prefix(pool);
    for word in words {
        hash.update(word.to_le_bytes());
    }
    hash.finalize().into()
}

pub fn stir() {
    for (byte, mixed) in POOL.iter().zip(mix([hal::cpu::tsc()])) {
        byte.store(mixed, Relaxed);
    }
}

pub fn fill(out: &mut [u8]) {
    let seed: [u64; SEED_WORDS] = core::array::from_fn(|_| {
        sample().expect("the processor's random generator passes its health test")
    });
    for chunk in out.chunks_mut(BLOCK) {
        let block = BLOCKS.fetch_add(1, Relaxed);
        let random = mix(seed.into_iter().chain([block]));
        chunk.copy_from_slice(&random[..chunk.len()]);
    }
}

pub fn array<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    fill(&mut out);
    out
}

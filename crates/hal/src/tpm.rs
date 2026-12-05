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

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use uefi::boot;
use uefi::proto::tcg::HashAlgorithm;
use uefi::proto::tcg::v2::Tcg;

use crate::cpu;

pub const CODE_DIGITS: usize = 7;
const CODE: u32 = 0x0FFF_FFFF;

const HEADER: usize = 10;
const SIZE: Range<usize> = 2..6;
const RESPONSE_CODE: Range<usize> = 6..HEADER;
const SUCCESS: [u8; 4] = [0; 4];
const PARAMETER_SIZE: usize = 4;
const AUTHORIZATION_SIZE: u32 = 9;
const NO_ATTRIBUTES: u8 = 0;
const NONCE: usize = 16;
const ONE_BANK: u32 = 1;
const NO_PCRS: u32 = 0;
const SIZE_LATER: u32 = 0;
const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;

const CREATE_PRIMARY: u32 = 0x131;
const CREATE: u32 = 0x153;
const LOAD: u32 = 0x157;
const UNSEAL: u32 = 0x15E;
const FLUSH_CONTEXT: u32 = 0x165;
const START_AUTH_SESSION: u32 = 0x176;
const POLICY_PCR: u32 = 0x17F;
const POLICY_GET_DIGEST: u32 = 0x189;

const OWNER: u32 = 0x4000_0001;
const NULL_HANDLE: u32 = 0x4000_0007;
const PASSWORD: u32 = 0x4000_0009;
const POLICY_SESSION: u8 = 0x01;

const NIST_P256: u16 = 0x0003;
const AES: u16 = 0x0006;
const AES_BITS: u16 = 128;
const KEYED_HASH: u16 = 0x0008;
const SHA256: u16 = 0x000B;
const NULL: u16 = 0x0010;
const ECC: u16 = 0x0023;
const CFB: u16 = 0x0043;

const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const NO_DA: u32 = 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;

const PCR_0_2_4_7: [u8; 3] = [0b1001_0101, 0, 0];

pub struct Check {
    pub code: Option<u32>,
    pub sealed: bool,
    pub fresh: Option<Fresh>,
}

pub struct Fresh {
    pub code: u32,
    pub blob: Vec<u8>,
}

pub(crate) fn check(blob: Option<&[u8]>) -> Check {
    let (code, fresh) = firmware_tpm()
        .and_then(|submit| Tpm { submit }.check(blob))
        .unwrap_or_default();
    Check {
        code,
        sealed: blob.is_some(),
        fresh,
    }
}

fn firmware_tpm() -> Option<impl FnMut(&[u8]) -> Option<Vec<u8>>> {
    let mut tcg = boot::get_handle_for_protocol::<Tcg>()
        .and_then(boot::open_protocol_exclusive::<Tcg>)
        .ok()?;
    let capability = tcg.get_capability().ok()?;
    let sha256 = capability.active_pcr_banks.contains(HashAlgorithm::SHA256);
    (capability.tpm_present() && sha256).then_some(move |command: &[u8]| {
        let mut response = vec![0; capability.max_response_size.into()];
        tcg.submit_command(command, &mut response).ok()?;
        Some(response)
    })
}

struct Tpm<F> {
    submit: F,
}

impl<F: FnMut(&[u8]) -> Option<Vec<u8>>> Tpm<F> {
    fn check(&mut self, blob: Option<&[u8]>) -> Option<(Option<u32>, Option<Fresh>)> {
        let primary = self.create_primary()?;
        let checked = self.policy().map(|(session, policy)| {
            let fresh = self.seal(primary, &policy);
            let code = blob.and_then(|blob| self.unseal(primary, session, blob));
            self.flush(session);
            (code, fresh)
        });
        self.flush(primary);
        checked
    }

    fn flush(&mut self, handle: u32) {
        let _ = self.call(command(NO_SESSIONS, FLUSH_CONTEXT).u32(handle));
    }

    fn call(&mut self, mut command: Vec<u8>) -> Option<Vec<u8>> {
        let size = command.len() as u32;
        command[SIZE].copy_from_slice(&size.to_be_bytes());
        let mut response = (self.submit)(&command)?;
        let succeeded = response.get(RESPONSE_CODE)? == SUCCESS;
        succeeded.then(|| response.split_off(HEADER))
    }

    fn create_primary(&mut self) -> Option<u32> {
        let response = self.call(
            command(SESSIONS, CREATE_PRIMARY)
                .u32(OWNER)
                .session(PASSWORD)
                .object(&[], &storage_key()),
        )?;
        handle(&response)
    }

    fn policy(&mut self) -> Option<(u32, Vec<u8>)> {
        let response = self.call(
            command(NO_SESSIONS, START_AUTH_SESSION)
                .u32(NULL_HANDLE)
                .u32(NULL_HANDLE)
                .sized(&[0; NONCE])
                .sized(&[])
                .u8(POLICY_SESSION)
                .u16(NULL)
                .u16(SHA256),
        )?;
        let session = handle(&response)?;
        let digest = self
            .call(
                command(NO_SESSIONS, POLICY_PCR)
                    .u32(session)
                    .sized(&[])
                    .u32(ONE_BANK)
                    .u16(SHA256)
                    .u8(PCR_0_2_4_7.len() as u8)
                    .put(&PCR_0_2_4_7),
            )
            .and_then(|_| self.call(command(NO_SESSIONS, POLICY_GET_DIGEST).u32(session)))
            .and_then(|response| Some(split_sized(&response)?.0.to_vec()));
        if digest.is_none() {
            self.flush(session);
        }
        Some((session, digest?))
    }

    fn unseal(&mut self, parent: u32, session: u32, blob: &[u8]) -> Option<u32> {
        let response = self.call(
            command(SESSIONS, LOAD)
                .u32(parent)
                .session(PASSWORD)
                .put(blob),
        )?;
        let item = handle(&response)?;
        let response = self.call(command(SESSIONS, UNSEAL).u32(item).session(session));
        self.flush(item);
        let response = response?;
        let (_parameter_size, parameters) = response.split_first_chunk::<PARAMETER_SIZE>()?;
        let (code, _) = split_sized(parameters)?;
        Some(u32::from_be_bytes(code.try_into().ok()?))
    }

    fn seal(&mut self, parent: u32, policy: &[u8]) -> Option<Fresh> {
        let code = cpu::rdrand64()? as u32 & CODE;
        let response = self.call(
            command(SESSIONS, CREATE)
                .u32(parent)
                .session(PASSWORD)
                .object(&code.to_be_bytes(), &sealed_data(policy)),
        )?;
        let (_parameter_size, parameters) = response.split_first_chunk::<PARAMETER_SIZE>()?;
        let (private, rest) = split_sized(parameters)?;
        let (public, _) = split_sized(rest)?;
        let blob = Vec::new().sized(private).sized(public);
        Some(Fresh { code, blob })
    }
}

fn storage_key() -> Vec<u8> {
    Vec::new()
        .u16(ECC)
        .u16(SHA256)
        .u32(
            FIXED_TPM
                | FIXED_PARENT
                | SENSITIVE_DATA_ORIGIN
                | USER_WITH_AUTH
                | NO_DA
                | RESTRICTED
                | DECRYPT,
        )
        .sized(&[])
        .u16(AES)
        .u16(AES_BITS)
        .u16(CFB)
        .u16(NULL)
        .u16(NIST_P256)
        .u16(NULL)
        .sized(&[])
        .sized(&[])
}

fn sealed_data(policy: &[u8]) -> Vec<u8> {
    Vec::new()
        .u16(KEYED_HASH)
        .u16(SHA256)
        .u32(FIXED_TPM | FIXED_PARENT)
        .sized(policy)
        .u16(NULL)
        .sized(&[])
}

fn command(tag: u16, code: u32) -> Vec<u8> {
    Vec::new().u16(tag).u32(SIZE_LATER).u32(code)
}

trait Marshal: Sized {
    fn put(self, bytes: &[u8]) -> Self;

    fn u8(self, value: u8) -> Self {
        self.put(&[value])
    }

    fn u16(self, value: u16) -> Self {
        self.put(&value.to_be_bytes())
    }

    fn u32(self, value: u32) -> Self {
        self.put(&value.to_be_bytes())
    }

    fn sized(self, bytes: &[u8]) -> Self {
        self.u16(bytes.len() as u16).put(bytes)
    }

    fn session(self, handle: u32) -> Self {
        self.u32(AUTHORIZATION_SIZE)
            .u32(handle)
            .sized(&[])
            .u8(NO_ATTRIBUTES)
            .sized(&[])
    }

    fn object(self, data: &[u8], public: &[u8]) -> Self {
        self.sized(&Vec::new().sized(&[]).sized(data))
            .sized(public)
            .sized(&[])
            .u32(NO_PCRS)
    }
}

impl Marshal for Vec<u8> {
    fn put(mut self, bytes: &[u8]) -> Self {
        self.extend_from_slice(bytes);
        self
    }
}

fn handle(response: &[u8]) -> Option<u32> {
    response.first_chunk().copied().map(u32::from_be_bytes)
}

fn split_sized(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (size, rest) = bytes.split_first_chunk()?;
    rest.split_at_checked(u16::from_be_bytes(*size).into())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::time::Duration;
    use std::{env, fs, process, thread};

    use super::*;

    const PCR_EXTEND: u32 = 0x182;
    const GET_CAPABILITY: u32 = 0x17A;
    const HANDLES: u32 = 1;
    const TRANSIENT: u32 = 0x8000_0000;
    const LOADED_SESSIONS: u32 = 0x0200_0000;
    const MOST_HANDLES: u32 = 64;
    const HANDLE_COUNT: Range<usize> = 5..9;
    const BOOT_MANAGER: u32 = 4;
    const SECURE_BOOT_POLICY: u32 = 7;
    const MEASUREMENT: u8 = 0x42;
    const DIGEST: usize = 32;
    const CONNECT_ATTEMPTS: usize = 50;
    const CONNECT_PAUSE: Duration = Duration::from_millis(100);

    struct Swtpm {
        process: Child,
        socket: UnixStream,
    }

    impl Drop for Swtpm {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    impl Swtpm {
        fn start(state: &Path) -> Self {
            let process = Command::new("swtpm")
                .current_dir(state)
                .args(["socket", "--tpm2"])
                .args(["--tpmstate", "dir=."])
                .args(["--server", "type=unixio,path=socket"])
                .args(["--flags", "not-need-init,startup-clear"])
                .spawn()
                .expect("swtpm is installed");
            let socket = (0..CONNECT_ATTEMPTS)
                .find_map(|_| {
                    thread::sleep(CONNECT_PAUSE);
                    UnixStream::connect(state.join("socket")).ok()
                })
                .expect("swtpm listens");
            Self { process, socket }
        }

        fn submit(&mut self, command: &[u8]) -> Option<Vec<u8>> {
            self.socket.write_all(command).ok()?;
            let mut response = vec![0; HEADER];
            self.socket.read_exact(&mut response).ok()?;
            let size = u32::from_be_bytes(*response[2..].first_chunk()?);
            response.resize(size as usize, 0);
            self.socket.read_exact(&mut response[HEADER..]).ok()?;
            Some(response)
        }
    }

    fn boot(state: &Path, pcrs: &[u32], blob: Option<&[u8]>) -> (Option<u32>, Option<Fresh>) {
        let (code, fresh, _) = boot_with_slots_taken(state, pcrs, blob, 0);
        (code, fresh)
    }

    fn boot_with_slots_taken(
        state: &Path,
        pcrs: &[u32],
        blob: Option<&[u8]>,
        taken: usize,
    ) -> (Option<u32>, Option<Fresh>, u32) {
        let mut swtpm = Swtpm::start(state);
        let mut tpm = Tpm {
            submit: |command: &[u8]| swtpm.submit(command),
        };
        for &pcr in pcrs {
            let extend = command(SESSIONS, PCR_EXTEND)
                .u32(pcr)
                .session(PASSWORD)
                .u32(1)
                .u16(SHA256)
                .put(&[MEASUREMENT; DIGEST]);
            tpm.call(extend).expect("the PCR extends");
        }
        for _ in 0..taken {
            tpm.create_primary().expect("a slot is taken");
        }
        let (code, fresh) = tpm.check(blob).unwrap_or_default();
        let mut loaded = |first: u32| {
            let response = tpm
                .call(
                    command(NO_SESSIONS, GET_CAPABILITY)
                        .u32(HANDLES)
                        .u32(first)
                        .u32(MOST_HANDLES),
                )
                .expect("the TPM lists its handles");
            u32::from_be_bytes(*response[HANDLE_COUNT].first_chunk().expect("a count"))
        };
        let left = loaded(TRANSIENT) + loaded(LOADED_SESSIONS);
        (code, fresh, left)
    }

    #[test]
    #[ignore = "needs swtpm"]
    fn a_sealed_code_comes_back_until_a_pcr_changes() {
        let state = env::temp_dir().join(std::format!("swtpm-{}", process::id()));
        fs::create_dir_all(&state).expect("a state directory");
        let (code, fresh) = boot(&state, &[], None);
        let fresh = fresh.expect("a fresh code is sealed");
        assert_eq!(code, None);
        assert_eq!(boot(&state, &[], Some(&fresh.blob)).0, Some(fresh.code));
        let mut damaged = fresh.blob.clone();
        *damaged.last_mut().expect("bytes") ^= 1;
        assert_eq!(boot(&state, &[], Some(&damaged)).0, None);
        assert_eq!(
            boot(&state, &[SECURE_BOOT_POLICY], Some(&fresh.blob)).0,
            None
        );
        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    #[ignore = "needs swtpm"]
    fn seals_again_with_a_slot_taken() {
        let state = env::temp_dir().join(std::format!("swtpm-slot-{}", process::id()));
        fs::create_dir_all(&state).expect("a state directory");
        let (_, fresh, left) = boot_with_slots_taken(&state, &[], None, 1);
        let fresh = fresh.expect("a fresh code is sealed");
        assert_eq!(left, 1);
        let (code, again, left) = boot_with_slots_taken(&state, &[], Some(&fresh.blob), 1);
        assert_eq!(code, Some(fresh.code));
        assert!(again.is_some());
        assert_eq!(left, 1);
        let (code, again, left) =
            boot_with_slots_taken(&state, &[BOOT_MANAGER], Some(&fresh.blob), 1);
        assert_eq!(code, None);
        assert!(again.is_some());
        assert_eq!(left, 1);
        let _ = fs::remove_dir_all(&state);
    }
}

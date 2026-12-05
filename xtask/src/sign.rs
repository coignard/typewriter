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

use std::env;
use std::fmt::Write;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cargo_metadata::{Message, MetadataCommand};
use sha2::{Digest, Sha256};

use crate::Failure;

const PACKAGE: &str = "typewriter";
const TARGET: &str = "x86_64-unknown-uefi";
const SIGNED: &str = "BOOTX64.EFI";
const KEYS: &str = ".config/typewriter/keys";
const FILES: [&str; 8] = [
    "PK.der",
    "KEK.der",
    "db.der",
    "PK.auth",
    "KEK.auth",
    "db.auth",
    KEY,
    CERTIFICATE,
];
const KEY: &str = "db.key";
const CERTIFICATE: &str = "db.crt";
const STANDARD_LIBRARY: &str = "lib/rustlib/src/rust";
const COMMIT: &str = "commit-hash: ";
const ESCAPE_DIGITS: usize = 4;

pub(crate) fn sign() -> Result<(), Failure> {
    let home = PathBuf::from(env::var_os("HOME").ok_or("HOME is not set")?);
    let keys = keys(&home)?;
    let unsigned = build(&keys, &home)?;
    let signed = MetadataCommand::new()
        .current_dir(workspace()?)
        .no_deps()
        .exec()?
        .target_directory
        .join(SIGNED)
        .into_std_path_buf();
    if signed.exists() {
        fs::remove_file(&signed)?;
    }
    sign_image(&keys, &unsigned, &signed)?;
    for image in [&unsigned, &signed] {
        println!("{}  {}", sha256(image)?, image.display());
    }
    println!(
        "Copy {} to a FAT32 stick as EFI/BOOT/BOOTX64.EFI.",
        signed.display()
    );
    Ok(())
}

fn keys(home: &Path) -> Result<PathBuf, Failure> {
    let keys = env::var_os("TYPEWRITER_KEYS").map_or_else(|| home.join(KEYS), PathBuf::from);
    for file in FILES.map(|file| keys.join(file)) {
        if !file.is_file() {
            return Err(format!("missing {}", file.display()).into());
        }
    }
    Ok(fs::canonicalize(keys)?)
}

fn build(keys: &Path, home: &Path) -> Result<PathBuf, Failure> {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let workspace = workspace()?;
    let sysroot = output(
        Command::new(&rustc)
            .current_dir(workspace)
            .args(["--print", "sysroot"]),
    )?;
    let version = output(Command::new(&rustc).current_dir(workspace).arg("-vV"))?;
    let commit = version
        .lines()
        .find_map(|line| line.strip_prefix(COMMIT))
        .ok_or("rustc does not tell its commit")?;
    let remaps = [
        format!("--remap-path-prefix={}=~", text(home)?),
        format!(
            "--remap-path-prefix={}/{STANDARD_LIBRARY}=/rustc/{commit}",
            sysroot.trim()
        ),
    ];
    let remaps: Vec<String> = remaps.iter().map(|remap| quoted(remap)).collect();
    let rustflags = format!("target.{TARGET}.rustflags=[{}]", remaps.join(", "));
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut build = Command::new(cargo)
        .current_dir(workspace)
        .env("TYPEWRITER_KEYS", keys)
        .args(["build", "--release", "--locked", "--package", PACKAGE])
        .args(["--target", TARGET, "--config", &rustflags])
        .arg("--message-format=json-render-diagnostics")
        .stdout(Stdio::piped())
        .spawn()?;
    let output = build
        .stdout
        .take()
        .ok_or("cargo should report what it builds")?;
    let mut image = None;
    for message in Message::parse_stream(BufReader::new(output)) {
        if let Message::CompilerArtifact(artifact) = message?
            && artifact.target.name == PACKAGE
        {
            image = artifact.executable.or(image);
        }
    }
    if !build.wait()?.success() {
        return Err("the release build failed".into());
    }
    let image = image.ok_or("cargo did not report the typewriter image")?;
    Ok(image.into_std_path_buf())
}

fn sign_image(keys: &Path, unsigned: &Path, signed: &Path) -> Result<(), Failure> {
    let (key, certificate) = (keys.join(KEY), keys.join(CERTIFICATE));
    if installed("sbsign") {
        run(
            Command::new("sbsign")
                .arg("--key")
                .arg(&key)
                .arg("--cert")
                .arg(&certificate)
                .arg("--output")
                .arg(signed)
                .arg(unsigned),
            "sbsign could not sign the image",
        )?;
        run(
            Command::new("sbverify")
                .arg("--cert")
                .arg(&certificate)
                .arg(signed),
            "sbverify does not accept the signed image",
        )
    } else if installed("osslsigncode") {
        run(
            Command::new("osslsigncode")
                .args(["sign", "-h", "sha256", "-certs"])
                .arg(&certificate)
                .arg("-key")
                .arg(&key)
                .arg("-in")
                .arg(unsigned)
                .arg("-out")
                .arg(signed),
            "osslsigncode could not sign the image",
        )?;
        run(
            Command::new("osslsigncode")
                .args(["verify", "-CAfile"])
                .arg(&certificate)
                .arg("-in")
                .arg(signed),
            "osslsigncode does not accept the signed image",
        )
    } else {
        Err("neither sbsign (sbsigntools) nor osslsigncode is installed".into())
    }
}

fn installed(program: &str) -> bool {
    env::var_os("PATH").is_some_and(|path| {
        env::split_paths(&path).any(|directory| directory.join(program).is_file())
    })
}

fn sha256(path: &Path) -> Result<String, Failure> {
    let digest = Sha256::digest(fs::read(path)?);
    Ok(digest.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    }))
}

fn quoted(text: &str) -> String {
    let mut quoted = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(c);
            }
            c if c.is_control() => {
                let _ = write!(quoted, "\\u{:0ESCAPE_DIGITS$X}", u32::from(c));
            }
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

fn text(path: &Path) -> Result<&str, Failure> {
    path.to_str()
        .ok_or_else(|| format!("{} is not UTF-8", path.display()).into())
}

fn output(command: &mut Command) -> Result<String, Failure> {
    let output = command.stderr(Stdio::inherit()).output()?;
    if !output.status.success() {
        return Err(format!("{command:?} failed").into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn workspace() -> Result<&'static Path, Failure> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "xtask should live inside the workspace".into())
}

fn run(command: &mut Command, failure: &str) -> Result<(), Failure> {
    if command.status()?.success() {
        Ok(())
    } else {
        Err(failure.into())
    }
}

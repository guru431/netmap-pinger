//! Record the inputs used by the Linux installer, including embedded web assets.
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
    process::Command,
};

fn browser(out: &Path) -> io::Result<()> {
    // The core is also a native dependency, so Cargo has already fetched all
    // its locked dependencies. Use a private target directory to avoid taking
    // the outer build's lock, including when cross-compiling the server.
    let status = Command::new(env::var_os("CARGO").unwrap())
        .args([
            "rustc",
            "--locked",
            "--offline",
            "--package",
            "netmap-core",
            "--lib",
            "--crate-type",
            "cdylib",
            "--profile",
            "browser",
            "--target",
            "wasm32-unknown-unknown",
            "--target-dir",
        ])
        .arg(out)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .status()?;
    if !status.success() {
        return Err(io::Error::other(
            "Browser build failed. Install the Rust target with rustup target add wasm32-unknown-unknown",
        ));
    }
    Ok(())
}

fn record(file: &Path, manifest: &mut fs::File) -> io::Result<()> {
    let kind = file.symlink_metadata()?.file_type();
    if kind.is_dir() {
        for entry in file.read_dir()? {
            record(&entry?.path(), manifest)?;
        }
        return Ok(());
    }
    if !kind.is_file() {
        return Err(io::Error::other("Expected a regular build input"));
    }
    // Git's existing 40-character object IDs. Used for matching source trees, not signing releases.
    let bytes = fs::read(file)?;
    let mut hash = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    hash.update(format!("blob {}\0", bytes.len()).as_bytes());
    hash.update(&bytes);
    for byte in hash.finish().as_ref() {
        write!(manifest, "{byte:02x}")?;
    }
    write!(
        manifest,
        " {}\0",
        file.display().to_string().replace('\\', "/")
    )
}

fn main() -> io::Result<()> {
    let out = env::var_os("OUT_DIR").unwrap();
    let out = Path::new(&out);
    browser(out)?;
    let mut manifest = fs::File::create(out.join("inputs"))?;
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "src",
        "netmap/static",
    ] {
        println!("cargo:rerun-if-changed={path}");
        record(Path::new(path), &mut manifest)?;
    }
    Ok(())
}

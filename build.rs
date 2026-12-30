//! Record the inputs used by the Linux installer, including embedded web assets.
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
};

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
    let mut manifest =
        fs::File::create(Path::new(&env::var_os("OUT_DIR").unwrap()).join("inputs"))?;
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

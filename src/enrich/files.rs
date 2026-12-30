use crate::{model::CHANNELS, store::private_file};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

pub(super) fn text(path: &Path) -> Result<String> {
    let mut value = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    if value.starts_with('\u{feff}') {
        value.remove(0);
    }
    Ok(value)
}

fn document(path: &Path, json_only: bool) -> Result<serde_yaml_ng::Value> {
    let input = text(path)?;
    let value = if json_only
        || path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        serde_json::from_str(&input).with_context(|| path.display().to_string())?
    } else {
        let mut yaml: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&input).with_context(|| path.display().to_string())?;
        yaml.apply_merge()?;
        yaml
    };
    ensure!(value.is_mapping(), "{}: expected an object", path.display());
    Ok(value)
}

pub(super) fn mapping(path: &Path, json_only: bool) -> Result<Value> {
    Ok(serde_json::to_value(document(path, json_only)?)?)
}

pub(super) fn groups(path: Option<&Path>) -> Result<Vec<(String, String)>> {
    let Some(path) = path else {
        return Ok([
            ("Sites", "sites-vpn"),
            ("VPN-OVPN", "openvpn"),
            ("VPN-WG-My", "wg-my"),
            ("VPN-WG-Work", "wg-work"),
            ("LAN", "lan"),
            ("WAN", "wan"),
            ("Internet", "internet"),
        ]
        .map(|(group, channel)| (group.to_owned(), channel.to_owned()))
        .into());
    };
    // Validate raw YAML keys before JSON can coerce them into strings. The first
    // group for a channel supplies its evidence in the report, so keep input order.
    let doc = document(path, false)?;
    let mut groups = vec![];
    for (group, channel) in doc.as_mapping().unwrap() {
        let Some((group, channel)) = group.as_str().zip(channel.as_str()) else {
            bail!("Invalid SmokePing group or channel");
        };
        ensure!(
            CHANNELS.contains(&channel),
            "Invalid SmokePing group or channel"
        );
        groups.push((group.to_owned(), channel.to_owned()));
    }
    Ok(groups)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn distinct_paths<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
    let mut resolved = Vec::<PathBuf>::new();
    for path in paths {
        let exists = path.try_exists()?;
        let file = if exists {
            path.canonicalize()?
        } else if parent(path).try_exists()? {
            parent(path)
                .canonicalize()?
                .join(path.file_name().context("Missing file name")?)
        } else {
            // A dry run may name planned destinations in a directory not yet created.
            std::path::absolute(path)?
        };
        for other in &resolved {
            #[cfg(windows)]
            let equal =
                file.to_string_lossy().to_lowercase() == other.to_string_lossy().to_lowercase();
            #[cfg(not(windows))]
            let equal = file == *other;
            ensure!(
                !equal
                    && !(exists && other.try_exists()? && same_file::is_same_file(&file, other)?),
                "Inputs, output and report must use separate files"
            );
        }
        resolved.push(file);
    }
    Ok(())
}

struct Artifact<'a> {
    path: &'a Path,
    scratch: TempDir,
    previous: Option<PathBuf>,
}

impl<'a> Artifact<'a> {
    fn prepare((path, text): (&'a Path, &str)) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let scratch = builder.prefix(".netmap-").tempdir_in(parent(path))?;
        let mut temporary = private_file(&scratch.path().join("new"))?;
        temporary.write_all(text.as_bytes())?;
        temporary.sync_all()?;
        let previous = if path.try_exists()? {
            let metadata = path.metadata()?;
            ensure!(
                metadata.is_file(),
                "{} is not a regular file",
                path.display()
            );
            #[cfg(windows)]
            ensure!(
                !metadata.permissions().readonly(),
                "Read-only output: {}",
                path.display()
            );
            let old = scratch.path().join("old");
            fs::copy(path, &old)?;
            temporary.set_permissions(metadata.permissions())?;
            Some(old)
        } else {
            None
        };
        Ok(Self {
            path,
            scratch,
            previous,
        })
    }

    fn install(&self) -> Result<()> {
        let staged = self.scratch.path().join("new");
        if self.previous.is_some() {
            fs::rename(staged, self.path)?;
        } else {
            fs::hard_link(staged, self.path)?;
        }
        Ok(())
    }

    fn rollback(self) -> Result<()> {
        if let Some(old) = self.previous {
            if let Err(err) = fs::rename(&old, self.path) {
                let _ = self.scratch.keep();
                bail!(
                    "Could not restore {}: {err}. Previous result: {}",
                    self.path.display(),
                    old.display()
                );
            }
        } else {
            fs::remove_file(self.path)?;
        }
        Ok(())
    }
}

pub(super) fn publish_pair(output: (&Path, &str), report: (&Path, &str)) -> Result<()> {
    let first = Artifact::prepare(output)?;
    let second = Artifact::prepare(report)?;
    first.install()?;
    if let Err(err) = second.install() {
        first.rollback()?;
        return Err(err);
    }
    Ok(())
}

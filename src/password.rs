//! Credential formats shared with netmap.accounts and the Apache migration tool.
use crate::api::fail;
use anyhow::{Result, ensure};
use regex::Regex;
use ring::{digest, pbkdf2};
use std::{
    env,
    fmt::Write,
    fs,
    io::Write as _,
    num::NonZeroU32,
    ops::Range,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex};

const ROUNDS: u32 = 600_000;
pub const INVALID: &str = "Пароль должен занимать до 72 байт и не содержать переносов строк";
pub const SAME: &str = "Введите другой пароль длиной не менее 12 символов";
static BCRYPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\$2[aby]\$(?:0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$").unwrap()
});

pub fn valid(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

pub fn check(password: &str, new: bool) -> Result<()> {
    ensure!(
        (1..=72).contains(&password.len()) && !password.contains(['\0', '\n', '\r']),
        fail(400, INVALID)
    );
    ensure!(
        !new || password.chars().count() >= 12,
        fail(400, "Введите пароль длиной не менее 12 символов")
    );
    Ok(())
}

fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

pub fn token_digest(token: &str) -> String {
    hex(digest::digest(&digest::SHA256, token.as_bytes()).as_ref())
}

pub fn hash(password: &str) -> Result<String> {
    let mut record = [0u8; 48];
    let (salt, derived) = record.split_at_mut(16);
    getrandom::fill(salt).map_err(|e| anyhow::anyhow!("{e}"))?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ROUNDS).unwrap(),
        salt,
        password.as_bytes(),
        derived,
    );
    Ok(format!("{ROUNDS}${}", hex(&record)))
}

pub fn verify(password: &str, stored: Option<&str>) -> bool {
    let mut record = [0u8; 48];
    let mut rounds = ROUNDS;
    if let Some(stored) = stored {
        if stored.starts_with("$2") {
            return BCRYPT.is_match(stored) && bcrypt::verify(password, stored).unwrap_or(false);
        }
        let Some((count, payload)) = stored.split_once('$') else {
            return false;
        };
        if count.starts_with('0')
            || !count.bytes().all(|b| b.is_ascii_digit())
            || payload.len() != 96
            || !payload
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return false;
        }
        let Ok(value @ 1..=ROUNDS) = count.parse() else {
            return false;
        };
        rounds = value;
        for (i, dst) in record.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&payload[i * 2..i * 2 + 2], 16).unwrap();
        }
    }
    // Unknown and disabled accounts still do a full password check.
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(rounds).unwrap(),
        &record[..16],
        password.as_bytes(),
        &record[16..],
    )
    .is_ok()
        && stored.is_some()
}

fn bcrypt_entry(contents: &str, username: &str) -> Result<Option<Range<usize>>> {
    let text = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    let mut offset = contents.len() - text.len();
    let mut entry = None;
    for line in text.split_inclusive('\n') {
        if let Some((name, hash)) = line.trim_end_matches(['\n', '\r']).split_once(':')
            && name == username
        {
            ensure!(entry.is_none(), "Повторная запись пользователя в htpasswd");
            let start = offset + name.len() + 1;
            entry = Some(start..start + hash.len());
        }
        offset += line.len();
    }
    Ok(entry.filter(|range| BCRYPT.is_match(&contents[range.clone()])))
}

pub fn import(path: &Path, username: &str) -> Result<String> {
    let contents = fs::read_to_string(path)?;
    let range = bcrypt_entry(&contents, username)?.ok_or_else(|| {
        anyhow::anyhow!(
            "В файле htpasswd должна быть ровно одна запись bcrypt для указанного пользователя"
        )
    })?;
    Ok(contents[range].into())
}

/// Apache Basic Auth. Bcrypt entries are handled locally. For older formats the
/// system htpasswd utility receives each password through stdin.
pub struct Legacy {
    path: PathBuf,
    tool: Option<PathBuf>,
    lock: Arc<Mutex<()>>,
}

impl Legacy {
    pub fn from_env() -> Option<Self> {
        let path = env::var_os("NETMAP_PASSWORD_FILE").filter(|p| !p.is_empty())?;
        let tool = env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(format!("htpasswd{}", env::consts::EXE_SUFFIX)))
            .find(|cmd| cmd.is_file());
        Some(Self {
            path: path.into(),
            tool,
            lock: Arc::default(),
        })
    }

    async fn run(&self, args: &[&str], path: &Path, password: &str) -> Result<bool> {
        let tool = self
            .tool
            .as_ref()
            .ok_or_else(|| fail(503, "Для смены пароля на сервере требуется htpasswd"))?;
        let mut child = Command::new(tool)
            .args(args)
            .arg(path)
            .arg("admin")
            .env_clear()
            .env("LC_ALL", "C")
            .env("TMPDIR", path.parent().unwrap_or(Path::new(".")))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let status = tokio::time::timeout(Duration::from_secs(3), async {
            let mut input = child.stdin.take().unwrap();
            input.write_all(password.as_bytes()).await?;
            input.write_all(b"\n").await?;
            drop(input);
            child.wait().await
        })
        .await??;
        ensure!(
            status.success() || status.code() == Some(3),
            "htpasswd failed"
        );
        Ok(status.success())
    }

    pub async fn change(&self, current: &str, replacement: &str) -> Result<bool> {
        let guard = self
            .lock
            .clone()
            .try_lock_owned()
            .map_err(|_| fail(429, "Повторите попытку позже"))?;
        let before =
            fs::read(&self.path).map_err(|_| fail(503, "Не удалось прочитать файл htpasswd"))?;
        if let Ok(text) = std::str::from_utf8(&before)
            && let Some(range) = bcrypt_entry(text, "admin")?
        {
            let (path, current, replacement) = (
                self.path.clone(),
                current.to_owned(),
                replacement.to_owned(),
            );
            return tokio::task::spawn_blocking(move || {
                // A disconnected request must retain the lock until verification
                // and replacement have both finished.
                let _guard = guard;
                let hash = std::str::from_utf8(&before[range.clone()])?;
                if !verify(&current, Some(hash)) {
                    return Ok(false);
                }
                let encoded = bcrypt::hash_with_result(replacement, 10)?
                    .format_for_version(bcrypt::Version::TwoY);
                let mut staged = stage(&path)?;
                staged.write_all(&before[..range.start])?;
                staged.write_all(encoded.as_bytes())?;
                staged.write_all(&before[range.end..])?;
                publish(&path, staged, &before)?;
                Ok(true)
            })
            .await?;
        }
        if !self.run(&["-vi"], &self.path, current).await? {
            return Ok(false);
        }
        let mut staged = stage(&self.path)?;
        staged.write_all(&before)?;
        ensure!(
            self.run(&["-iB", "-C", "10"], staged.path(), replacement)
                .await?,
            "htpasswd failed"
        );
        publish(&self.path, staged, &before)?;
        Ok(true)
    }
}

fn stage(path: &Path) -> Result<tempfile::NamedTempFile> {
    Ok(tempfile::Builder::new()
        .prefix(".htpasswd-")
        .tempfile_in(path.parent().unwrap_or(Path::new(".")))?)
}

fn publish(path: &Path, staged: tempfile::NamedTempFile, before: &[u8]) -> Result<()> {
    // htpasswd can atomically replace its input. Reopen the current inode.
    let updated = fs::OpenOptions::new().write(true).open(staged.path())?;
    #[cfg(unix)]
    {
        // The setgid directory supplies Apache's group. The service owns the file.
        use std::os::unix::fs::PermissionsExt;
        updated.set_permissions(fs::Permissions::from_mode(0o640))?;
    }
    updated.sync_all()?;
    drop(updated);
    ensure!(
        fs::read(path)? == before,
        fail(409, "Файл паролей изменился. Повторите попытку.")
    );
    staged.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{App, Store, api, auth::Auth};
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[test]
    fn python_credentials_and_invalid_records() {
        let encoded = "10$000102030405060708090a0b0c0d0e0feb3bf4596fb1cadf901952987b5cc5c542514894ce6803e616afb74ef9ac8da4";
        assert!(verify("synthetic-user", Some(encoded)));
        assert!(!verify("wrong", Some(encoded)));
        for prefix in ["0", "01", "99999999999", "-5", "600001"] {
            assert!(!verify(
                "synthetic-user",
                Some(&format!("{prefix}{}", &encoded[2..]))
            ));
        }
        assert!(!verify("synthetic-user", Some("1$damaged")));
        assert_eq!(
            token_digest(&"a".repeat(43)),
            "66d34fba71f8f450f7e45598853e53bfc23bbd129027cbb131a2f4ffd7878cd0"
        );
        assert!(check(&"я".repeat(11), true).is_err());
        assert!(check(&"я".repeat(36), true).is_ok());
        assert!(check(&"я".repeat(37), false).is_err());
    }

    #[test]
    fn bootstrap_accepts_one_matching_apache_entry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("synthetic.htpasswd");
        let record = "$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86";
        fs::write(
            &path,
            format!("\u{feff}fixture:{record}\r\nother:unused\r\n"),
        )?;
        assert!(verify("synthetic-user", Some(&import(&path, "fixture")?)));
        assert!(import(&path, "other").is_err());
        fs::write(&path, format!("fixture:{record}\nfixture:{record}"))?;
        assert!(import(&path, "fixture").is_err());
        Ok(())
    }

    #[test]
    fn htpasswd_publication_rejects_an_external_edit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fixture");
        fs::write(&path, "external edit")?;
        let mut file = stage(&path)?;
        file.write_all(b"new local version")?;
        assert!(publish(&path, file, b"old version").is_err());
        assert_eq!(fs::read_to_string(&path)?, "external edit");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "full Apache bcrypt hash"]
    async fn apache_bcrypt_replacement_is_atomic_and_preserves_neighbors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fixture");
        let store = Legacy {
            path: path.clone(),
            tool: None,
            lock: Arc::default(),
        };
        let hash = "$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86";
        let original = format!("# test\r\nadmin:{hash}\r\nother:unused\r\n");
        fs::write(&path, &original)?;
        #[cfg(unix)]
        let owner = fs::metadata(&path)?;
        let guard = store.lock.lock().await;
        assert!(
            store
                .change("synthetic-user", "new-fixture-password")
                .await
                .is_err()
        );
        drop(guard);
        assert!(!store.change("incorrect", "new-fixture-password").await?);
        assert_eq!(fs::read_to_string(&path)?, original);
        assert!(
            store
                .change("synthetic-user", "new-fixture-password")
                .await?
        );
        let replacement = import(&path, "admin")?;
        assert!(replacement.starts_with("$2y$10$"));
        assert!(verify("new-fixture-password", Some(&replacement)));
        assert_eq!(
            fs::read_to_string(&path)?,
            original.replace(hash, &replacement)
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let updated = fs::metadata(&path)?;
            assert_eq!(updated.mode() & 0o777, 0o640);
            assert_eq!((updated.uid(), updated.gid()), (owner.uid(), owner.gid()));
        }
        Ok(())
    }

    #[tokio::test]
    async fn legacy_form_requires_https_origin_and_json_before_running_htpasswd() -> Result<()> {
        let path = Path::new(":memory:");
        let mut app = App::new(Store::open(path)?, path, false, chrono_tz::UTC, None)?;
        let dir = tempfile::tempdir()?;
        let mut auth = Auth::new(false);
        auth.legacy = Some(Legacy {
            path: dir.path().join("synthetic"),
            tool: None,
            lock: Arc::default(),
        });
        app.auth = Arc::new(auth);
        let valid = r#"{"current":"old-fixture-password","replacement":"new-fixture-password"}"#;
        for (proxy, origin, kind, body, expected) in [
            (false, "http://localhost", "application/json", valid, 403),
            (
                true,
                "https://different.invalid",
                "application/json",
                valid,
                403,
            ),
            (true, "https://localhost", "text/plain", valid, 415),
            (true, "https://localhost", "application/json", "{}", 400),
            (true, "https://localhost", "application/json", valid, 503),
        ] {
            app.proxy = proxy;
            let req = Request::post("/api/password")
                .header("host", "localhost")
                .header("x-netmap-request", "1")
                .header("x-forwarded-proto", "https")
                .header("origin", origin)
                .header("content-type", kind)
                .body(Body::from(body))?;
            let res = api::router(app.clone()).oneshot(req).await?;
            assert_eq!(res.status().as_u16(), expected);
        }
        assert!(fs::read_dir(dir.path())?.next().is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn htpasswd_failure_preserves_the_original_file() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fixture");
        let tool = dir.path().join("fixture-htpasswd");
        let store = Legacy {
            path: path.clone(),
            tool: Some(tool.clone()),
            lock: Arc::default(),
        };
        fs::write(&path, "old hash\n")?;
        fs::write(
            &tool,
            r#"#!/bin/sh
read -r password
[ "$LC_ALL" = C ] && [ -z "$HOME" ] || exit 1
if [ "$1" = -vi ]; then
    [ "$password" = old ] || exit 3
    exit 0
fi
[ "$1" = "-iB" ] && [ "$2" = "-C" ] && [ "$3" = 10 ] && [ "$5" = admin ] || exit 1
echo 'replacement' > "$4"
[ "$password" = new ]
"#,
        )?;
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
        assert!(!store.change("wrong", "new").await?);
        assert!(store.change("old", "failed").await.is_err());
        assert_eq!(fs::read_to_string(&path)?, "old hash\n");
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        assert!(store.change("old", "new").await?);
        assert_eq!(fs::read_to_string(&path)?, "replacement\n");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o640);
        Ok(())
    }
}

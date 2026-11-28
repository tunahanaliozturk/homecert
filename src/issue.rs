//! `homecert issue`: check the names, sign a leaf with the CA in a
//! directory, write the certificate chain and a fresh key.

use std::path::{Path, PathBuf};

use time::OffsetDateTime;

use crate::Error;
use crate::ca::LeafDays;
use crate::files::{Access, CaDir, ISSUER_FILE, ISSUER_KEY_FILE, Overwrite, ROOT_FILE, write_file};
use crate::names::SubjectName;

/// Where `issue` writes the certificate chain and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    cert: PathBuf,
    key: PathBuf,
}

impl Output {
    /// Explicit paths, like `--cert-file` and `--key-file`.
    pub fn new(cert: impl AsRef<Path>, key: impl AsRef<Path>) -> Self {
        Self {
            cert: cert.as_ref().to_owned(),
            key: key.as_ref().to_owned(),
        }
    }

    /// mkcert's default names in `dir`: the first name, with `*` written as
    /// `_wildcard` and `:` as `_`, then `+<n>` for the other names, so
    /// `app.test localhost 127.0.0.1` gives `app.test+2.pem` and
    /// `app.test+2-key.pem`.
    pub fn default_in(dir: impl AsRef<Path>, names: &[SubjectName]) -> Self {
        let first = names
            .first()
            .map(|name| name.to_string().replace('*', "_wildcard").replace(':', "_"))
            .unwrap_or_default();
        let stem = match names.len() {
            0 | 1 => first,
            n => format!("{first}+{}", n - 1),
        };
        let dir = dir.as_ref();
        Self {
            cert: dir.join(format!("{stem}.pem")),
            key: dir.join(format!("{stem}-key.pem")),
        }
    }

    /// The certificate chain file.
    #[must_use]
    pub fn cert(&self) -> &Path {
        &self.cert
    }

    /// The key file.
    #[must_use]
    pub fn key(&self) -> &Path {
        &self.key
    }
}

/// Issues a leaf for `names` from the CA in `ca_dir`. Every name and both
/// target paths are checked before anything is signed or written. The key is
/// written owner-only and never over an existing file; the certificate chain
/// replaces an existing file. If the chain cannot be written, the key written
/// for it is removed again, so a rerun does not fail on it.
///
/// # Errors
///
/// [`Error::Refused`] for a name outside the CA's constraints, with nothing
/// written; [`Error::Exists`] if the key file exists; [`Error::Io`] if the
/// certificate path is a directory; [`Error::PathClash`] if the certificate
/// path names the key file or a file of the CA; otherwise the errors of [`CaDir::load`],
/// [`crate::ca::Ca::issue`] and [`write_file`].
pub fn issue(
    ca_dir: &CaDir,
    names: &[SubjectName],
    output: &Output,
    days: LeafDays,
    now: OffsetDateTime,
) -> Result<(), Error> {
    if output.key.exists() {
        return Err(Error::Exists(output.key.clone()));
    }
    if output.cert.is_dir() {
        return Err(Error::io(
            &output.cert,
            std::io::ErrorKind::IsADirectory.into(),
        ));
    }
    check_targets(ca_dir, output)?;
    let leaf = ca_dir.load()?.issue(names, days, now)?;
    write_file(
        &output.key,
        leaf.key_pem().as_bytes(),
        Access::OwnerOnly,
        Overwrite::Refuse,
    )?;
    write_file(
        &output.cert,
        leaf.chain_pem().as_bytes(),
        Access::Public,
        Overwrite::Replace,
    )
    .inspect_err(|_| {
        std::fs::remove_file(&output.key).ok();
    })
}

/// Refuses a certificate path that names the key file or one of the CA's
/// files. The chain replaces what is there, so it would destroy the key it
/// was issued with, or the CA itself. The key path cannot clash with a CA
/// file, because it is never written over an existing file.
fn check_targets(ca_dir: &CaDir, output: &Output) -> Result<(), Error> {
    let cert = target(&output.cert);
    let others = [
        (output.key.clone(), "key file"),
        (ca_dir.path().join(ROOT_FILE), "root certificate of the CA"),
        (
            ca_dir.path().join(ISSUER_FILE),
            "issuer certificate of the CA",
        ),
        (ca_dir.path().join(ISSUER_KEY_FILE), "issuer key of the CA"),
    ];
    match others.into_iter().find(|(path, _)| target(path) == cert) {
        Some((_, other)) => Err(Error::PathClash {
            path: output.cert.clone(),
            other,
        }),
        None => Ok(()),
    }
}

/// A file that may not exist yet, as its directory with `.`, `..` and links
/// resolved, and its name in lower case without trailing dots and spaces.
/// An existing file is first replaced by its canonical path, which resolves
/// links and, on Windows, 8.3 short names. Windows ignores trailing dots and
/// spaces in a file name, and Windows and macOS ignore case by default; on
/// Linux this refuses `A.pem` beside `a.pem`, which costs nothing. Case is
/// folded for ASCII only, and Unicode normalisation (NFC against NFD) is not
/// compared. A directory that does not exist is compared as given; the write
/// into it fails anyway.
fn target(path: &Path) -> (PathBuf, String) {
    let canonical = std::fs::canonicalize(path).ok();
    let path = canonical.as_deref().unwrap_or(path);
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|name| {
            name.to_string_lossy()
                .trim_end_matches(['.', ' '])
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    (
        std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned()),
        name,
    )
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use std::io::Write;

    use super::*;
    use crate::ca::Ca;
    use crate::files::test_support::{TempDir, owner_only};
    use crate::names::Constraints;

    fn names(list: &[&str]) -> Vec<SubjectName> {
        list.iter()
            .map(|n| SubjectName::parse(n).unwrap())
            .collect()
    }

    /// A CA made by the test helper, as M1 asks: no `install` exists yet.
    fn ca_dir(tmp: &TempDir) -> CaDir {
        let ca = Ca::create(Constraints::local(), OffsetDateTime::now_utc()).unwrap();
        CaDir::create(tmp.path().join("ca"), &ca).unwrap()
    }

    #[test]
    fn default_file_names_follow_mkcert() {
        let out = Output::default_in("out", &names(&["app.test", "localhost", "127.0.0.1"]));
        assert_eq!(out.cert(), Path::new("out").join("app.test+2.pem"));
        assert_eq!(out.key(), Path::new("out").join("app.test+2-key.pem"));
        let out = Output::default_in("", &names(&["*.app.test"]));
        assert_eq!(out.cert(), Path::new("_wildcard.app.test.pem"));
        let out = Output::default_in("", &names(&["::1"]));
        assert_eq!(out.key(), Path::new("__1-key.pem"));
    }

    #[test]
    fn issue_writes_the_chain_and_an_owner_only_key() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test", "localhost", "127.0.0.1"]);
        let out = Output::default_in(tmp.path(), &list);
        issue(
            &dir,
            &list,
            &out,
            LeafDays::default(),
            OffsetDateTime::now_utc(),
        )
        .unwrap();

        let chain = std::fs::read_to_string(out.cert()).unwrap();
        assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(chain.ends_with(&std::fs::read_to_string(dir.path().join("issuer.pem")).unwrap()));
        assert!(
            std::fs::read_to_string(out.key())
                .unwrap()
                .contains("BEGIN PRIVATE KEY")
        );
        owner_only(out.key(), 0o600).unwrap();
    }

    #[test]
    fn a_name_outside_the_constraints_is_refused_and_nothing_is_written() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test", "example.com"]);
        let out = Output::default_in(tmp.path(), &list);
        let err = issue(
            &dir,
            &list,
            &out,
            LeafDays::default(),
            OffsetDateTime::now_utc(),
        );
        assert!(
            matches!(&err, Err(Error::Refused(SubjectName::Dns(n))) if n.as_str() == "example.com")
        );
        assert!(!out.cert().exists());
        assert!(!out.key().exists());
    }

    #[test]
    fn an_existing_key_file_is_not_overwritten() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test"]);
        let out = Output::default_in(tmp.path(), &list);
        std::fs::write(out.key(), b"keep me").unwrap();
        let err = issue(
            &dir,
            &list,
            &out,
            LeafDays::default(),
            OffsetDateTime::now_utc(),
        );
        assert!(matches!(err, Err(Error::Exists(_))));
        assert_eq!(std::fs::read(out.key()).unwrap(), b"keep me");
    }

    /// The same file for both would write the key, then replace it with the
    /// chain, and the key would be lost.
    #[test]
    fn the_same_path_for_certificate_and_key_is_refused() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test"]);
        let sub = tmp.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let same = sub.join("app.pem");
        for (cert, key) in [
            (same.clone(), same.clone()),
            (sub.join(".").join("app.pem"), same.clone()),
            (sub.join("..").join("sub").join("app.pem"), same.clone()),
            (sub.join("APP.pem"), same.clone()),
        ] {
            let out = Output::new(&cert, &key);
            let err = issue(
                &dir,
                &list,
                &out,
                LeafDays::default(),
                OffsetDateTime::now_utc(),
            );
            assert!(
                matches!(
                    &err,
                    Err(Error::PathClash {
                        other: "key file",
                        ..
                    })
                ),
                "{cert:?} and {key:?}: {err:?}"
            );
            assert!(!same.exists(), "{cert:?} and {key:?}: a file was written");
        }
        // The control: two names in the same directory are fine.
        let out = Output::new(sub.join("app.pem"), sub.join("app-key.pem"));
        issue(
            &dir,
            &list,
            &out,
            LeafDays::default(),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    }

    /// The chain replaces an existing file, so pointed at the CA directory it
    /// would destroy the issuer key or a CA certificate.
    #[test]
    fn a_certificate_path_onto_a_ca_file_is_refused() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test"]);
        for file in [ROOT_FILE, ISSUER_FILE, ISSUER_KEY_FILE] {
            let before = std::fs::read(dir.path().join(file)).unwrap();
            let out = Output::new(dir.path().join(file), tmp.path().join("app-key.pem"));
            let err = issue(
                &dir,
                &list,
                &out,
                LeafDays::default(),
                OffsetDateTime::now_utc(),
            );
            assert!(
                matches!(&err, Err(Error::PathClash { .. })),
                "{file}: {err:?}"
            );
            assert_eq!(std::fs::read(dir.path().join(file)).unwrap(), before);
            assert!(!tmp.path().join("app-key.pem").exists());
        }
        dir.load().unwrap();
    }

    /// Windows opens `issuer-key.pem.` and `issuer-key.pem ` as
    /// `issuer-key.pem` itself, so each would replace the key. Elsewhere they
    /// are other files, and refusing them costs nothing.
    #[test]
    fn trailing_dots_and_spaces_on_a_ca_file_are_refused() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test"]);
        let key_file = dir.path().join(ISSUER_KEY_FILE);
        let before = std::fs::read(&key_file).unwrap();
        let aliases = [
            dir.path().join(format!("{ISSUER_KEY_FILE}.")),
            dir.path().join(format!("{ISSUER_KEY_FILE} ")),
            dir.path().join(format!("{ISSUER_KEY_FILE}. .")),
        ];
        for cert in aliases {
            let out = Output::new(&cert, tmp.path().join("app-key.pem"));
            let err = issue(
                &dir,
                &list,
                &out,
                LeafDays::default(),
                OffsetDateTime::now_utc(),
            );
            assert!(
                matches!(
                    &err,
                    Err(Error::PathClash {
                        other: "issuer key of the CA",
                        ..
                    })
                ),
                "{cert:?}: {err:?}"
            );
            assert_eq!(std::fs::read(&key_file).unwrap(), before, "{cert:?}");
            assert!(!tmp.path().join("app-key.pem").exists(), "{cert:?}");
        }
        dir.load().unwrap();
    }

    /// An existing file and its 8.3 short name are one target. homecert's
    /// own files are made by a hard link, which gets no short name, so the
    /// file here is written plainly.
    #[cfg(windows)]
    #[test]
    fn an_existing_file_and_its_short_name_are_one_target() {
        let tmp = TempDir::new();
        let long = tmp.path().join("issuer-key-copy.pem");
        std::fs::write(&long, b"x").unwrap();
        let Some(short) = short_name(&long) else {
            writeln!(
                std::io::stderr(),
                "skipped: the volume made no 8.3 short name for {long:?}"
            )
            .unwrap();
            return;
        };
        assert_eq!(target(&short), target(&long), "{short:?} and {long:?}");
    }

    /// The 8.3 short name of an existing file, from `cmd`, or `None` when
    /// the volume makes none.
    #[cfg(windows)]
    fn short_name(path: &Path) -> Option<PathBuf> {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/d /c for %I in (\"{}\") do @echo %~sI",
                path.display()
            ))
            .output()
            .unwrap();
        let short = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        (short.file_name() != path.file_name() && short.exists()).then_some(short)
    }

    #[test]
    fn a_failed_certificate_write_leaves_no_key_behind() {
        let tmp = TempDir::new();
        let dir = ca_dir(&tmp);
        let list = names(&["app.test"]);
        let key = tmp.path().join("app.test-key.pem");
        let out = Output::new(tmp.path().join("missing").join("app.test.pem"), &key);
        let issue_once = || {
            issue(
                &dir,
                &list,
                &out,
                LeafDays::default(),
                OffsetDateTime::now_utc(),
            )
        };
        assert!(matches!(issue_once(), Err(Error::Io { .. })));
        assert!(!key.exists(), "the key was left behind");
        // A rerun fails the same way, not with `Exists`.
        assert!(matches!(issue_once(), Err(Error::Io { .. })));

        // A directory as the certificate path is caught before signing.
        let out = Output::new(tmp.path(), &key);
        let err = issue(
            &dir,
            &list,
            &out,
            LeafDays::default(),
            OffsetDateTime::now_utc(),
        );
        assert!(
            matches!(&err, Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::IsADirectory),
            "{err:?}"
        );
        assert!(!key.exists());
    }
}

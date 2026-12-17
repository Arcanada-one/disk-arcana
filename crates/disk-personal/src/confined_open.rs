//! Linux confined relative open: prefers `openat2` with
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`, and falls back
//! ONLY on `ENOSYS` (e.g. systemd `RestrictSUIDSGID=yes` or Docker seccomp) to
//! a strict per-component `openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` walk
//! with `fstat` device confinement checks.
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use std::fs::File;

const CONFINED_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const CONFINED_RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Open `path` strictly beneath `dir` without following symlinks or crossing
/// mount boundaries. Falls back to per-component `openat` traversal ONLY when
/// `openat2` returns `ENOSYS`.
pub(crate) fn openat_confined(
    dir: &File,
    path: &str,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    let effective_flags = flags | CONFINED_FLAGS;
    match rustix::fs::openat2(dir, path, effective_flags, mode, CONFINED_RESOLVE) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOSYS) => openat_confined_fallback(dir, path, flags, mode),
        Err(err) => Err(err),
    }
}

/// Strict per-component `openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` walk
/// preserving `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `RESOLVE_NO_XDEV`
/// semantics when `openat2` is unavailable (`ENOSYS`).
pub(crate) fn openat_confined_fallback(
    dir: &File,
    path: &str,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    if path.is_empty() {
        return Err(Errno::NOENT);
    }
    if path.as_bytes().contains(&0) {
        return Err(Errno::INVAL);
    }
    if path.starts_with('/') {
        return Err(Errno::XDEV);
    }

    let root_dev = rustix::fs::fstat(dir)?.st_dev;
    let effective_flags = flags | CONFINED_FLAGS;

    if path == "." {
        if flags.intersects(OFlags::CREATE | OFlags::EXCL | OFlags::TRUNC) {
            return Err(Errno::INVAL);
        }
        let fd = rustix::fs::openat(dir, ".", effective_flags, Mode::empty())?;
        if rustix::fs::fstat(&fd)?.st_dev != root_dev {
            return Err(Errno::XDEV);
        }
        return Ok(fd);
    }

    let mut components = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" => return Err(Errno::INVAL),
            ".." => return Err(Errno::XDEV),
            "." => continue,
            other => components.push(other),
        }
    }

    if components.is_empty() {
        if flags.intersects(OFlags::CREATE | OFlags::EXCL | OFlags::TRUNC) {
            return Err(Errno::INVAL);
        }
        let fd = rustix::fs::openat(dir, ".", effective_flags, Mode::empty())?;
        if rustix::fs::fstat(&fd)?.st_dev != root_dev {
            return Err(Errno::XDEV);
        }
        return Ok(fd);
    }

    let (last, parents) = components.split_last().ok_or(Errno::NOENT)?;
    let mut current: Option<OwnedFd> = None;
    let step_flags = OFlags::RDONLY | OFlags::DIRECTORY | CONFINED_FLAGS;

    for comp in parents {
        let next = match &current {
            Some(fd) => rustix::fs::openat(fd.as_fd(), *comp, step_flags, Mode::empty())?,
            None => rustix::fs::openat(dir, *comp, step_flags, Mode::empty())?,
        };
        if rustix::fs::fstat(&next)?.st_dev != root_dev {
            return Err(Errno::XDEV);
        }
        current = Some(next);
    }

    let fd = match &current {
        Some(parent) => rustix::fs::openat(parent.as_fd(), *last, effective_flags, mode)?,
        None => rustix::fs::openat(dir, *last, effective_flags, mode)?,
    };
    if rustix::fs::fstat(&fd)?.st_dev != root_dev {
        return Err(Errno::XDEV);
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn open_dir(path: &std::path::Path) -> File {
        File::from(
            rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn fallback_opens_creates_traverses_and_reopens_dot() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("sub")).unwrap();
        let dir = open_dir(tmp.path());

        let created = openat_confined_fallback(
            &dir,
            "sub/item.txt",
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        )
        .unwrap();
        let mut file = File::from(created);
        file.write_all(b"confined").unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);

        let reopened =
            openat_confined_fallback(&dir, "sub/item.txt", OFlags::RDONLY, Mode::empty()).unwrap();
        let mut buf = String::new();
        File::from(reopened).read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "confined");

        let dot =
            openat_confined_fallback(&dir, ".", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
                .unwrap();
        assert!(File::from(dot).metadata().unwrap().is_dir());
    }

    #[test]
    fn fallback_refuses_symlinks_and_path_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"nope").unwrap();
        std::fs::write(tmp.path().join("real"), b"ok").unwrap();
        symlink(tmp.path().join("real"), tmp.path().join("leaf_link")).unwrap();
        symlink(outside.path(), tmp.path().join("dir_link")).unwrap();

        let dir = open_dir(tmp.path());

        assert_eq!(
            openat_confined_fallback(&dir, "leaf_link", OFlags::RDONLY, Mode::empty()).unwrap_err(),
            Errno::LOOP
        );
        assert!(matches!(
            openat_confined_fallback(&dir, "dir_link/secret", OFlags::RDONLY, Mode::empty())
                .unwrap_err(),
            Errno::LOOP | Errno::NOTDIR
        ));
        assert_eq!(
            openat_confined_fallback(&dir, "/etc/passwd", OFlags::RDONLY, Mode::empty())
                .unwrap_err(),
            Errno::XDEV
        );
        assert_eq!(
            openat_confined_fallback(&dir, "../outside", OFlags::RDONLY, Mode::empty())
                .unwrap_err(),
            Errno::XDEV
        );
        assert_eq!(
            openat_confined_fallback(&dir, "sub/../real", OFlags::RDONLY, Mode::empty())
                .unwrap_err(),
            Errno::XDEV
        );
        assert_eq!(
            openat_confined_fallback(&dir, "", OFlags::RDONLY, Mode::empty()).unwrap_err(),
            Errno::NOENT
        );
    }

    #[test]
    fn auto_openat_confined_matches_fallback_refusals() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("real"), b"ok").unwrap();
        symlink(tmp.path().join("real"), tmp.path().join("leaf_link")).unwrap();
        let dir = open_dir(tmp.path());

        assert!(openat_confined(&dir, "real", OFlags::RDONLY, Mode::empty()).is_ok());
        assert_eq!(
            openat_confined(&dir, "leaf_link", OFlags::RDONLY, Mode::empty()).unwrap_err(),
            Errno::LOOP
        );
        assert_eq!(
            openat_confined(&dir, "../escape", OFlags::RDONLY, Mode::empty()).unwrap_err(),
            Errno::XDEV
        );
        assert_eq!(
            openat_confined(&dir, "/etc/passwd", OFlags::RDONLY, Mode::empty()).unwrap_err(),
            Errno::XDEV
        );
    }
}

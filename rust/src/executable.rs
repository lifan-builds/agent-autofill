// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 lifan-builds. Agent Autofill; Section 7 attribution terms in ATTRIBUTION.md.

use std::env;
use std::ffi::{CString, OsStr};
use std::fs::Metadata;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::OnceLock;

pub(crate) static RUNNING: OnceLock<Executable> = OnceLock::new();
const REEXECED: &str = "AGENT_AUTOFILL_REEXECED";

pub(crate) struct Executable {
    path: PathBuf,
    dev: u64,
    pub ino: u64,
}

impl Executable {
    pub fn snapshot(path: PathBuf) -> std::io::Result<Self> {
        let boot = path.metadata()?;
        Ok(Self {
            path,
            dev: boot.dev(),
            ino: boot.ino(),
        })
    }

    pub fn replacement(&self) -> Option<Metadata> {
        let disk = self.path.metadata().ok()?;
        ((disk.dev(), disk.ino()) != (self.dev, self.ino)).then_some(disk)
    }

    fn safe_to_exec(&self, disk: &Metadata, uid: u32) -> bool {
        let Some(parent) = self.path.parent() else {
            return false;
        };
        parent.symlink_metadata().is_ok_and(|dir| {
            dir.is_dir() && (dir.uid() == uid || dir.uid() == 0) && dir.mode() & 0o022 == 0
        }) && self.path.symlink_metadata().is_ok_and(|file| {
            file.is_file()
                && file.uid() == uid
                && file.mode() & 0o022 == 0
                && (file.dev(), file.ino()) == (disk.dev(), disk.ino())
        })
    }

    // Returns only when the host must restart us. Never run a shell on ENOEXEC.
    pub fn reexec(&self, disk: &Metadata) {
        if env::var_os(REEXECED).as_deref() == Some(OsStr::new("1")) {
            return;
        }

        let path = CString::new(self.path.as_os_str().as_bytes()).unwrap();
        let args: Vec<_> = env::args_os()
            .map(|arg| CString::new(arg.as_bytes()).unwrap())
            .collect();
        let mut vars: Vec<_> = env::vars_os()
            .filter(|(name, _)| name != REEXECED)
            .map(|(mut name, value)| {
                name.push("=");
                name.push(value);
                CString::new(name.as_bytes()).unwrap()
            })
            .collect();
        vars.push(CString::new(format!("{REEXECED}=1")).unwrap());
        let pointers = |strings: &[CString]| {
            strings
                .iter()
                .map(|s| s.as_ptr())
                .chain([std::ptr::null()])
                .collect::<Vec<_>>()
        };
        let argv = pointers(&args);
        let envp = pointers(&vars);
        // Check the actual directory entry after closing connections and preparing argv.
        if !self.safe_to_exec(disk, unsafe { libc::getuid() }) {
            return;
        }
        // SAFETY: Unix paths, argv and environ cannot contain interior NULs.
        // Both null-terminated arrays and their strings live through execve.
        unsafe {
            libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn only_a_user_controlled_regular_file_can_replace_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server");
        fs::copy(env::current_exe().unwrap(), &path).unwrap();
        let mut exe = Executable::snapshot(path.clone()).unwrap();
        assert!(exe.replacement().is_none());
        exe.dev ^= 1;
        let disk = exe.replacement().unwrap();
        assert!(exe.safe_to_exec(&disk, disk.uid()));
        assert!(!exe.safe_to_exec(&disk, disk.uid() ^ 1));
        fs::rename(&path, dir.path().join("old")).unwrap();
        fs::copy(env::current_exe().unwrap(), &path).unwrap();
        assert!(!exe.safe_to_exec(&disk, disk.uid()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!exe.safe_to_exec(&exe.replacement().unwrap(), disk.uid()));
        fs::remove_file(&path).unwrap();
        symlink(env::current_exe().unwrap(), &path).unwrap();
        assert!(!exe.safe_to_exec(&exe.replacement().unwrap(), disk.uid()));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!exe.safe_to_exec(&exe.replacement().unwrap(), disk.uid()));
    }
}

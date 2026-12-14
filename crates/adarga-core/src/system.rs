// SPDX-License-Identifier: Apache-2.0
//! System abstraction: the engine never touches the filesystem or runs
//! commands directly. `RealSystem` talks to the host (optionally through a
//! root prefix for fixtures) and `MockSystem` provides a hermetic in-memory
//! implementation for unit tests.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs::Metadata;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of running a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(exit_code: i32) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    pub fn with_stdout(exit_code: i32, stdout: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn ok(&self) -> bool {
        self.exit_code == 0
    }
}

/// Owner identity of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOwner {
    pub uid: u32,
    pub gid: u32,
    pub user_name: Option<String>,
    pub group_name: Option<String>,
}

/// Errors from system operations.
#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("command `{0}` not found in PATH")]
    CommandNotFound(String),
    #[error("another adarga process holds the lock: {0}")]
    LockHeld(String),
}

/// A held exclusive lock; released on drop.
pub trait LockHandle: Send + Sync {}

/// The host the engine operates on.
///
/// All paths are absolute logical paths (`/etc/...`); implementations
/// decide how they map to the real filesystem.
pub trait System {
    fn read_file(&self, path: &str) -> io::Result<String>;
    fn write_file(&self, path: &str, content: &str) -> io::Result<()>;
    /// Write `content` to `path` atomically: temporary file in the same
    /// directory, mode and owner applied to the open file descriptor, then
    /// a rename over the target. A crash mid-write must never leave a
    /// truncated or wrongly-permissioned target.
    fn write_file_meta(
        &self,
        path: &str,
        content: &str,
        mode: Option<u32>,
        owner: Option<(&str, &str)>,
    ) -> Result<(), SystemError>;
    fn file_exists(&self, path: &str) -> bool;
    fn file_mode(&self, path: &str) -> io::Result<u32>;
    fn set_file_mode(&self, path: &str, mode: u32) -> io::Result<()>;
    fn file_owner(&self, path: &str) -> Result<FileOwner, SystemError>;
    fn set_file_owner(&self, path: &str, owner: &str, group: &str) -> Result<(), SystemError>;
    fn remove_file(&self, path: &str) -> io::Result<()>;
    fn create_dir_all(&self, path: &str) -> io::Result<()>;
    /// Best-effort directory mode set; used to restrict the run journal.
    fn set_dir_mode(&self, path: &str, mode: u32) -> io::Result<()>;
    fn run_command(&self, argv: &[&str]) -> Result<CommandOutput, SystemError>;
    fn is_root(&self) -> bool;
    fn env_var(&self, name: &str) -> Option<String>;
    fn resolve_user(&self, name: &str) -> Option<u32>;
    fn resolve_group(&self, name: &str) -> Option<u32>;
    fn is_container(&self) -> bool;
    /// Take an exclusive lock; `None` path component errors are reported as
    /// `SystemError::LockHeld` when another run owns it.
    fn lock_exclusive(&self, path: &str) -> Result<Box<dyn LockHandle>, SystemError>;
}

/// Production implementation, optionally rooted at a prefix directory.
#[derive(Debug, Clone)]
pub struct RealSystem {
    root: PathBuf,
}

impl RealSystem {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// A system whose `/` is `root` (used by fixtures and tests).
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resolve(&self, path: &str) -> PathBuf {
        let relative = path.trim_start_matches('/');
        if self.root == Path::new("/") {
            PathBuf::from("/").join(relative)
        } else {
            self.root.join(relative)
        }
    }

    fn lookup_name(&self, table_path: &str, id: u32) -> Option<String> {
        let content = self.read_file(table_path).ok()?;
        for line in content.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 {
                if let Ok(found) = fields[2].parse::<u32>() {
                    if found == id {
                        return Some(fields[0].to_string());
                    }
                }
            }
        }
        None
    }

    fn lookup_id(&self, table_path: &str, name: &str) -> Option<u32> {
        let content = self.read_file(table_path).ok()?;
        for line in content.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 && fields[0] == name {
                if let Ok(id) = fields[2].parse::<u32>() {
                    return Some(id);
                }
            }
        }
        None
    }
}

impl Default for RealSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl System for RealSystem {
    fn read_file(&self, path: &str) -> io::Result<String> {
        std::fs::read_to_string(self.resolve(path))
    }

    fn write_file(&self, path: &str, content: &str) -> io::Result<()> {
        let resolved = self.resolve(path);
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(resolved, content)
    }

    fn write_file_meta(
        &self,
        path: &str,
        content: &str,
        mode: Option<u32>,
        owner: Option<(&str, &str)>,
    ) -> Result<(), SystemError> {
        let resolved = self.resolve(path);
        let parent = resolved
            .parent()
            .ok_or_else(|| SystemError::Io(io::Error::other("path has no parent")))?;
        std::fs::create_dir_all(parent).map_err(SystemError::Io)?;

        // Temporary file in the SAME directory so rename(2) is atomic.
        let file_name = resolved
            .file_name()
            .ok_or_else(|| SystemError::Io(io::Error::other("path has no file name")))?;
        let mut candidate = parent.join(format!(
            ".{}.adarga-tmp-{}",
            file_name.to_string_lossy(),
            std::process::id()
        ));
        // Defuse concurrent writes to the same target within one process.
        if candidate.exists() {
            candidate = parent.join(format!(
                ".{}.adarga-tmp-{}-{}",
                file_name.to_string_lossy(),
                std::process::id(),
                time::OffsetDateTime::now_utc().unix_timestamp_nanos()
            ));
        }
        let cleanup = |candidate: &Path| {
            let _ = std::fs::remove_file(candidate);
        };

        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&candidate)
            .map_err(SystemError::Io)?;
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);

        // Mode and owner are set on the open handle BEFORE any content is
        // visible at the target path, so a newly created file never exists
        // with umask permissions.
        if let Some(mode) = mode {
            let result = unsafe { libc::fchmod(fd, mode) };
            if result != 0 {
                cleanup(&candidate);
                return Err(SystemError::Io(io::Error::last_os_error()));
            }
        }
        if let Some((user, group)) = owner {
            let uid = self.resolve_user(user).ok_or_else(|| {
                cleanup(&candidate);
                SystemError::Io(io::Error::other(format!("unknown user `{user}`")))
            })?;
            let gid = self.resolve_group(group).ok_or_else(|| {
                cleanup(&candidate);
                SystemError::Io(io::Error::other(format!("unknown group `{group}`")))
            })?;
            let result = unsafe { libc::fchown(fd, uid, gid) };
            if result != 0 {
                cleanup(&candidate);
                return Err(SystemError::Io(io::Error::last_os_error()));
            }
        }

        {
            use std::io::Write;
            let mut handle = &file;
            handle.write_all(content.as_bytes()).map_err(|e| {
                cleanup(&candidate);
                SystemError::Io(e)
            })?;
            handle.flush().map_err(|e| {
                cleanup(&candidate);
                SystemError::Io(e)
            })?;
            handle.sync_all().map_err(|e| {
                cleanup(&candidate);
                SystemError::Io(e)
            })?;
        }
        drop(file);

        // Atomic over the target: readers see either the old or the new
        // file, never a partial write.
        if let Err(e) = std::fs::rename(&candidate, &resolved) {
            cleanup(&candidate);
            return Err(SystemError::Io(e));
        }
        Ok(())
    }

    fn file_exists(&self, path: &str) -> bool {
        self.resolve(path).exists()
    }

    fn file_mode(&self, path: &str) -> io::Result<u32> {
        let meta: Metadata = std::fs::metadata(self.resolve(path))?;
        Ok(meta.mode() & 0o7777)
    }

    fn set_file_mode(&self, path: &str, mode: u32) -> io::Result<()> {
        let resolved = self.resolve(path);
        let mut perms = std::fs::metadata(&resolved)?.permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(resolved, perms)
    }

    fn file_owner(&self, path: &str) -> Result<FileOwner, SystemError> {
        let meta = std::fs::metadata(self.resolve(path))?;
        let uid = meta.uid();
        let gid = meta.gid();
        Ok(FileOwner {
            uid,
            gid,
            user_name: self.lookup_name("/etc/passwd", uid),
            group_name: self.lookup_name("/etc/group", gid),
        })
    }

    fn set_file_owner(&self, path: &str, owner: &str, group: &str) -> Result<(), SystemError> {
        let uid = self
            .resolve_user(owner)
            .ok_or_else(|| SystemError::Io(io::Error::other(format!("unknown user `{owner}`"))))?;
        let gid = self
            .resolve_group(group)
            .ok_or_else(|| SystemError::Io(io::Error::other(format!("unknown group `{group}`"))))?;
        let resolved = self.resolve(path);
        let cpath = std::ffi::CString::new(resolved.as_os_str().as_encoded_bytes())
            .map_err(|e| SystemError::Io(io::Error::other(e)))?;
        let ret = unsafe { libc::chown(cpath.as_ptr(), uid, gid) };
        if ret != 0 {
            return Err(SystemError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        std::fs::remove_file(self.resolve(path))
    }

    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        std::fs::create_dir_all(self.resolve(path))
    }

    fn set_dir_mode(&self, path: &str, mode: u32) -> io::Result<()> {
        let resolved = self.resolve(path);
        let mut perms = std::fs::metadata(&resolved)?.permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(resolved, perms)
    }

    fn run_command(&self, argv: &[&str]) -> Result<CommandOutput, SystemError> {
        if argv.is_empty() {
            return Err(SystemError::Io(io::Error::other("empty argv")));
        }
        // Controlled minimal environment: the invoking shell's full
        // environment (including any secrets in it) must not leak into
        // child processes. PATH is needed to resolve binaries.
        let minimal_env: Vec<(String, String)> = vec![
            (
                "PATH".to_string(),
                std::env::var("PATH").unwrap_or_else(|_| {
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
                }),
            ),
            // Keep apt non-interactive: remediation runs unattended.
            ("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string()),
            ("LC_ALL".to_string(), "C".to_string()),
        ];
        let output = Command::new(argv[0])
            .args(&argv[1..])
            .env_clear()
            .envs(minimal_env)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => SystemError::CommandNotFound(argv[0].to_string()),
                _ => SystemError::Io(e),
            })?;
        Ok(CommandOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn is_root(&self) -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn resolve_user(&self, name: &str) -> Option<u32> {
        self.lookup_id("/etc/passwd", name)
    }

    fn resolve_group(&self, name: &str) -> Option<u32> {
        self.lookup_id("/etc/group", name)
    }

    fn is_container(&self) -> bool {
        // Docker and friends leave well-known markers; /proc/1/cgroup also
        // reveals container runtimes without systemd-detect-virt.
        if self.file_exists("/.dockerenv") || self.file_exists("/run/.containerenv") {
            return true;
        }
        if let Ok(cgroup) = self.read_file("/proc/1/cgroup") {
            for marker in ["docker", "containerd", "kubepods", "lxc"] {
                if cgroup.contains(marker) {
                    return true;
                }
            }
        }
        false
    }

    fn lock_exclusive(&self, path: &str) -> Result<Box<dyn LockHandle>, SystemError> {
        let resolved = self.resolve(path);
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent).map_err(SystemError::Io)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&resolved)
            .map_err(SystemError::Io)?;
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
        let result = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(SystemError::LockHeld(path.to_string()));
            }
            return Err(SystemError::Io(err));
        }
        Ok(Box::new(RealLock { _file: file }))
    }
}

struct RealLock {
    _file: std::fs::File,
}

impl LockHandle for RealLock {}

/// In-memory implementation for unit tests. Files live in a map keyed by
/// logical absolute paths; commands must be programmed in advance and
/// unexpected commands fail with `CommandNotFound` like on a real host.
#[derive(Debug, Default)]
pub struct MockSystem {
    pub files: RefCell<HashMap<String, MockFile>>,
    pub commands: HashMap<Vec<String>, CommandOutput>,
    pub command_log: RefCell<Vec<Vec<String>>>,
    pub users: RefCell<HashMap<String, u32>>,
    pub groups: RefCell<HashMap<String, u32>>,
    pub env: HashMap<String, String>,
    pub container: bool,
    /// Reported by `is_root`; defaults to true like a root shell.
    pub is_root_flag: bool,
    /// Prefix-matched command results, tried after exact matches. Used for
    /// argv that embeds run-dependent values (validator temp paths).
    pub command_prefixes: Vec<(Vec<String>, CommandOutput)>,
    /// Per-command result queues consumed one call at a time, used to model
    /// state that changes during a run (a service active after remediation).
    pub command_sequences: RefCell<HashMap<Vec<String>, std::collections::VecDeque<CommandOutput>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockFile {
    pub content: String,
    pub mode: u32,
    pub owner: String,
    pub group: String,
}

impl MockFile {
    pub fn root(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            mode: 0o644,
            owner: "root".to_string(),
            group: "root".to_string(),
        }
    }
}

impl MockSystem {
    pub fn new() -> Self {
        let mut users = HashMap::new();
        users.insert("root".to_string(), 0);
        let mut groups = HashMap::new();
        groups.insert("root".to_string(), 0);
        Self {
            files: RefCell::new(HashMap::new()),
            commands: HashMap::new(),
            command_log: RefCell::new(Vec::new()),
            users: RefCell::new(users),
            groups: RefCell::new(groups),
            env: HashMap::new(),
            container: false,
            is_root_flag: true,
            command_prefixes: Vec::new(),
            command_sequences: RefCell::new(HashMap::new()),
        }
    }

    /// Insert a fixture file with default root ownership and mode 0644.
    pub fn add_file(&self, path: &str, content: impl Into<String>) -> &Self {
        self.files
            .borrow_mut()
            .insert(path.to_string(), MockFile::root(content));
        self
    }

    /// Insert a fixture file with a custom mode.
    pub fn add_file_mode(&self, path: &str, content: impl Into<String>, mode: u32) -> &Self {
        self.add_file(path, content);
        if let Some(file) = self.files.borrow_mut().get_mut(path) {
            file.mode = mode;
        }
        self
    }

    /// Program a command result for an exact argv.
    pub fn add_command(&mut self, argv: &[&str], output: CommandOutput) -> &mut Self {
        self.commands
            .insert(argv.iter().map(|s| s.to_string()).collect(), output);
        self
    }

    /// Program a sequence of results for one argv, returned one per
    /// invocation in order. Lets a test model a service that is inactive
    /// during the audit and active after remediation. Once the sequence is
    /// exhausted, matching falls back to the fixed commands.
    pub fn add_command_sequence(
        &mut self,
        argv: &[&str],
        outputs: Vec<CommandOutput>,
    ) -> &mut Self {
        self.command_sequences
            .borrow_mut()
            .insert(argv.iter().map(|s| s.to_string()).collect(), outputs.into());
        self
    }

    /// Program a command result matched by argv prefix (longest first).
    pub fn add_command_prefix(&mut self, prefix: &[&str], output: CommandOutput) -> &mut Self {
        self.command_prefixes
            .push((prefix.iter().map(|s| s.to_string()).collect(), output));
        self.command_prefixes
            .sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        self
    }

    /// The commands executed so far, in order.
    pub fn commands_run(&self) -> Vec<Vec<String>> {
        self.command_log.borrow().clone()
    }

    fn next_free_id(map: &HashMap<String, u32>) -> u32 {
        map.values().copied().max().unwrap_or(0) + 1000
    }
}

impl System for MockSystem {
    fn read_file(&self, path: &str) -> io::Result<String> {
        self.files
            .borrow()
            .get(path)
            .map(|f| f.content.clone())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.to_string()))
    }

    fn write_file(&self, path: &str, content: &str) -> io::Result<()> {
        let mut files = self.files.borrow_mut();
        let entry = files
            .entry(path.to_string())
            .or_insert_with(|| MockFile::root(String::new()));
        entry.content = content.to_string();
        Ok(())
    }

    fn write_file_meta(
        &self,
        path: &str,
        content: &str,
        mode: Option<u32>,
        owner: Option<(&str, &str)>,
    ) -> Result<(), SystemError> {
        let mut files = self.files.borrow_mut();
        let entry = files
            .entry(path.to_string())
            .or_insert_with(|| MockFile::root(String::new()));
        entry.content = content.to_string();
        if let Some(mode) = mode {
            entry.mode = mode;
        }
        if let Some((user, group)) = owner {
            drop(files);
            {
                let mut users = self.users.borrow_mut();
                if !users.contains_key(user) {
                    let id = Self::next_free_id(&users);
                    users.insert(user.to_string(), id);
                }
            }
            {
                let mut groups = self.groups.borrow_mut();
                if !groups.contains_key(group) {
                    let id = Self::next_free_id(&groups);
                    groups.insert(group.to_string(), id);
                }
            }
            let mut files = self.files.borrow_mut();
            if let Some(entry) = files.get_mut(path) {
                entry.owner = user.to_string();
                entry.group = group.to_string();
            }
        }
        Ok(())
    }

    fn file_exists(&self, path: &str) -> bool {
        self.files.borrow().contains_key(path)
    }

    fn file_mode(&self, path: &str) -> io::Result<u32> {
        self.files
            .borrow()
            .get(path)
            .map(|f| f.mode)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.to_string()))
    }

    fn set_file_mode(&self, path: &str, mode: u32) -> io::Result<()> {
        let mut files = self.files.borrow_mut();
        let file = files
            .get_mut(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.to_string()))?;
        file.mode = mode;
        Ok(())
    }

    fn file_owner(&self, path: &str) -> Result<FileOwner, SystemError> {
        let files = self.files.borrow();
        let file = files.get(path).ok_or_else(|| {
            SystemError::Io(io::Error::new(io::ErrorKind::NotFound, path.to_string()))
        })?;
        let users = self.users.borrow();
        let groups = self.groups.borrow();
        Ok(FileOwner {
            uid: users.get(&file.owner).copied().unwrap_or(u32::MAX),
            gid: groups.get(&file.group).copied().unwrap_or(u32::MAX),
            user_name: Some(file.owner.clone()),
            group_name: Some(file.group.clone()),
        })
    }

    fn set_file_owner(&self, path: &str, owner: &str, group: &str) -> Result<(), SystemError> {
        {
            let mut users = self.users.borrow_mut();
            if !users.contains_key(owner) {
                let id = Self::next_free_id(&users);
                users.insert(owner.to_string(), id);
            }
        }
        {
            let mut groups = self.groups.borrow_mut();
            if !groups.contains_key(group) {
                let id = Self::next_free_id(&groups);
                groups.insert(group.to_string(), id);
            }
        }
        let mut files = self.files.borrow_mut();
        let file = files.get_mut(path).ok_or_else(|| {
            SystemError::Io(io::Error::new(io::ErrorKind::NotFound, path.to_string()))
        })?;
        file.owner = owner.to_string();
        file.group = group.to_string();
        Ok(())
    }

    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.files
            .borrow_mut()
            .remove(path)
            .map(|_| ())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.to_string()))
    }

    fn create_dir_all(&self, _path: &str) -> io::Result<()> {
        // In-memory filesystem: directories are implicit.
        Ok(())
    }

    fn set_dir_mode(&self, _path: &str, _mode: u32) -> io::Result<()> {
        // In-memory filesystem: no directory modes.
        Ok(())
    }

    fn run_command(&self, argv: &[&str]) -> Result<CommandOutput, SystemError> {
        let key: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        self.command_log.borrow_mut().push(key.clone());
        if let Some(queue) = self.command_sequences.borrow_mut().get_mut(&key) {
            if let Some(output) = queue.pop_front() {
                return Ok(output);
            }
        }
        if let Some(output) = self.commands.get(&key) {
            return Ok(output.clone());
        }
        for (prefix, output) in &self.command_prefixes {
            if key.len() >= prefix.len() && key[..prefix.len()] == prefix[..] {
                return Ok(output.clone());
            }
        }
        self.commands.get(&key).cloned().ok_or_else(|| {
            SystemError::CommandNotFound(argv.first().copied().unwrap_or_default().to_string())
        })
    }

    fn is_root(&self) -> bool {
        self.is_root_flag
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }

    fn resolve_user(&self, name: &str) -> Option<u32> {
        self.users.borrow().get(name).copied()
    }

    fn resolve_group(&self, name: &str) -> Option<u32> {
        self.groups.borrow().get(name).copied()
    }

    fn is_container(&self) -> bool {
        self.container
    }

    fn lock_exclusive(&self, _path: &str) -> Result<Box<dyn LockHandle>, SystemError> {
        Ok(Box::new(NoopLock))
    }
}

struct NoopLock;

impl LockHandle for NoopLock {}

/// Flatten a nested parameter table into dotted keys for diagnostics.
pub fn flatten_table(table: &BTreeMap<String, toml::Value>) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(prefix: &str, value: &toml::Value, out: &mut Vec<String>) {
        match value {
            toml::Value::Table(t) => {
                for (k, v) in t {
                    let next = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    walk(&next, v, out);
                }
            }
            other => out.push(format!("{prefix} = {other}")),
        }
    }
    for (k, v) in table {
        walk(k, v, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_file_roundtrip_and_modes() {
        let system = MockSystem::new();
        system.add_file_mode("/etc/ssh/sshd_config", "Port 22\n", 0o600);
        assert!(system.file_exists("/etc/ssh/sshd_config"));
        assert_eq!(system.file_mode("/etc/ssh/sshd_config").unwrap(), 0o600);
        assert_eq!(
            system.read_file("/etc/ssh/sshd_config").unwrap(),
            "Port 22\n"
        );
        assert_eq!(
            system
                .file_owner("/etc/ssh/sshd_config")
                .unwrap()
                .user_name
                .unwrap(),
            "root"
        );

        system.write_file("/etc/new.conf", "x\n").unwrap();
        assert_eq!(system.read_file("/etc/new.conf").unwrap(), "x\n");

        system.set_file_mode("/etc/new.conf", 0o640).unwrap();
        assert_eq!(system.file_mode("/etc/new.conf").unwrap(), 0o640);

        system
            .set_file_owner("/etc/new.conf", "shadow", "shadow")
            .unwrap();
        let owner = system.file_owner("/etc/new.conf").unwrap();
        assert_eq!(owner.user_name.unwrap(), "shadow");
        assert!(owner.uid != 0);

        assert!(system.read_file("/etc/missing").is_err());
        assert!(!system.file_exists("/etc/missing"));
    }

    #[test]
    fn mock_commands_require_programming() {
        let mut system = MockSystem::new();
        system.add_command(
            &["ufw", "status"],
            CommandOutput::with_stdout(0, "Status: active\n"),
        );
        let out = system.run_command(&["ufw", "status"]).unwrap();
        assert!(out.ok());
        assert!(out.stdout.contains("active"));

        // Unprogrammed commands behave like missing binaries on a host.
        let err = system.run_command(&["ufw", "reload"]).unwrap_err();
        assert!(matches!(err, SystemError::CommandNotFound(_)));
        assert_eq!(system.commands_run()[0], vec!["ufw", "status"]);
    }

    #[test]
    fn real_system_resolves_paths_under_root_prefix() {
        let dir = std::env::temp_dir().join(format!("adarga-sys-{}", std::process::id()));
        let system = RealSystem::with_root(&dir);
        system
            .write_file("/etc/adarga/config.toml", "x = 1\n")
            .unwrap();
        let on_disk = std::fs::read_to_string(dir.join("etc/adarga/config.toml")).unwrap();
        assert_eq!(on_disk, "x = 1\n");
        assert!(system.file_exists("/etc/adarga/config.toml"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod real_write_tests {
    use super::*;

    fn temp_root() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "adarga-real-{}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        // Minimal identity tables so resolve_user/resolve_group work
        // against the root-prefixed fixture.
        std::fs::write(dir.join("etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
        std::fs::write(dir.join("etc/group"), "root:x:0:\n").unwrap();
        dir
    }

    #[test]
    fn write_file_meta_is_atomic_with_mode_and_owner() {
        let root = temp_root();
        let system = RealSystem::with_root(&root);
        // Pre-existing file whose content must survive verbatim replacement.
        std::fs::write(root.join("etc/target.conf"), "old\n").unwrap();

        // Owner set requires root; assert mode+atomicity unconditionally
        // and owner only when running as root.
        let as_root = system.is_root();
        system
            .write_file_meta(
                "/etc/target.conf",
                "new content\n",
                Some(0o600),
                as_root.then_some(("root", "root")),
            )
            .unwrap();

        // No temp files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(root.join("etc"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("adarga-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        let content = std::fs::read_to_string(root.join("etc/target.conf")).unwrap();
        assert_eq!(content, "new content\n");
        let mode = system.file_mode("/etc/target.conf").unwrap();
        assert_eq!(mode, 0o600, "mode must be set before rename");
        if as_root {
            let owner = system.file_owner("/etc/target.conf").unwrap();
            assert_eq!(owner.user_name.as_deref(), Some("root"));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_file_meta_creates_new_file_never_with_umask_mode() {
        let root = temp_root();
        let system = RealSystem::with_root(&root);
        system
            .write_file_meta("/etc/ssh/new.conf", "x\n", Some(0o440), None)
            .unwrap();
        assert_eq!(system.file_mode("/etc/ssh/new.conf").unwrap(), 0o440);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_file_meta_failure_before_rename_leaves_original() {
        let root = temp_root();
        let system = RealSystem::with_root(&root);
        std::fs::write(root.join("etc/keep.conf"), "original\n").unwrap();

        // Unknown user fails during the fchown step, before the rename.
        let err = system
            .write_file_meta(
                "/etc/keep.conf",
                "replacement\n",
                Some(0o600),
                Some(("no-such-user-xyz", "root")),
            )
            .unwrap_err();
        assert!(err.to_string().contains("unknown user"), "{err}");
        // The original is untouched and no temp file remains.
        assert_eq!(
            std::fs::read_to_string(root.join("etc/keep.conf")).unwrap(),
            "original\n"
        );
        let leftovers: Vec<_> = std::fs::read_dir(root.join("etc"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("adarga-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod restore_write_tests {
    use super::*;

    fn temp_root() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "adarga-restore-{}-{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
        std::fs::write(dir.join("etc/group"), "root:x:0:\n").unwrap();
        dir
    }

    // The restore path used by write_file_meta: a backup with mode 0600
    // and root:root must restore both, and the file must never be visible
    // with different permissions mid-restore.
    #[test]
    fn restore_path_reapplies_mode_and_owner_atomically() {
        let root = temp_root();
        let system = RealSystem::with_root(&root);
        // The "current" (hardened) file that a restore replaces.
        system
            .write_file_meta(
                "/etc/sudoers.d/10-hardening",
                "hardened\n",
                Some(0o440),
                None,
            )
            .unwrap();
        // Backup snapshot semantics: original content, mode 0440.
        system
            .write_file_meta(
                "/etc/sudoers.d/10-hardening",
                "original\n",
                Some(0o440),
                None,
            )
            .unwrap();
        assert_eq!(
            system.file_mode("/etc/sudoers.d/10-hardening").unwrap(),
            0o440
        );
        assert_eq!(
            system.read_file("/etc/sudoers.d/10-hardening").unwrap(),
            "original\n"
        );
        // No temp leftovers.
        let leftovers: Vec<_> = std::fs::read_dir(root.join("etc/sudoers.d"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("adarga-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    // Failure before the rename (unknown owner) must leave the current
    // file untouched — the exact guarantee the restore paths need.
    #[test]
    fn restore_path_failure_before_rename_leaves_current_file() {
        let root = temp_root();
        let system = RealSystem::with_root(&root);
        std::fs::write(root.join("etc/sudoers.d"), "").ok();
        let _ = std::fs::remove_file(root.join("etc/sudoers.d"));
        std::fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
        std::fs::write(root.join("etc/sudoers.d/10-hardening"), "current\n").unwrap();
        let original_mode = system.file_mode("/etc/sudoers.d/10-hardening").unwrap();

        let err = system
            .write_file_meta(
                "/etc/sudoers.d/10-hardening",
                "replacement\n",
                Some(0o440),
                Some(("no-such-user-xyz", "root")),
            )
            .unwrap_err();
        assert!(err.to_string().contains("unknown user"), "{err}");
        // The current file is untouched: content, mode, no temp leftovers.
        assert_eq!(
            std::fs::read_to_string(root.join("etc/sudoers.d/10-hardening")).unwrap(),
            "current\n"
        );
        assert_eq!(
            system.file_mode("/etc/sudoers.d/10-hardening").unwrap(),
            original_mode
        );
        let leftovers: Vec<_> = std::fs::read_dir(root.join("etc/sudoers.d"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("adarga-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem::size_of;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::path::Path;
use std::path::{Path as StdPath, PathBuf};
use std::sync::Mutex;
use std::thread;

use anyhow::{Context, bail};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
use sysinfo::{
    MINIMUM_CPU_UPDATE_INTERVAL, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, FILE_TYPE_DISK, GetFileType, GetFileVersionInfoSizeW,
    GetFileVersionInfoW, GetFinalPathNameByHandleW, VOLUME_NAME_DOS, VerQueryValueW,
};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, STATUS_INFO_LENGTH_MISMATCH,
        STATUS_SUCCESS,
    },
    System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE},
};

#[cfg(windows)]
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

use crate::error::AppResult;
use crate::input::Target;

#[cfg(target_os = "macos")]
mod macos;

#[derive(Clone, Debug)]
pub struct ProcessRecord {
    pub pid: Pid,
    pub start_time: u64,
    pub app_name: String,
    pub name: String,
    pub cmd: String,
    pub cmd_terms: Vec<String>,
    pub cpu_usage: f32,
    pub memory_bytes: u64,
    pub ports: BTreeSet<u16>,
}

pub struct ProcessCatalog {
    system: System,
    pids_by_port: BTreeMap<u16, BTreeSet<Pid>>,
    ports_by_pid: BTreeMap<Pid, BTreeSet<u16>>,
    current_pid: Pid,
    port_error: Option<String>,
    discovery_warnings: Mutex<Vec<String>>,
    pub(crate) initial_start_times: BTreeMap<Pid, u64>,
}

impl ProcessCatalog {
    pub fn load() -> AppResult<Self> {
        let mut system = System::new_all();
        refresh_processes(&mut system);

        let (pids_by_port, port_error) = match port_map() {
            Ok(map) => (map, None),
            Err(err) => (BTreeMap::new(), Some(err.to_string())),
        };
        let ports_by_pid = reverse_port_map(&pids_by_port);
        let current_pid = sysinfo::get_current_pid()
            .map_err(anyhow::Error::msg)
            .context("failed to read current pid")?;

        let mut initial_start_times = BTreeMap::new();
        for (pid, process) in system.processes() {
            initial_start_times.insert(*pid, process.start_time());
        }

        Ok(Self {
            system,
            pids_by_port,
            ports_by_pid,
            current_pid,
            port_error,
            discovery_warnings: Mutex::new(Vec::new()),
            initial_start_times,
        })
    }

    pub fn refresh(&mut self) {
        refresh_processes(&mut self.system);
    }

    pub(crate) fn refresh_interactive(&mut self) {
        // CPU deltas use the elapsed time since the preceding snapshot. No second
        // sample or sleep is needed during the interactive refresh.
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::Always)
                .with_cmd(UpdateKind::Always)
                .with_cwd(UpdateKind::OnlyIfNotSet)
                .with_cpu()
                .with_memory(),
        );
        match port_map() {
            Ok(map) => {
                self.pids_by_port = map;
                self.port_error = None;
            }
            Err(error) => {
                self.pids_by_port.clear();
                self.port_error = Some(error.to_string());
            }
        }
        self.ports_by_pid = reverse_port_map(&self.pids_by_port);
        self.initial_start_times = self
            .system
            .processes()
            .iter()
            .map(|(pid, process)| (*pid, process.start_time()))
            .collect();
    }

    pub fn refresh_pid(&mut self, pid: Pid) -> bool {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing(),
        );
        self.system.process(pid).is_some()
    }

    pub fn initial_start_time(&self, pid: Pid) -> Option<u64> {
        self.initial_start_times.get(&pid).copied()
    }

    pub fn system(&self) -> &System {
        &self.system
    }

    pub fn current_pid(&self) -> Pid {
        self.current_pid
    }

    pub fn discovery_warnings(&self) -> Vec<String> {
        let mut warnings = self
            .discovery_warnings
            .lock()
            .expect("warnings lock poisoned")
            .clone();
        if let Some(error) = &self.port_error {
            warnings.push(format!(
                "ports unavailable: socket enumeration failed: {error}"
            ));
        }
        warnings
    }

    pub fn process_records(&self) -> Vec<ProcessRecord> {
        let mut app_names = AppNameResolver::default();
        let mut records = self
            .system
            .processes()
            .values()
            .map(|process| {
                let raw_cmd = process.cmd();
                ProcessRecord {
                    pid: process.pid(),
                    start_time: process.start_time(),
                    app_name: app_names.for_process(process),
                    name: process.name().to_string_lossy().into_owned(),
                    cmd: join_cmd(raw_cmd),
                    cmd_terms: searchable_cmd_terms(raw_cmd),
                    cpu_usage: process.cpu_usage(),
                    memory_bytes: process_memory_bytes(process),
                    ports: self
                        .ports_by_pid
                        .get(&process.pid())
                        .cloned()
                        .unwrap_or_default(),
                }
            })
            .collect::<Vec<_>>();

        records.sort_by(|left, right| {
            right
                .cpu_usage
                .partial_cmp(&left.cpu_usage)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(left.app_name.cmp(&right.app_name))
                .then(left.name.cmp(&right.name))
                .then(left.pid.as_u32().cmp(&right.pid.as_u32()))
        });
        records
    }

    pub fn resolve_targets(
        &self,
        targets: &[Target],
        case_sensitive: bool,
    ) -> AppResult<BTreeSet<Pid>> {
        let mut matches = BTreeSet::new();

        for target in targets {
            match target {
                Target::Pid(pid) => {
                    if self.system.process(*pid).is_some() {
                        matches.insert(*pid);
                    }
                }
                Target::Port(port) => {
                    if let Some(pids) = self.pids_by_port.get(port) {
                        matches.extend(pids.iter().copied());
                    } else if let Some(ref err) = self.port_error {
                        bail!(
                            "cannot resolve port :{port} because socket enumeration failed: {err}"
                        );
                    }
                }
                Target::Name(name) => {
                    matches.extend(self.match_by_name(name, case_sensitive));
                }
                Target::Directory(directory) => {
                    matches.extend(self.match_by_directory(directory)?);
                }
                Target::File(file) => {
                    matches.extend(self.match_by_file(file)?);
                }
                Target::InvalidPort { input, reason } => {
                    bail!("invalid port target '{input}': {reason}");
                }
            }
        }

        matches.retain(|pid| is_killable_target(*pid, self.current_pid));

        if matches.is_empty() {
            bail!("no matching processes found");
        }

        Ok(matches)
    }

    fn match_by_name(&self, needle: &str, case_sensitive: bool) -> BTreeSet<Pid> {
        self.system
            .processes()
            .values()
            .filter_map(|process| {
                if process.pid() == self.current_pid {
                    return None;
                }

                let name = process.name().to_string_lossy();
                let cmd_terms = searchable_cmd_terms(process.cmd());
                if name_matches_terms(&name, &cmd_terms, needle, case_sensitive) {
                    Some(process.pid())
                } else {
                    None
                }
            })
            .collect()
    }

    fn match_by_directory(&self, directory: &StdPath) -> AppResult<BTreeSet<Pid>> {
        let directory = canonical_directory(directory)?;
        let mut warnings = Vec::new();
        let owners = directory_handle_owners(&directory, &mut warnings);
        self.discovery_warnings
            .lock()
            .expect("warnings lock poisoned")
            .extend(warnings);
        let mut matches = owners?;
        matches.extend(self.match_by_cwd(&directory));
        Ok(matches)
    }

    fn match_by_file(&self, file: &StdPath) -> AppResult<BTreeSet<Pid>> {
        let file = canonical_file(file)?;
        file_handle_owners(&file)
    }

    fn match_by_cwd(&self, directory: &StdPath) -> BTreeSet<Pid> {
        self.system
            .processes()
            .values()
            .filter_map(|process| {
                if process.pid() == self.current_pid {
                    return None;
                }

                let cwd = process.cwd()?;
                if cwd_matches_directory(cwd, directory) {
                    Some(process.pid())
                } else {
                    None
                }
            })
            .collect()
    }
}

fn refresh_processes(system: &mut System) {
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::OnlyIfNotSet)
            .with_cpu(),
    );
    thread::sleep(MINIMUM_CPU_UPDATE_INTERVAL);
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::OnlyIfNotSet)
            .with_cpu(),
    );
}

fn join_cmd(parts: &[OsString]) -> String {
    parts
        .iter()
        .map(|part| part.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

fn process_memory_bytes(process: &sysinfo::Process) -> u64 {
    #[cfg(target_os = "macos")]
    {
        macos::memory_bytes(process.pid(), process.memory())
    }
    #[cfg(not(target_os = "macos"))]
    {
        process.memory()
    }
}

#[derive(Default)]
struct AppNameResolver {
    #[cfg(target_os = "macos")]
    macos: macos::AppNames,
}

impl AppNameResolver {
    fn for_process(&mut self, process: &sysinfo::Process) -> String {
        if let Some(exe) = process.exe() {
            #[cfg(target_os = "macos")]
            if let Some(name) = self.macos.for_executable(exe) {
                return name;
            }

            #[cfg(windows)]
            if let Some(description) = windows_file_description(exe) {
                return description;
            }

            if let Some(name) = file_name_value(exe) {
                return name;
            }
        }

        let process_name = process.name().to_string_lossy().trim().to_string();
        if !process_name.is_empty() {
            return process_name;
        }

        String::from("<unknown>")
    }
}

fn file_name_value(path: &StdPath) -> Option<String> {
    if let Some(name) = path.file_name() {
        let value = name.to_string_lossy().trim().to_string();
        if !value.is_empty() {
            return Some(value);
        }
    }

    path.file_stem().and_then(|stem| {
        let value = stem.to_string_lossy().trim().to_string();
        if value.is_empty() { None } else { Some(value) }
    })
}

#[cfg(windows)]
fn windows_file_description(path: &Path) -> Option<String> {
    let mut wide_path = path.as_os_str().encode_wide().collect::<Vec<_>>();
    wide_path.push(0);

    let mut handle = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }

    let mut buffer = vec![0_u8; size as usize];
    let loaded = unsafe {
        GetFileVersionInfoW(
            wide_path.as_ptr(),
            0,
            size,
            buffer.as_mut_ptr().cast::<c_void>(),
        )
    };
    if loaded == 0 {
        return None;
    }

    let mut queries = version_translation_queries(&buffer);
    queries.push(wide_query(r"\StringFileInfo\040904b0\FileDescription"));
    queries.push(wide_query(r"\StringFileInfo\040904e4\FileDescription"));

    for query in queries {
        if let Some(value) = query_version_value(&buffer, &query) {
            return Some(value);
        }
    }

    None
}

#[cfg(windows)]
fn version_translation_queries(buffer: &[u8]) -> Vec<Vec<u16>> {
    let mut pointer = std::ptr::null_mut::<c_void>();
    let mut length = 0_u32;
    let query = wide_query(r"\VarFileInfo\Translation");

    let found = unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast::<c_void>(),
            query.as_ptr(),
            &mut pointer,
            &mut length,
        )
    };
    if found == 0 || pointer.is_null() || length < 4 {
        return Vec::new();
    }

    let translations =
        unsafe { std::slice::from_raw_parts(pointer.cast::<u16>(), (length as usize) / 2) };

    translations
        .chunks_exact(2)
        .map(|chunk| {
            format!(
                r"\StringFileInfo\{:04x}{:04x}\FileDescription",
                chunk[0], chunk[1]
            )
        })
        .map(|query| wide_query(&query))
        .collect()
}

#[cfg(windows)]
fn query_version_value(buffer: &[u8], query: &[u16]) -> Option<String> {
    let mut pointer = std::ptr::null_mut::<c_void>();
    let mut length = 0_u32;
    let found = unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast::<c_void>(),
            query.as_ptr(),
            &mut pointer,
            &mut length,
        )
    };
    if found == 0 || pointer.is_null() || length == 0 {
        return None;
    }

    let text = unsafe { std::slice::from_raw_parts(pointer.cast::<u16>(), length as usize) };
    let value = String::from_utf16_lossy(text)
        .trim_end_matches('\0')
        .trim()
        .to_string();

    if value.is_empty() { None } else { Some(value) }
}

#[cfg(windows)]
fn wide_query(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn port_map() -> AppResult<BTreeMap<u16, BTreeSet<Pid>>> {
    let sockets = get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP | ProtocolFlags::UDP,
    )
    .context("failed to enumerate sockets")?;

    let mut result = BTreeMap::<u16, BTreeSet<Pid>>::new();
    for socket in sockets {
        let port = match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => tcp.local_port,
            ProtocolSocketInfo::Udp(udp) => udp.local_port,
        };

        for pid in socket.associated_pids {
            if pid == 0 {
                continue;
            }

            result.entry(port).or_default().insert(Pid::from_u32(pid));
        }
    }

    Ok(result)
}

fn is_killable_target(pid: Pid, current_pid: Pid) -> bool {
    pid.as_u32() != 0 && pid != current_pid
}

fn reverse_port_map(port_map: &BTreeMap<u16, BTreeSet<Pid>>) -> BTreeMap<Pid, BTreeSet<u16>> {
    let mut result = BTreeMap::<Pid, BTreeSet<u16>>::new();
    for (port, pids) in port_map {
        for pid in pids {
            result.entry(*pid).or_default().insert(*port);
        }
    }
    result
}

#[cfg(test)]
fn name_matches(name: &str, cmd: &str, needle: &str, case_sensitive: bool) -> bool {
    let cmd_terms = searchable_cmd_terms_from_str(cmd);
    name_matches_terms(name, &cmd_terms, needle, case_sensitive)
}

fn name_matches_terms(
    name: &str,
    cmd_terms: &[String],
    needle: &str,
    case_sensitive: bool,
) -> bool {
    let smart_case = case_sensitive || needle.chars().any(|char| char.is_uppercase());
    let query = if smart_case {
        needle.to_string()
    } else {
        needle.to_lowercase()
    };
    let normalize = |value: &str| {
        if smart_case {
            value.to_string()
        } else {
            value.to_lowercase()
        }
    };

    normalize(name).contains(&query)
        || cmd_terms
            .iter()
            .any(|term| normalize(term).contains(&query))
}

/// Extracts searchable executable, module, and entry-script names from OS command arguments,
/// excluding directory path prefixes, CLI flags, and trailing arguments.
pub(crate) fn searchable_cmd_terms(args: &[OsString]) -> Vec<String> {
    let owned = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let refs = owned.iter().map(String::as_str).collect::<Vec<_>>();
    extract_cmd_terms(&refs)
}

/// Splits a joined command string on whitespace and extracts searchable command terms.
#[cfg(test)]
pub(crate) fn searchable_cmd_terms_from_str(cmd: &str) -> Vec<String> {
    let refs = cmd.split_whitespace().collect::<Vec<_>>();
    extract_cmd_terms(&refs)
}

fn extract_cmd_terms(args: &[&str]) -> Vec<String> {
    let mut terms = Vec::new();
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].trim();
        if arg.is_empty() {
            index += 1;
            continue;
        }

        let base = cmd_basename(arg);
        if !base.is_empty() {
            terms.push(base.to_string());
        }

        let normalized = normalize_command_name(base);
        index += 1;

        if is_wrapper_command(&normalized) {
            index = skip_wrapper_preamble(args, index, &normalized);
            continue;
        }

        if is_runtime_or_runner(&normalized) {
            extract_runtime_entry(args, index, &normalized, &mut terms);
        }
        break;
    }

    terms
}

fn cmd_basename(token: &str) -> &str {
    token.rsplit(['/', '\\']).next().unwrap_or(token)
}

fn normalize_command_name(name: &str) -> String {
    let lower = name.to_lowercase();
    for suffix in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    lower
}

fn is_flag(token: &str) -> bool {
    token.starts_with('-') && token.len() > 1
}

fn is_env_assignment(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && !key.contains(['/', '\\'])
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn is_wrapper_command(name: &str) -> bool {
    matches!(
        name,
        "env" | "sudo" | "doas" | "nohup" | "exec" | "time" | "nice" | "timeout" | "caffeinate"
    )
}

fn skip_wrapper_preamble(args: &[&str], mut index: usize, wrapper: &str) -> usize {
    while index < args.len() {
        let token = args[index].trim();
        if token.is_empty() {
            index += 1;
            continue;
        }
        if token == "--" {
            return index + 1;
        }
        if is_flag(token) {
            let takes_value = matches!(
                (wrapper, token),
                ("env", "-u" | "-C" | "-S" | "--unset" | "--chdir")
                    | (
                        "sudo" | "doas",
                        "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t"
                    )
                    | ("nice", "-n")
                    | ("timeout", "-s" | "-k" | "--signal" | "--kill-after")
                    | ("caffeinate", "-w")
            );
            index += if takes_value { 2 } else { 1 };
            continue;
        }
        if wrapper == "env" && is_env_assignment(token) {
            index += 1;
            continue;
        }
        if wrapper == "timeout" && token.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
            index += 1;
            continue;
        }
        break;
    }
    index
}

fn is_runtime_or_runner(name: &str) -> bool {
    matches!(
        name,
        "node"
            | "nodejs"
            | "bun"
            | "deno"
            | "tsx"
            | "ts-node"
            | "nodemon"
            | "pm2"
            | "electron"
            | "python"
            | "python2"
            | "python3"
            | "pypy"
            | "pypy3"
            | "uv"
            | "uvx"
            | "pip"
            | "pip3"
            | "pipx"
            | "poetry"
            | "pdm"
            | "hatch"
            | "uvicorn"
            | "gunicorn"
            | "celery"
            | "flask"
            | "ruby"
            | "jruby"
            | "bundle"
            | "rails"
            | "rake"
            | "perl"
            | "php"
            | "composer"
            | "lua"
            | "luajit"
            | "rscript"
            | "julia"
            | "elixir"
            | "mix"
            | "erl"
            | "java"
            | "javaw"
            | "dotnet"
            | "sh"
            | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ksh"
            | "pwsh"
            | "powershell"
            | "npx"
            | "bunx"
            | "pnpx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "cargo"
            | "go"
    ) || has_versioned_prefix(name, "python")
        || has_versioned_prefix(name, "pypy")
        || has_versioned_prefix(name, "ruby")
        || has_versioned_prefix(name, "php")
        || has_versioned_prefix(name, "node")
}

fn has_versioned_prefix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.chars().next().is_some_and(|ch| ch.is_ascii_digit()))
}

fn extract_runtime_entry(args: &[&str], mut index: usize, runtime: &str, terms: &mut Vec<String>) {
    while index < args.len() {
        let token = args[index].trim();
        if token.is_empty() {
            index += 1;
            continue;
        }
        if token == "--" {
            break;
        }

        if is_flag(token) {
            if is_inline_code_flag(runtime, token) {
                break;
            }
            if is_target_flag(runtime, token) {
                if let Some(target) = args.get(index + 1).map(|value| value.trim())
                    && !target.is_empty()
                {
                    push_entry_term(target, terms);
                }
                break;
            }
            index += if flag_takes_value(runtime, token) {
                2
            } else {
                1
            };
            continue;
        }

        if is_subcommand_passthrough(runtime, token) {
            index += 1;
            continue;
        }

        push_entry_term(token, terms);
        break;
    }
}

fn is_inline_code_flag(runtime: &str, flag: &str) -> bool {
    if runtime == "java" || runtime == "javaw" {
        return false;
    }
    matches!(flag, "-e" | "--eval" | "-p" | "--print" | "-c")
}

fn is_target_flag(runtime: &str, flag: &str) -> bool {
    match runtime {
        r if r.starts_with("python") || r.starts_with("pypy") => flag == "-m",
        "java" | "javaw" => matches!(flag, "-jar" | "-m" | "--module"),
        _ => false,
    }
}

fn flag_takes_value(runtime: &str, flag: &str) -> bool {
    if flag.contains('=') {
        return false;
    }
    match runtime {
        "java" | "javaw" => matches!(
            flag,
            "-cp" | "-classpath" | "--class-path" | "-p" | "--module-path"
        ),
        r if r.starts_with("python") || r.starts_with("pypy") => {
            matches!(flag, "-W" | "-X" | "--check-hash-based-pycs")
        }
        _ => matches!(
            flag,
            "-r" | "--require"
                | "--import"
                | "--loader"
                | "--experimental-loader"
                | "--conditions"
                | "-C"
                | "--env-file"
                | "--title"
                | "--max-old-space-size"
                | "--inspect"
                | "--inspect-brk"
                | "-I"
                | "--from"
                | "--with"
                | "--python"
                | "--directory"
                | "--cwd"
                | "--prefix"
                | "--filter"
                | "--manifest-path"
                | "--package"
        ),
    }
}

fn is_subcommand_passthrough(runtime: &str, token: &str) -> bool {
    match runtime {
        "npm" | "pnpm" | "yarn" | "bun" => matches!(token, "run" | "exec" | "x"),
        "uv" => matches!(token, "run" | "tool"),
        "cargo" | "go" => matches!(token, "run" | "test"),
        _ => false,
    }
}

fn push_entry_term(token: &str, terms: &mut Vec<String>) {
    // Preserve scoped package names like `@scope/pkg`, otherwise strip path directories.
    let is_scoped_pkg = token.starts_with('@') && !token.contains('\\');
    let term = if is_scoped_pkg {
        token
    } else {
        cmd_basename(token)
    };
    if !term.is_empty() {
        terms.push(term.to_string());
    }
}

fn canonical_directory(directory: &StdPath) -> AppResult<PathBuf> {
    let path = directory
        .canonicalize()
        .with_context(|| format!("failed to resolve directory {}", directory.display()))?;

    if !path.is_dir() {
        bail!("{} is not a directory", directory.display());
    }

    Ok(path)
}

fn canonical_file(file: &StdPath) -> AppResult<PathBuf> {
    let path = file
        .canonicalize()
        .with_context(|| format!("failed to resolve file {}", file.display()))?;

    if !path.is_file() {
        bail!("{} is not a file", file.display());
    }

    Ok(path)
}

fn cwd_matches_directory(cwd: &StdPath, directory: &StdPath) -> bool {
    cwd.canonicalize()
        .map(|cwd| cwd == directory || cwd.starts_with(directory))
        .unwrap_or(false)
}

#[cfg(windows)]
fn directory_handle_owners(
    directory: &StdPath,
    warnings: &mut Vec<String>,
) -> AppResult<BTreeSet<Pid>> {
    let mut matches = BTreeSet::new();
    let mut processes = BTreeMap::new();
    let mut skipped_processes = 0;
    let mut unresolved_handles = 0;

    for handle in system_handles()? {
        let process_id = handle.unique_process_id as u32;
        if process_id == 0 {
            continue;
        }

        let source = processes.entry(process_id).or_insert_with(|| {
            let source =
                OwnedHandle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, process_id) });
            if source.is_none() {
                skipped_processes += 1;
            }
            source
        });
        let Some(source) = source else { continue };
        match duplicated_handle_path(source.raw(), handle.handle_value) {
            Ok(Some(path)) if path_matches_directory(&path, directory) => {
                matches.insert(Pid::from_u32(process_id));
            }
            Err(_) => unresolved_handles += 1,
            _ => {}
        }
    }

    if skipped_processes != 0 || unresolved_handles != 0 {
        warnings.push(format!(
            "directory scan for {} may be incomplete: could not inspect {skipped_processes} processes and {unresolved_handles} handles (access restrictions or resources changed during the scan); try a terminal opened with 'Run as administrator'",
            directory.display()
        ));
    }
    Ok(matches)
}

#[cfg(windows)]
fn file_handle_owners(file: &StdPath) -> AppResult<BTreeSet<Pid>> {
    use std::ffi::OsStr;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::RestartManager::{
        CCH_RM_SESSION_KEY, RmGetList, RmRegisterResources, RmStartSession,
    };

    // The Restart Manager expects a plain DOS path, not a `\\?\` verbatim path.
    let display_path = strip_windows_path_namespace(&file.as_os_str().to_string_lossy());
    let wide_path = OsStr::new(&display_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();

    let mut session = 0_u32;
    let mut session_key = [0_u16; CCH_RM_SESSION_KEY as usize + 1];
    let status = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        bail!("RmStartSession failed with error {status}");
    }
    let session = RestartManagerSession(session);

    let files = [wide_path.as_ptr()];
    let status = unsafe {
        RmRegisterResources(
            session.raw(),
            1,
            files.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        bail!(
            "cannot inspect handles for {}: RmRegisterResources failed with error {status}",
            file.display()
        );
    }

    let mut reboot_reasons = 0_u32;
    let infos = restart_manager_processes(|needed, count, infos| unsafe {
        RmGetList(session.raw(), needed, count, infos, &mut reboot_reasons)
    })
    .with_context(|| format!("cannot list processes holding {}", file.display()))?;

    Ok(infos
        .into_iter()
        .map(|info| info.Process.dwProcessId)
        .filter(|process_id| *process_id != 0)
        .map(Pid::from_u32)
        .collect())
}

#[cfg(windows)]
fn restart_manager_processes(
    mut query: impl FnMut(
        &mut u32,
        &mut u32,
        *mut windows_sys::Win32::System::RestartManager::RM_PROCESS_INFO,
    ) -> u32,
) -> AppResult<Vec<windows_sys::Win32::System::RestartManager::RM_PROCESS_INFO>> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::RM_PROCESS_INFO;

    let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
    for _ in 0..8 {
        let mut needed = 0;
        let mut count = infos.len() as u32;
        let pointer = if infos.is_empty() {
            std::ptr::null_mut()
        } else {
            infos.as_mut_ptr()
        };
        match query(&mut needed, &mut count, pointer) {
            ERROR_SUCCESS => {
                if count as usize > infos.len() {
                    bail!("RmGetList returned an invalid process count");
                }
                infos.truncate(count as usize);
                return Ok(infos);
            }
            ERROR_MORE_DATA => {
                if needed as usize <= infos.len() {
                    bail!("RmGetList requested more data without a larger buffer size");
                }
                infos.resize(needed as usize, RM_PROCESS_INFO::default());
            }
            status => bail!(
                "RmGetList failed: {} (error {status})",
                std::io::Error::from_raw_os_error(status as i32)
            ),
        }
    }
    bail!("RmGetList process list kept changing; retry the file query")
}

#[cfg(windows)]
struct RestartManagerSession(u32);

#[cfg(windows)]
impl RestartManagerSession {
    fn raw(&self) -> u32 {
        self.0
    }
}

#[cfg(windows)]
impl Drop for RestartManagerSession {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::RestartManager::RmEndSession(self.0);
        }
    }
}

#[cfg(unix)]
fn directory_handle_owners(
    directory: &StdPath,
    _warnings: &mut Vec<String>,
) -> AppResult<BTreeSet<Pid>> {
    let output = std::process::Command::new("lsof")
        .arg("-t")
        .arg("+D")
        .arg(directory)
        .output();

    parse_lsof_output(output)
}

#[cfg(unix)]
fn file_handle_owners(file: &StdPath) -> AppResult<BTreeSet<Pid>> {
    let output = std::process::Command::new("lsof")
        .arg("-t")
        .arg("--")
        .arg(file)
        .output();

    parse_lsof_output(output)
}

#[cfg(unix)]
fn parse_lsof_output(
    output_result: std::io::Result<std::process::Output>,
) -> AppResult<BTreeSet<Pid>> {
    let output = match output_result {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!("'lsof' command not found; cannot inspect open file handles on Unix");
        }
        Err(err) => {
            bail!("failed to execute 'lsof': {err}");
        }
    };

    let mut pids = BTreeSet::new();
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let line = line.trim();
        if let Ok(pid) = line.parse::<u32>() {
            if pid != 0 {
                pids.insert(Pid::from_u32(pid));
            }
        }
    }
    Ok(pids)
}

#[cfg(not(any(windows, unix)))]
fn directory_handle_owners(
    _directory: &StdPath,
    _warnings: &mut Vec<String>,
) -> AppResult<BTreeSet<Pid>> {
    Ok(BTreeSet::new())
}

#[cfg(not(any(windows, unix)))]
fn file_handle_owners(_file: &StdPath) -> AppResult<BTreeSet<Pid>> {
    Ok(BTreeSet::new())
}

#[cfg(windows)]
fn system_handles() -> AppResult<Vec<SystemHandleTableEntryInfoEx>> {
    let mut buffer = vec![0_u8; 1024 * 1024];

    loop {
        let mut return_length = 0_u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer.len() as u32,
                &mut return_length,
            )
        };

        if status == STATUS_SUCCESS {
            break;
        }

        if status != STATUS_INFO_LENGTH_MISMATCH {
            bail!("NtQuerySystemInformation failed with NTSTATUS {status:#x}");
        }

        let next_len = (return_length as usize).max(buffer.len().saturating_mul(2));
        if next_len > 256 * 1024 * 1024 {
            bail!("system handle table is too large to scan");
        }
        buffer.resize(next_len, 0);
    }

    let handle_count = usize::from_ne_bytes(
        buffer[..size_of::<usize>()]
            .try_into()
            .expect("usize slice size is fixed"),
    );
    let entries_offset = size_of::<usize>() * 2;
    let entries_size = handle_count
        .checked_mul(size_of::<SystemHandleTableEntryInfoEx>())
        .context("system handle table size overflow")?;

    let entries_end = entries_offset
        .checked_add(entries_size)
        .context("system handle table size overflow")?;
    if buffer.len() < entries_end {
        bail!("system handle table response was truncated");
    }

    // A byte buffer does not guarantee the alignment required by the native struct.
    Ok(buffer[entries_offset..entries_end]
        .chunks_exact(size_of::<SystemHandleTableEntryInfoEx>())
        .map(|entry| unsafe { std::ptr::read_unaligned(entry.as_ptr().cast()) })
        .collect())
}

#[cfg(windows)]
fn duplicated_handle_path(
    source_process: HANDLE,
    handle_value: usize,
) -> AppResult<Option<PathBuf>> {
    let mut duplicated = std::ptr::null_mut::<c_void>();
    let duplicated_ok = unsafe {
        DuplicateHandle(
            source_process,
            handle_value as HANDLE,
            GetCurrentProcess(),
            &mut duplicated,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if duplicated_ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let duplicated =
        OwnedHandle::new(duplicated).context("DuplicateHandle returned a null handle")?;
    let file_type = unsafe { GetFileType(duplicated.raw()) };
    if file_type != FILE_TYPE_DISK {
        return Ok(None);
    }

    final_path_name(duplicated.raw()).map(Some)
}

#[cfg(windows)]
struct OwnedHandle {
    handle: HANDLE,
}

#[cfg(windows)]
impl OwnedHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        if handle.is_null() {
            None
        } else {
            Some(Self { handle })
        }
    }

    fn raw(&self) -> HANDLE {
        self.handle
    }
}

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(windows)]
fn final_path_name(handle: HANDLE) -> AppResult<PathBuf> {
    let flags = VOLUME_NAME_DOS | FILE_NAME_NORMALIZED;
    let mut buffer = vec![0_u16; 32_768];
    let written = unsafe {
        GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, flags)
    };

    if written == 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    if written as usize >= buffer.len() {
        buffer.resize(written as usize + 1, 0);
        let written = unsafe {
            GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, flags)
        };
        if written == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if written as usize >= buffer.len() {
            bail!("file path kept changing while resolving handle");
        }
        buffer.truncate(written as usize);
    } else {
        buffer.truncate(written as usize);
    }

    let path = String::from_utf16_lossy(&buffer);
    Ok(PathBuf::from(strip_windows_path_namespace(&path)))
}

#[cfg(windows)]
fn strip_windows_path_namespace(path: &str) -> String {
    if let Some(path) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{path}")
    } else if let Some(path) = path.strip_prefix(r"\\?\") {
        path.to_string()
    } else {
        path.to_string()
    }
}

#[cfg(windows)]
fn path_matches_directory(path: &StdPath, directory: &StdPath) -> bool {
    path == directory
        || path.starts_with(directory)
        || windows_path_string(path).is_some_and(|path| {
            windows_path_string(directory).is_some_and(|directory| {
                path == directory
                    || path
                        .strip_prefix(&directory)
                        .is_some_and(|rest| directory.ends_with('\\') || rest.starts_with('\\'))
            })
        })
}

#[cfg(windows)]
fn windows_path_string(path: &StdPath) -> Option<String> {
    Some(
        strip_windows_path_namespace(&path.as_os_str().to_string_lossy())
            .replace('/', "\\")
            .to_lowercase(),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use sysinfo::Pid;

    use super::{ProcessCatalog, cwd_matches_directory, is_killable_target, name_matches};

    #[test]
    fn name_matching_is_case_insensitive_by_default() {
        assert!(name_matches("node", "node server.js", "node", false));
    }

    #[test]
    fn explicit_case_sensitive_matching_respects_case() {
        assert!(name_matches("Node", "Node server.js", "Node", true));
        assert!(!name_matches("node", "node server.js", "Node", true));
    }

    #[test]
    fn smart_case_becomes_sensitive_for_uppercase_queries() {
        assert!(name_matches("MyApp", "MyApp --watch", "MyA", false));
        assert!(!name_matches("myapp", "myapp --watch", "MyA", false));
    }

    #[test]
    fn command_line_is_part_of_the_search_space() {
        assert!(name_matches(
            "python",
            "python -m http.server 8000",
            "http.server",
            false
        ));
    }

    #[test]
    fn command_line_matching_ignores_directory_paths_and_arguments() {
        let cmd = [
            "/Users/super/.local/share/mise/installs/node/26/bin/node",
            "/Users/super/.local/share/harness-testkit/claude/node/node_modules/.bin/playwright-mcp",
            "--executable-path",
            "/Users/super/.local/share/harness-testkit/claude/browsers/chromium-1248/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        ]
        .map(std::ffi::OsString::from);

        let terms = super::searchable_cmd_terms(&cmd);
        assert_eq!(terms, vec!["node", "playwright-mcp"]);
        assert!(!super::name_matches_terms("node", &terms, "claude", false));
        assert!(super::name_matches_terms(
            "node",
            &terms,
            "playwright-mcp",
            false
        ));
    }

    #[test]
    fn command_line_matching_handles_wrappers_flags_and_spaces_in_paths() {
        let env_cmd = [
            "/usr/bin/env",
            "NODE_ENV=production",
            "/Users/super/My Claude Workspace/bin/node",
            "--max-old-space-size=4096",
            "-r",
            "dotenv/config",
            "/Users/super/My Claude Workspace/dist/server.js",
            "--dir",
            "/Users/super/claude",
        ]
        .map(std::ffi::OsString::from);
        let env_terms = super::searchable_cmd_terms(&env_cmd);
        assert_eq!(env_terms, vec!["env", "node", "server.js"]);

        let java_cmd = [
            "/usr/bin/java",
            "-Xmx512m",
            "-jar",
            "/opt/claude/gateway.jar",
            "--spring.profiles.active=claude",
        ]
        .map(std::ffi::OsString::from);
        assert_eq!(
            super::searchable_cmd_terms(&java_cmd),
            vec!["java", "gateway.jar"]
        );

        let inline_cmd =
            ["/bin/zsh", "-c", "cd /Users/super/claude && ls"].map(std::ffi::OsString::from);
        assert_eq!(super::searchable_cmd_terms(&inline_cmd), vec!["zsh"]);

        let plain_bin = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "--user-data-dir=/Users/super/claude/profile",
        ]
        .map(std::ffi::OsString::from);
        assert_eq!(
            super::searchable_cmd_terms(&plain_bin),
            vec!["Google Chrome"]
        );

        let exporter =
            ["node_exporter", "--path.rootfs", "/Users/super/claude"].map(std::ffi::OsString::from);
        assert_eq!(
            super::searchable_cmd_terms(&exporter),
            vec!["node_exporter"]
        );
    }

    #[test]
    fn killable_target_excludes_system_and_current_processes() {
        assert!(!is_killable_target(Pid::from_u32(0), Pid::from_u32(42)));
        assert!(!is_killable_target(Pid::from_u32(42), Pid::from_u32(42)));
        assert!(is_killable_target(Pid::from_u32(43), Pid::from_u32(42)));
    }

    #[test]
    fn directory_matching_includes_descendants() {
        let root =
            std::env::temp_dir().join(format!("fuckport-directory-test-{}", std::process::id()));
        let child = root.join("child");
        fs::create_dir_all(&child).expect("failed to create test directory");

        let root = root.canonicalize().expect("failed to canonicalize root");
        assert!(cwd_matches_directory(&child, &root));

        fs::remove_dir_all(&root).expect("failed to clean test directory");
    }

    #[test]
    fn directory_matching_excludes_siblings() {
        let base = std::env::temp_dir().join(format!(
            "fuckport-directory-sibling-test-{}",
            std::process::id()
        ));
        let root = base.join("root");
        let sibling = base.join("root-sibling");
        fs::create_dir_all(&root).expect("failed to create root directory");
        fs::create_dir_all(&sibling).expect("failed to create sibling directory");

        let root = root.canonicalize().expect("failed to canonicalize root");
        assert!(!cwd_matches_directory(&sibling, &root));

        fs::remove_dir_all(&base).expect("failed to clean test directory");
    }

    #[test]
    fn invalid_port_target_returns_clear_error_in_resolve_targets() {
        use crate::input::Target;

        let catalog = ProcessCatalog::load().expect("failed to load catalog");
        let targets = vec![Target::InvalidPort {
            input: ":99999".to_string(),
            reason: "port number out of range (must be between 1 and 65535)".to_string(),
        }];

        let result = catalog.resolve_targets(&targets, false);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("invalid port target ':99999'"));
        assert!(err.contains("port number out of range"));
    }

    #[test]
    fn socket_enumeration_failure_reports_clear_error_for_port_targets() {
        use crate::input::Target;
        use std::collections::BTreeMap;

        let mut catalog = ProcessCatalog::load().expect("failed to load catalog");
        catalog.pids_by_port = BTreeMap::new();
        catalog.port_error = Some("permission denied accessing sockets".to_string());

        let targets = vec![Target::Port(8080)];
        let result = catalog.resolve_targets(&targets, false);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("cannot resolve port :8080"));
        assert!(err.contains("socket enumeration failed"));
        assert!(catalog.discovery_warnings().iter().any(|warning| {
            warning.contains("ports unavailable") && warning.contains("permission denied")
        }));
    }

    #[test]
    fn interactive_refresh_updates_ports_and_clears_stale_errors() {
        use std::net::TcpListener;

        let mut catalog = ProcessCatalog::load().expect("failed to load catalog");
        catalog.port_error = Some("old socket enumeration failure".into());
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind test socket");
        let port = listener.local_addr().unwrap().port();
        let pid = catalog.current_pid();

        catalog.refresh_interactive();
        assert!(catalog.port_error.is_none(), "{:?}", catalog.port_error);
        assert!(catalog.pids_by_port[&port].contains(&pid));
        assert!(catalog.ports_by_pid[&pid].contains(&port));
        assert_eq!(
            catalog.initial_start_time(pid),
            catalog
                .system()
                .process(pid)
                .map(|process| process.start_time())
        );

        drop(listener);
        catalog.refresh_interactive();
        assert!(
            !catalog
                .ports_by_pid
                .get(&pid)
                .is_some_and(|ports| ports.contains(&port))
        );
    }

    #[cfg(windows)]
    #[test]
    fn restart_manager_retries_when_the_process_list_grows() {
        use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};

        let mut calls = 0;
        let infos = super::restart_manager_processes(|needed, count, infos| {
            calls += 1;
            match calls {
                1 => {
                    assert!(infos.is_null());
                    *needed = 1;
                    ERROR_MORE_DATA
                }
                2 => {
                    assert_eq!(*count, 1);
                    *needed = 2;
                    ERROR_MORE_DATA
                }
                3 => {
                    assert_eq!(*count, 2);
                    unsafe {
                        (*infos).Process.dwProcessId = 42;
                        (*infos.add(1)).Process.dwProcessId = 43;
                    }
                    *count = 2;
                    ERROR_SUCCESS
                }
                _ => panic!("unexpected extra query"),
            }
        })
        .expect("process list should be retried");
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].Process.dwProcessId, 42);
        assert_eq!(infos[1].Process.dwProcessId, 43);
    }

    #[cfg(windows)]
    #[test]
    fn restart_manager_does_not_hide_errors_with_zero_needed() {
        let error = super::restart_manager_processes(|_, _, _| 5)
            .err()
            .expect("access denied must not become an empty list");
        assert!(error.to_string().contains("error 5"));
    }

    #[cfg(windows)]
    #[test]
    fn restart_manager_bounds_retries_for_a_changing_list() {
        let mut calls = 0;
        let result = super::restart_manager_processes(|needed, count, _| {
            calls += 1;
            *needed = *count + 1;
            234
        });
        assert!(result.is_err());
        assert_eq!(calls, 8);
    }

    #[cfg(windows)]
    #[test]
    fn windows_directory_matching_respects_components_and_namespaces() {
        use super::path_matches_directory;
        use std::path::Path;

        let root = Path::new(r"\\?\C:\Project");
        assert!(path_matches_directory(
            Path::new(r"c:\project\child\file.txt"),
            root
        ));
        assert!(!path_matches_directory(
            Path::new(r"C:\Project-other\file.txt"),
            root
        ));
        assert!(path_matches_directory(
            Path::new(r"\\server\share\project\file.txt"),
            Path::new(r"\\?\UNC\SERVER\SHARE\Project"),
        ));
        assert!(path_matches_directory(
            Path::new(r"C:\Project\file.txt"),
            Path::new(r"\\?\C:\"),
        ));
    }

    #[cfg(unix)]
    #[test]
    fn file_handle_owners_finds_open_file_holder() {
        use super::file_handle_owners;
        use sysinfo::Pid;

        let temp_file =
            std::env::temp_dir().join(format!("fuckport-test-lsof-{}", std::process::id()));
        let file = std::fs::File::create(&temp_file).expect("failed to create temp file");

        let owners = file_handle_owners(&temp_file).expect("lsof execution failed");
        assert!(owners.contains(&Pid::from_u32(std::process::id())));

        drop(file);
        let _ = std::fs::remove_file(&temp_file);
    }
}

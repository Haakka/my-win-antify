use std::{
    cell::OnceCell,
    collections::HashMap,
    env,
    ffi::{OsStr, OsString},
    mem::{size_of, zeroed},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    ptr,
};

use super::wide;

const MAX_PATH: usize = 260;
const MAX_IMAGE_PATH: usize = 32_768;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const RRF_RT_REG_SZ: u32 = 0x0000_0002;
const RRF_RT_REG_EXPAND_SZ: u32 = 0x0000_0004;
const RRF_SUBKEY_WOW6432KEY: u32 = 0x0002_0000;

pub(super) fn resolve_bare_target(
    target: &str,
    processes: &OnceCell<HashMap<String, Vec<u32>>>,
) -> Option<PathBuf> {
    let key = process_key(target);
    let names = [target.to_owned(), format!("{target}.exe")];
    let names = if target.to_lowercase().ends_with(".exe") {
        &names[..1]
    } else {
        &names[..]
    };

    processes
        .get_or_init(running_processes)
        .get(&key)
        .into_iter()
        .flatten()
        .filter_map(|&pid| process_path(pid))
        // A process can exit and its PID can be reused after the snapshot.
        .find(|path| {
            path.file_name()
                .is_some_and(|name| process_key(&name.to_string_lossy()) == key)
                && path.is_file()
        })
        .or_else(|| app_paths(names))
        .or_else(|| search_path(names))
        .or_else(|| local_programs(&key, names))
        .or_else(|| {
            let path = PathBuf::from(target);
            path.exists().then_some(path)
        })
}

fn process_key(name: &str) -> String {
    let mut key = name.to_lowercase();
    if key.ends_with(".exe") {
        key.truncate(key.len() - ".exe".len());
    }
    key
}

fn running_processes() -> HashMap<String, Vec<u32>> {
    let mut processes = HashMap::<String, Vec<u32>>::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == -1 {
        return processes;
    }

    let snapshot = Handle(snapshot);
    let mut entry: ProcessEntry = unsafe { zeroed() };
    entry.size = size_of::<ProcessEntry>() as u32;
    let mut has_entry = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while has_entry != 0 {
        let len = entry
            .name
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(MAX_PATH);
        let name = String::from_utf16_lossy(&entry.name[..len]);
        processes
            .entry(process_key(&name))
            .or_default()
            .push(entry.pid);
        has_entry = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    processes
}

fn process_path(pid: u32) -> Option<PathBuf> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process == 0 {
        return None;
    }

    let process = Handle(process);
    let mut path = vec![0; MAX_IMAGE_PATH];
    let mut len = path.len() as u32;
    let result = unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut len) };
    (result != 0).then(|| PathBuf::from(OsString::from_wide(&path[..len as usize])))
}

fn app_paths(names: &[String]) -> Option<PathBuf> {
    for (hive, view) in [
        (HKEY_CURRENT_USER, 0),
        (HKEY_LOCAL_MACHINE, 0),
        (HKEY_LOCAL_MACHINE, RRF_SUBKEY_WOW6432KEY),
    ] {
        for name in names {
            let key = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}");
            let key = wide(OsStr::new(&key));
            let mut path = vec![0u16; MAX_IMAGE_PATH];
            let mut bytes = std::mem::size_of_val(path.as_slice()) as u32;
            let result = unsafe {
                RegGetValueW(
                    hive,
                    key.as_ptr(),
                    ptr::null(),
                    RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | view,
                    ptr::null_mut(),
                    path.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if result == 0 {
                let len = path
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(path.len());
                let value = String::from_utf16_lossy(&path[..len]);
                let candidate = PathBuf::from(value.trim().trim_matches('"'));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn search_path(names: &[String]) -> Option<PathBuf> {
    let path = wide(&env::var_os("PATH")?);
    for name in names {
        let filename = wide(OsStr::new(name));
        let mut result = vec![0u16; MAX_IMAGE_PATH];
        let len = unsafe {
            SearchPathW(
                path.as_ptr(),
                filename.as_ptr(),
                ptr::null(),
                result.len() as u32,
                result.as_mut_ptr(),
                ptr::null_mut(),
            )
        } as usize;
        if len > 0 && len < result.len() {
            let candidate = PathBuf::from(OsString::from_wide(&result[..len]));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn local_programs(stem: &str, names: &[String]) -> Option<PathBuf> {
    let directory = PathBuf::from(env::var_os("LOCALAPPDATA")?)
        .join("Programs")
        .join(stem);
    names
        .iter()
        .map(|name| directory.join(name))
        .find(|path| path.is_file())
}

#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    pid: u32,
    default_heap: usize,
    module_id: u32,
    threads: u32,
    parent_pid: u32,
    priority: i32,
    flags: u32,
    name: [u16; MAX_PATH],
}

struct Handle(isize);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(handle: isize) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn QueryFullProcessImageNameW(handle: isize, flags: u32, path: *mut u16, len: *mut u32) -> i32;
    fn SearchPathW(
        path: *const u16,
        filename: *const u16,
        extension: *const u16,
        len: u32,
        buffer: *mut u16,
        file_part: *mut *mut u16,
    ) -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(
        hive: isize,
        subkey: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut std::ffi::c_void,
        bytes: *mut u32,
    ) -> i32;
}

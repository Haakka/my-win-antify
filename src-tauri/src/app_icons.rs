mod image;
mod manifest;
mod resolve;

use std::{
    cell::OnceCell,
    collections::HashMap,
    ffi::{c_void, OsStr},
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
    sync::{Mutex, OnceLock},
};

const MAX_CACHE_ENTRIES: usize = 512;
static ICON_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

pub(crate) fn get_app_icons(targets: Vec<String>) -> HashMap<String, Option<String>> {
    let mut icons = HashMap::new();
    let processes = OnceCell::new();
    let apartment = OnceCell::new();

    for target in targets {
        icons.entry(target).or_insert_with_key(|original| {
            let target = original.trim().trim_matches('"').trim();
            if target.is_empty() || target.contains('\0') {
                return None;
            }

            let path = Path::new(target);
            let explicit_path = target.contains(['\\', '/', ':']);
            if explicit_path && !path.exists() {
                return None;
            }

            cached_icon(cache_key(target), || {
                if explicit_path {
                    extract_icon(path, &apartment)
                } else {
                    let path = resolve::resolve_bare_target(target, &processes)?;
                    extract_icon(&path, &apartment)
                }
            })
        });
    }
    icons
}

fn extract_icon(path: &Path, apartment: &OnceCell<Option<ComApartment>>) -> Option<String> {
    if path.is_file() {
        if let Some(icon) = image::embedded_icon(path) {
            return Some(icon);
        }
        if let Some(icon) = manifest::package_icon(path) {
            return Some(icon);
        }
    }

    apartment.get_or_init(ComApartment::initialize).as_ref()?;
    image::shell_icon(path)
}

fn cached_icon(key: String, extract: impl FnOnce() -> Option<String>) -> Option<String> {
    let cache = ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(icon) = cache.lock().ok()?.get(&key).cloned() {
        return Some(icon);
    }

    let icon = extract()?;
    if let Ok(mut cache) = cache.lock() {
        if cache.len() >= MAX_CACHE_ENTRIES && !cache.contains_key(&key) {
            if let Some(old_key) = cache.keys().next().cloned() {
                cache.remove(&old_key);
            }
        }
        cache.insert(key, icon.clone());
    }
    Some(icon)
}

fn cache_key(target: &str) -> String {
    target.replace('/', "\\").to_lowercase()
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *const c_void, flags: u32) -> i32;
    fn CoUninitialize();
}

struct ComApartment;

impl ComApartment {
    fn initialize() -> Option<Self> {
        const COINIT_APARTMENTTHREADED: u32 = 0x2;
        let result = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED) };
        match result {
            0 | 1 => Some(Self),
            _ => None,
        }
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_icon_is_a_png_and_preserves_the_input_key() {
        let target = r#"  "C:\Windows\explorer.exe"  "#.to_string();
        let icons = get_app_icons(vec![target.clone()]);
        let url = icons[&target]
            .as_deref()
            .expect("Explorer should have an icon");
        let png = image::decode_data_url(url);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn nonexistent_path_returns_none() {
        let missing = r"C:\Windows\__my_win_antify_missing_icon__.exe".to_string();
        assert_eq!(
            get_app_icons(vec![missing.clone(), " ".to_string()]),
            HashMap::from([(missing, None), (" ".to_string(), None)])
        );
    }

    #[test]
    fn repeat_lookup_uses_the_normalized_positive_cache() {
        let target = r"C:\Windows\explorer.exe".to_string();
        let first = get_app_icons(vec![target.clone()])[&target].clone();
        assert!(first.is_some());
        let alias = "c:/WINDOWS/EXPLORER.EXE".to_string();
        let from_cache = cached_icon(cache_key(&alias), || {
            panic!("cache hit must skip extraction")
        });
        assert_eq!(first, from_cache);
        assert_eq!(first, get_app_icons(vec![alias.clone()])[&alias]);
    }

    #[test]
    fn resolves_a_running_process_by_name() {
        let executable = std::env::current_exe().unwrap();
        let target = executable
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let resolved = resolve::resolve_bare_target(&target, &OnceCell::new());
        assert_eq!(resolved.as_deref(), Some(executable.as_path()));
    }

    #[test]
    fn directories_use_the_shell_icon() {
        let directory = std::env::var("SystemRoot").unwrap();
        let icons = get_app_icons(vec![directory.clone()]);
        assert!(icons[&directory]
            .as_deref()
            .is_some_and(|url| { image::decode_data_url(url).starts_with(b"\x89PNG\r\n\x1a\n") }));
    }

    #[test]
    fn misses_are_retried() {
        let key = "app_icons_cache_test_miss".to_string();
        assert_eq!(cached_icon(key.clone(), || None), None);
        assert_eq!(
            cached_icon(key, || Some("available now".to_string())).as_deref(),
            Some("available now")
        );
    }
}

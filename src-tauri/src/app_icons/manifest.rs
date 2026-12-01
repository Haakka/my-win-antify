use std::{
    fs::{self, File},
    io::Read,
    path::{Component, Path},
};

use super::{cache_key, image::png_data_url};

const LOGO_ATTRIBUTES: [&str; 3] = ["Square44x44Logo", "Square150x150Logo", "Logo"];
const LOGO_VARIANTS: [&str; 9] = [
    ".targetsize-48_altform-unplated",
    ".targetsize-48",
    ".targetsize-32_altform-unplated",
    ".targetsize-32",
    ".scale-200",
    ".scale-150",
    ".scale-125",
    ".scale-100",
    "",
];

pub(super) fn package_icon(path: &Path) -> Option<String> {
    let root = path.parent()?.ancestors().find(|dir| {
        dir.parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name.eq_ignore_ascii_case("WindowsApps"))
    })?;
    let executable = cache_key(&path.strip_prefix(root).ok()?.to_string_lossy());
    let manifest_bytes = fs::read(root.join("AppxManifest.xml")).ok()?;
    let xml = decode_manifest_text(&manifest_bytes)?;

    // Prefer the <Application ...> block whose Executable attribute matches `path`.
    let mut fallback_block: Option<&str> = None;
    let mut search = xml.as_str();
    while let Some(start) = find_tag_start(search, "<Application") {
        let rest = &search[start..];
        let end = rest
            .find("</Application>")
            .map(|idx| idx + "</Application>".len())
            .unwrap_or(rest.len());
        let block = &rest[..end];
        if fallback_block.is_none() {
            fallback_block = Some(block);
        }
        if extract_attr(block, "Executable").is_some_and(|exe| cache_key(&exe) == executable) {
            if let Some(icon) = logo_from_block(root, block) {
                return Some(icon);
            }
        }
        search = &rest[end..];
    }

    if let Some(block) = fallback_block {
        if let Some(icon) = logo_from_block(root, block) {
            return Some(icon);
        }
    }

    // Fallback to package-level <Properties><Logo>...</Logo></Properties>.
    if let Some(logo) = extract_tag_text(&xml, "Logo") {
        if let Some(icon) = read_logo(root, &logo) {
            return Some(icon);
        }
    }

    None
}

fn decode_manifest_text(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(slice.to_vec()).ok()
}

fn find_tag_start(haystack: &str, prefix: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(pos) = haystack[offset..].find(prefix) {
        let idx = offset + pos;
        let after = haystack.as_bytes().get(idx + prefix.len()).copied();
        if matches!(after, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
            return Some(idx);
        }
        offset = idx + prefix.len();
    }
    None
}

fn logo_from_block(root: &Path, block: &str) -> Option<String> {
    LOGO_ATTRIBUTES.into_iter().find_map(|attr| {
        let relative = extract_attr(block, attr)?;
        read_logo(root, &relative)
    })
}

fn extract_attr(xml: &str, attr_name: &str) -> Option<String> {
    let mut offset = 0;
    while let Some(pos) = xml[offset..].find(attr_name) {
        let idx = offset + pos;
        let prev = idx.checked_sub(1).and_then(|i| xml.as_bytes().get(i).copied());
        let valid_boundary = prev.is_none_or(|b| b.is_ascii_whitespace() || b == b'<');
        let after = &xml[idx + attr_name.len()..];
        let after = after.trim_start();
        if valid_boundary && after.starts_with('=') {
            let value_part = after[1..].trim_start();
            let quote = value_part.bytes().next()?;
            if quote == b'"' || quote == b'\'' {
                let inner = &value_part[1..];
                let end = inner.find(quote as char)?;
                return Some(inner[..end].trim().to_string());
            }
        }
        offset = idx + attr_name.len();
    }
    None
}

fn extract_tag_text(xml: &str, tag_name: &str) -> Option<String> {
    let open = format!("<{tag_name}>");
    let close = format!("</{tag_name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let value = xml[start..start + end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn read_logo(root: &Path, relative: &str) -> Option<String> {
    const MAX_LOGO_BYTES: u64 = 4 * 1024 * 1024;
    let relative = Path::new(relative);
    if !relative
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
        || !relative.extension()?.eq_ignore_ascii_case("png")
    {
        return None;
    }

    let file = root.join(relative);
    let stem = file.file_stem()?.to_str()?;
    LOGO_VARIANTS.into_iter().find_map(|variant| {
        let candidate = if variant.is_empty() {
            file.clone()
        } else {
            file.with_file_name(format!("{stem}{variant}.png"))
        };
        let mut png = Vec::new();
        File::open(candidate)
            .ok()?
            .take(MAX_LOGO_BYTES + 1)
            .read_to_end(&mut png)
            .ok()?;
        if png.len() as u64 > MAX_LOGO_BYTES {
            return None;
        }
        png_data_url(&png)
    })
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn reads_a_namespaced_manifest_and_qualified_package_logo() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = env::temp_dir().join(format!(
            "my-win-antify-icons-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&fixture).unwrap();
        let fixture = Fixture(fixture);
        let root = fixture
            .0
            .join("WindowsApps")
            .join("MyWinAntify.Test_1.0.0.0_x64__0000000000000");
        fs::create_dir_all(root.join("Assets")).unwrap();
        fs::write(root.join("AppxManifest.xml"), MANIFEST).unwrap();
        let png = include_bytes!("../../icons/icon.png");
        fs::write(
            root.join(r"Assets\Icon.targetsize-48_altform-unplated.png"),
            png,
        )
        .unwrap();
        let executable = root.join("TestApp.exe");
        fs::write(&executable, []).unwrap();

        let icons = super::super::get_app_icons(vec![executable.to_string_lossy().into_owned()]);
        let icon = icons
            .values()
            .next()
            .unwrap()
            .as_deref()
            .expect("expected a package logo");
        assert_eq!(super::super::image::decode_data_url(icon), png);
    }

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="MyWinAntify.Test" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/>
  <Properties>
    <DisplayName>Test</DisplayName>
    <PublisherDisplayName>Test</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0"/>
  </Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications>
    <Application Id="TestApp" Executable="TestApp.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="Test" Description="Test" BackgroundColor="transparent"
                          Square44x44Logo="Assets\Icon.png" Square150x150Logo="Assets\Tile.png"/>
    </Application>
  </Applications>
</Package>"#;
}

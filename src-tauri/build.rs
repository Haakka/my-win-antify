use std::{
    env, fs,
    path::{Path, PathBuf},
};

/// The tauri build helper compiles the Windows version/icon/manifest resource and
/// registers it with `cargo:rustc-link-arg-bins`, i.e. for binaries only. The
/// unit-test executable built by `cargo test --lib` is linked separately, starts
/// without the Common Controls v6 manifest and aborts with
/// `STATUS_ENTRYPOINT_NOT_FOUND` (0xc0000139).
///
/// Cargo has no instruction that targets the unit-test harness of a library:
/// `cargo:rustc-link-arg-tests` is rejected unless the package has an integration
/// test target and, even then, only reaches those `[[test]]` targets. The manifest
/// is therefore linked into every target through `cargo:rustc-link-arg`.
///
/// That argument also applies to binaries, which already link the resource through
/// `cargo:rustc-link-arg-bins`; linking the same resource twice makes the GNU
/// linker drop duplicate leaves and warn while merging `.rsrc`. The generated
/// `resource.rc` is split so that every leaf is linked exactly once: binaries keep
/// the version/icon part and every target gets the manifest part.
fn main() {
    tauri_build::build();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if let Err(error) = link_manifest_into_tests() {
        // Keep tests runnable even if the resource layout is unexpected: link the
        // complete resource into every target. Binaries then link the resource
        // twice, which the linker reports while merging `.rsrc`.
        println!(
            "cargo:warning=could not split the Windows resource for test executables: {error}"
        );
        if let Some(resource) = resource_archive("resource") {
            println!("cargo:rustc-link-arg={}", resource.display());
        }
    }
}

fn link_manifest_into_tests() -> Result<(), String> {
    let out_dir = out_dir()?;
    let rc_path = out_dir.join("resource.rc");
    let rc = fs::read_to_string(&rc_path).map_err(|error| error.to_string())?;
    let (application_rc, manifest_rc) = split_manifest(&rc)
        .ok_or_else(|| "the generated resource.rc has no manifest block".to_owned())?;

    // Binaries link this archive through `cargo:rustc-link-arg-bins`; removing the
    // manifest leaf here keeps the two link arguments from overlapping.
    fs::write(&rc_path, application_rc).map_err(|error| error.to_string())?;
    compile_resource(&rc_path)?;

    let manifest_path = out_dir.join("test-manifest.rc");
    fs::write(&manifest_path, manifest_rc).map_err(|error| error.to_string())?;
    compile_resource(&manifest_path)?;
    let manifest = resource_archive("test-manifest")
        .ok_or_else(|| "the compiled manifest archive is missing".to_owned())?;
    println!("cargo:rustc-link-arg={}", manifest.display());
    Ok(())
}

/// Compiles `rc` into `$OUT_DIR/lib<stem>.a` (GNU) or `$OUT_DIR/<stem>.lib`
/// (MSVC) without emitting a link argument of its own.
fn compile_resource(rc: &Path) -> Result<(), String> {
    embed_resource::compile_for(rc, std::iter::empty::<&str>(), embed_resource::NONE)
        .manifest_required()
        .map_err(|_| format!("failed to compile {}", rc.display()))
}

fn out_dir() -> Result<PathBuf, String> {
    env::var_os("OUT_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| "OUT_DIR is not set".to_owned())
}

fn resource_archive(stem: &str) -> Option<PathBuf> {
    let name = match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => format!("{stem}.lib"),
        _ => format!("lib{stem}.a"),
    };
    let path = out_dir().ok()?.join(name);
    path.is_file().then_some(path)
}

/// Splits the generated resource file into the version/icon part and the
/// application manifest block (an integer resource id followed by 24), which
/// Tauri appends last.
fn split_manifest(rc: &str) -> Option<(String, String)> {
    let lines: Vec<&str> = rc.lines().collect();
    let start = lines.iter().position(|line| {
        let mut fields = line.split_whitespace();
        fields.next().is_some_and(|id| id.parse::<u32>().is_ok())
            && fields.next() == Some("24")
            && fields.next().is_none()
    })?;
    let open = lines
        .iter()
        .enumerate()
        .skip(start)
        .find(|(_, line)| line.trim() == "{")?
        .0;
    let mut depth = 0usize;
    let mut end = None;
    for (index, line) in lines.iter().enumerate().skip(open) {
        match line.trim() {
            "{" => depth += 1,
            "}" => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    end = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end?;
    let mut application = lines[..start].join("\n");
    application.push('\n');
    let mut manifest = String::from("#pragma code_page(65001)\n");
    manifest.push_str(&lines[start..=end].join("\n"));
    manifest.push('\n');
    Some((application, manifest))
}

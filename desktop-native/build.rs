use std::env;
use std::fs;
use std::path::PathBuf;

/// The locale JSON files in `i18n/locales/` are the single source of truth.
/// This script turns them into:
///   * gettext `.po` bundles for Slint's `@tr()` (bundled into the binary), and
///   * a Rust table used by the runtime `i18n` module for dynamic strings and
///     the language picker.
///
/// Adding a language therefore only needs a new `i18n/locales/<code>.json`.
fn po_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

// Embed the same canonical app icon in the Windows PE executable and taskbar.
// Tool selection is target-specific, and other platforms do not invoke windres/rc.
fn embed_windows_icon(manifest: &std::path::Path) {
    use std::process::Command;
    println!("cargo:rerun-if-env-changed=AC_WINDRES");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") { return; }
    let icon = manifest.join("assets/icon/AdaptiveCompress.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    assert!(icon.is_file(), "missing Windows icon: {}", icon.display());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let rc = out.join("contextarchive.rc");
    let version = env::var("CARGO_PKG_VERSION").expect("crate version");
    let major = env::var("CARGO_PKG_VERSION_MAJOR").expect("version major");
    let minor = env::var("CARGO_PKG_VERSION_MINOR").expect("version minor");
    let patch = env::var("CARGO_PKG_VERSION_PATCH").expect("version patch");
    let icon_path = icon.to_string_lossy().replace('\\', "/");
    // A genuine Windows File Properties/Explorer identity, not just a renamed .exe.
    fs::write(&rc, format!(r#"1 ICON "{icon_path}"
1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Context Archive\0"
            VALUE "FileDescription", "Context Archive\0"
            VALUE "FileVersion", "{version}\0"
            VALUE "InternalName", "ContextArchive\0"
            VALUE "OriginalFilename", "ContextArchive.exe\0"
            VALUE "ProductName", "Context Archive\0"
            VALUE "ProductVersion", "{version}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#)).expect("write Windows icon and product metadata RC");
    let msvc = env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let obj = out.join(if msvc { "contextarchive.res" } else { "contextarchive-icon.o" });
    let status = if msvc {
        Command::new(env::var_os("RC").unwrap_or_else(|| "rc.exe".into()))
            .arg("/nologo").arg(format!("/fo{}", obj.display())).arg(&rc).status()
    } else {
        Command::new(env::var_os("AC_WINDRES").unwrap_or_else(|| "windres".into()))
            .args(["-O", "coff", "-i"]).arg(&rc).arg("-o").arg(&obj).status()
    }.expect("Windows Resource Compiler (windres or rc.exe) is required for the PE icon");
    assert!(status.success(), "Windows icon resource compilation failed");
    println!("cargo:rustc-link-arg-bin=ac-desktop-native={}", obj.display());
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    embed_windows_icon(&manifest);
    let locales_dir = manifest.join("i18n").join("locales");
    println!("cargo:rerun-if-changed={}", locales_dir.display());

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let po_root = out_dir.join("i18n_po");
    let _ = fs::remove_dir_all(&po_root);

    let mut locales: Vec<(String, PathBuf)> = fs::read_dir(&locales_dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| {
                    let path = entry.path();
                    if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                        let code = path.file_stem()?.to_string_lossy().into_owned();
                        Some((code, path))
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let rank = |code: &str| match code {
        "zh" => 0,
        "en" => 1,
        _ => 2,
    };
    locales.sort_by(|left, right| {
        rank(&left.0)
            .cmp(&rank(&right.0))
            .then_with(|| left.0.cmp(&right.0))
    });

    let mut table = String::from("pub static LOCALES: &[LocaleDef] = &[\n");
    for (code, path) in &locales {
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(path).unwrap_or_else(|error| {
            panic!("cannot read locale {}: {error}", path.display())
        });
        let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|error| {
            panic!("invalid locale JSON {}: {error}", path.display())
        });
        let name = value
            .get("name")
            .and_then(|item| item.as_str())
            .unwrap_or(code)
            .to_string();
        let messages = value
            .get("messages")
            .and_then(|item| item.as_object())
            .cloned()
            .unwrap_or_default();

        let lang_dir = po_root.join(code).join("LC_MESSAGES");
        fs::create_dir_all(&lang_dir).expect("create i18n output dir");
        let mut po = String::from(
            "msgid \"\"\nmsgstr \"\"\n\"Content-Type: text/plain; charset=UTF-8\\n\"\n\n",
        );
        if code != "zh" {
            let mut entries: Vec<_> = messages.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            for (key, value) in entries {
                if let Some(translation) = value.as_str() {
                    po.push_str(&format!(
                        "msgid \"{}\"\nmsgstr \"{}\"\n\n",
                        po_escape(key),
                        po_escape(translation)
                    ));
                }
            }
        }
        fs::write(lang_dir.join("ac-desktop-native.po"), po).expect("write po");
        table.push_str(&format!(
            "    LocaleDef {{ code: {:?}, name: {:?}, json: include_str!({:?}) }},\n",
            code,
            name,
            path.to_string_lossy()
        ));
    }
    table.push_str("];\n");
    fs::write(out_dir.join("locale_table.rs"), table).expect("write locale table");

    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations(&po_root)
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config)
        .expect("failed to compile Slint UI");
}

//! Language-pack interface.
//!
//! The JSON files in `i18n/locales/` are the single source of truth. `build.rs`
//! converts them into Slint gettext bundles (for `@tr()` in the UI) and into
//! the `LOCALES` table included below. This module is the runtime lookup used
//! by Rust-generated text (file types, toasts, history rows, ...), so both
//! halves of the app read the same language pack.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use serde::Deserialize;

pub struct LocaleDef {
    pub code: &'static str,
    pub name: &'static str,
    pub json: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/locale_table.rs"));

#[derive(Deserialize)]
struct LocaleFile {
    #[serde(default)]
    messages: HashMap<String, String>,
}

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static MAPS: OnceLock<Vec<HashMap<String, String>>> = OnceLock::new();

fn maps() -> &'static Vec<HashMap<String, String>> {
    MAPS.get_or_init(|| {
        LOCALES
            .iter()
            .map(|locale| {
                serde_json::from_str::<LocaleFile>(locale.json)
                    .map(|file| file.messages)
                    .unwrap_or_default()
            })
            .collect()
    })
}

pub fn locale_count() -> usize {
    LOCALES.len()
}

pub fn locale_code(index: usize) -> &'static str {
    LOCALES.get(index).map(|locale| locale.code).unwrap_or("zh")
}

pub fn locale_name(index: usize) -> &'static str {
    LOCALES.get(index).map(|locale| locale.name).unwrap_or("")
}

pub fn active_index() -> usize {
    ACTIVE.load(Ordering::Relaxed).min(LOCALES.len().saturating_sub(1))
}

pub fn set_active(index: usize) {
    if index < LOCALES.len() {
        ACTIVE.store(index, Ordering::Relaxed);
    }
}

pub fn find_locale(code: &str) -> Option<usize> {
    LOCALES
        .iter()
        .position(|locale| locale.code.eq_ignore_ascii_case(code))
}

pub fn active_code() -> &'static str {
    locale_code(active_index())
}

/// Translate a source string (Chinese is the source language). Unknown keys
/// fall back to the source so a partially translated language pack still works.
pub fn tr(source: &str) -> String {
    tr_for(active_index(), source)
}

/// Translate using a specific locale index without changing the active UI
/// language. Useful for tests and for previewing a language pack.
pub fn tr_for(index: usize, source: &str) -> String {
    if index == 0 {
        return source.to_string();
    }
    maps()
        .get(index)
        .and_then(|map| map.get(source))
        .cloned()
        .unwrap_or_else(|| source.to_string())
}

/// Translate a template with named `{name}` placeholders and fill them in.
pub fn tf(template: &str, args: &[(&str, String)]) -> String {
    let mut text = tr(template);
    for (name, value) in args {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

/// Apply the active language to Slint's bundled translations and ask all
/// `@tr()` bindings to re-evaluate. Must be called once a Slint context exists.
pub fn apply_to_slint() {
    let code = active_code();
    if let Err(error) = slint::select_bundled_translation(code) {
        eprintln!("cannot select bundled translation {code}: {error}");
    }
    slint::update_all_translations();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_locales_start_with_chinese_and_english() {
        assert_eq!(locale_code(0), "zh");
        assert_eq!(locale_name(0), "简体中文");
        let english = find_locale("en").expect("English language pack");
        assert_eq!(locale_name(english), "English");
        assert!(locale_count() >= 2);
    }

    #[test]
    fn english_pack_covers_core_static_and_dynamic_strings() {
        let english = find_locale("en").unwrap();
        assert_eq!(tr_for(english, "设置"), "Settings");
        assert_eq!(tr_for(english, "保存设置"), "Save settings");
        assert_eq!(tr_for(english, "已完成"), "Completed");
        assert_eq!(
            tr_for(english, "{count} 个项目 · {total}"),
            "{count} items · {total}"
        );
        // A key with no translation still falls back to the Chinese source.
        assert_eq!(tr_for(english, "未收录的测试文案"), "未收录的测试文案");
    }
}

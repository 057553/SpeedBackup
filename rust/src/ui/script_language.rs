//! Native output language selection.
use std::io::{self, Write};
fn selection<'a>(setting: &str, locale: &'a str) -> (&'static str, &'static str, &'a str, bool) {
    let tw = ("TW", "zh-TW", "zh-TW", false);
    let cn = ("CN", "zh-CN", "zh-CN", false);
    match setting {
        "0" => tw,
        "1" => cn,
        _ if [
            "zh-Hant", "zh_Hant", "zh-TW", "zh_TW", "zh-HK", "zh_HK", "zh-MO", "zh_MO",
        ]
        .iter()
        .any(|s| locale.starts_with(s)) =>
        {
            tw
        }
        _ if locale.starts_with("zh") => cn,
        _ => (
            "TW",
            "zh-TW",
            if locale.is_empty() || locale.chars().any(char::is_control) {
                "en-US"
            } else {
                locale
            },
            true,
        ),
    }
}

fn execute(args: &[String]) -> io::Result<()> {
    match args {
        [op, setting, socket] if op == "locale" => {
            let locale = if matches!(setting.as_str(), "0" | "1") {
                String::new()
            } else {
                crate::android_settings::locales(socket)
            };
            let (code, target, label, fallback) = selection(setting, &locale);
            writeln!(
                io::stdout().lock(),
                "{code}\t{target}\t{label}\t{}",
                u8::from(fallback)
            )
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
pub(super) fn run(args: &[String]) -> i32 {
    match execute(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("SCRIPT_LANGUAGE_FAILED {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locale_preserves_labels() {
        assert_eq!(selection("1", "zh-TW").0, "CN");
        assert_eq!(selection("0", "zh-CN").0, "TW");
        assert_eq!(selection("", "zh_Hant_HK").1, "zh-TW");
        assert_eq!(selection("", "zh-SG").1, "zh-CN");
        assert_eq!(selection("", "fr-FR").2, "fr-FR");
        assert_eq!(selection("", "").2, "en-US");
    }
}

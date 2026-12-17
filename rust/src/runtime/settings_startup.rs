//! Build the public configuration once and return a literal snapshot of the
//! bytes that were published. Inputs supplied by the launcher are defaults only.
use super::{publish, read, snapshot, Field, BACKUP_INSERTS, KNOWN};
use std::{env, fs, io, path::Path};

fn default_value(key: &str) -> &'static str {
    if let Some((_, _, default)) = BACKUP_INSERTS.iter().find(|(_, name, _)| *name == key) {
        return default;
    }
    match key {
        "Backup_Mode" | "backup_messages" | "backup_calllogs" => "1",
        "restore_allow_low_target_sdk"
        | "recovery_mode"
        | "media_recovery"
        | "restore_messages"
        | "restore_calllogs"
        | "setDisplayPowerMode"
        | "backup_media"
        | "Background_apps_ignore"
        | "blacklist_mode" => "0",
        "Compression_method" => "zstd",
        _ => "",
    }
}
fn normalize(key: &str, value: String) -> String {
    if value.is_empty() {
        return default_value(key).to_owned();
    }
    if matches!(
        key,
        "restore_messages"
            | "restore_calllogs"
            | "restore_allow_low_target_sdk"
            | "pc_auto_shutdown"
            | "notification_enable"
            | "Shell_LANG"
            | "setDisplayPowerMode"
            | "Backup_Mode"
            | "backup_media"
            | "backup_messages"
            | "backup_calllogs"
            | "Background_apps_ignore"
            | "blacklist_mode"
            | "Zstd_size_hint"
            | "remote_stream"
            | "remote_keep_local"
            | "remote_upload_per_app"
            | "recovery_mode"
            | "media_recovery"
    ) {
        match value.as_str() {
            "true" | "True" | "TRUE" => return "1".into(),
            "false" | "False" | "FALSE" => return "0".into(),
            _ => (),
        }
    }
    value
}

fn template(
    before: Option<&str>,
    mut inherited: impl FnMut(&str) -> io::Result<Option<String>>,
) -> io::Result<String> {
    let mut settings = std::collections::BTreeMap::new();
    if let Some(text) = before {
        for field in super::super::web_settings::parse_runtime(text)? {
            settings.insert(field.key, field.value);
        }
    }
    let mut fields = Vec::new();
    for key in KNOWN.split('|') {
        let value = match settings.remove(key) {
            Some(value) => value,
            None => inherited(key)?.unwrap_or_default(),
        };
        fields.push(Field {
            key: key.into(),
            value: normalize(key, value),
        });
    }
    let text = super::super::web_settings::serialize_fields(&fields)?;
    if text.len() > 262144 {
        return Err(io::Error::other("configuration limit"));
    }
    Ok(text)
}
fn inherited(key: &str) -> io::Result<Option<String>> {
    match env::var(key) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(io::Error::other("invalid UTF-8 setting")),
    }
}

pub(super) fn bootstrap(path: &Path, allow_create: bool) -> io::Result<String> {
    if !matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("backup_settings.json" | "backup_settings.conf")
    ) {
        return Err(io::Error::other("unexpected settings filename"));
    }
    let before = match fs::symlink_metadata(path) {
        Ok(md) if md.is_file() => Some(read(path)?),
        Err(e) if allow_create && e.kind() == io::ErrorKind::NotFound => None,
        _ => return Err(io::Error::other("expected regular settings file")),
    };
    let output = template(before.as_deref(), inherited)?;
    let values = snapshot(&output)?;
    if let Some(old) = before {
        publish(path, &old, &output)?;
    } else {
        super::super::publish_file::publish_bytes_guarded(
            output.as_bytes(),
            path,
            Some(0o600),
            false,
            &mut || match fs::symlink_metadata(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                _ => Err(io::Error::other("configuration appeared concurrently")),
            },
        )?;
    }
    Ok(values)
}

// The names are fixed here. Never use a caller-supplied string as an assignment target.
const EXTRA:&str="background_execution|USER_ID|user_id|path|path2|path3|_CONF_SRC_remote_stream|_remote_type_orig|remote_url|remote_user|remote_pass|_REMOTE_AUTO_RESOLVED|SCRIPT_LANG|APP_LABEL_LOCALE|Script_target_language";
pub(super) fn rollback() -> io::Result<String> {
    let mut result = String::new();
    for key in KNOWN.split('|').chain(EXTRA.split('|')) {
        if let Some(value) = inherited(key)? {
            result.push_str(&format!("{key}='{}'\n", value.replace('\'', "'\\''")));
        } else {
            result.push_str(&format!("unset {key}\n"));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_template_is_literal_and_idempotent() -> io::Result<()> {
        let sample = r#"{"Shell_LANG":"TRUE","remote_stream":"False","smb_remote_pass":"a'b\\$HOME","blacklist":["a","b"],"old_field":"retired","Zstd_threads":""}"#;
        let text = template(Some(sample), |key| {
            Ok((key == "user").then(|| "11".to_owned()))
        })?;
        assert_eq!(
            template(Some(&text), |_| Err(io::Error::other(
                "unexpected missing field"
            )))?,
            text
        );
        let values = snapshot(&text)?;
        for field in [
            "Shell_LANG='1'",
            "remote_stream='0'",
            "user='11'",
            "blacklist='a\nb'",
            "Zstd_threads='0'",
            r#"smb_remote_pass='a'\''b\$HOME'"#,
        ] {
            assert!(values.contains(field), "{field}");
        }
        assert!(!values.contains("old_field"));
        assert!(template(Some("{bad"), |_| Ok(None)).is_err());
        Ok(())
    }
    #[test]
    fn restore_never_creates_missing_settings() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("sb-settings-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let path = dir.join("backup_settings.json");
        assert!(bootstrap(&path, false).is_err());
        assert!(!path.exists());
        fs::write(&path, "{broken")?;
        assert!(bootstrap(&path, true).is_err());
        assert_eq!(read(&path)?, "{broken");
        fs::remove_dir_all(dir)
    }
}

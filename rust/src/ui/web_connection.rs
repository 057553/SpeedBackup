//! Connection-only commits preserve unrelated settings and reject concurrent edits.
use super::*;
pub(super) fn save(path: &Path, body: &str) -> io::Result<()> {
    let request: serde_json::Value = serde_json::from_str(body)?;
    let text = |key: &str| request[key].as_str().unwrap_or("");
    let protocol = text("protocol");
    if !matches!(protocol, "smb" | "webdav") {
        return Err(err("連線類型無效"));
    }
    let state = Session::new(path, false)?;
    if text("revision") != super::super::sha256_reader_hex(state.original.as_bytes())? {
        return Err(err("設定已變更，請重新開啟連線設定"));
    }
    let mut fields: serde_json::Value =
        serde_json::from_str(&super::super::web_settings::data(&state.original)?)?;
    let identity = text("identity");
    let preference = fields.as_array().is_some_and(|rows| {
        rows.iter()
            .any(|field| field["key"] == "remote_tracking_preference" && field["value"] == "auto")
    });
    let auto = preference
        && if protocol == "smb" {
            identity
                .strip_prefix("smb:")
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        } else {
            super::lan_discovery::valid_webdav_identity(identity, text("url"))
        };
    if preference
        && !auto
        && request["confirmedFixed"] != true
        && fields.as_array().is_some_and(|rows| {
            rows.iter().any(|f| {
                f["key"] == format!("remote_{protocol}_identity")
                    && f["value"].as_str().is_some_and(|v| !v.is_empty())
            })
        })
    {
        return Err(err("未確認設備識別，保留原自動追蹤設定"));
    }
    for field in fields.as_array_mut().ok_or_else(|| err("設定格式無效"))? {
        let key = field["key"].as_str().unwrap_or("");
        let value = if key == "remote_type" {
            Some(protocol)
        } else if key == "remote_address_mode" {
            Some(if auto { "auto" } else { "manual" })
        } else if key == format!("{protocol}_url") {
            Some(text("url"))
        } else if key == format!("{protocol}_remote_user") {
            Some(text("user"))
        } else if key == format!("{protocol}_remote_pass") {
            Some(text("password"))
        } else if key == format!("remote_{protocol}_identity") {
            Some(identity)
        } else {
            None
        };
        if let Some(value) = value {
            field["value"] = serde_json::json!(value);
        }
    }
    let body = fields
        .as_array()
        .ok_or(std::io::ErrorKind::InvalidData)?
        .iter()
        .map(|f| {
            Ok::<_, io::Error>(format!(
                "{}\t{}",
                f["key"].as_str().ok_or(std::io::ErrorKind::InvalidData)?,
                f["value"]
                    .as_str()
                    .ok_or(std::io::ErrorKind::InvalidData)?
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ))
        })
        .collect::<io::Result<Vec<_>>>()?
        .join("\n");
    let output = super::super::web_settings::edit(&state.original, &body)?;
    let output = if request["activateRemote"] == true {
        super::super::web_settings::set_backup_location(&output, "remote")?
    } else {
        output
    };
    let result = state.save_text(&output);
    let reason = if !preference {
        "disabled"
    } else if auto {
        "identified"
    } else if request["confirmedFixed"] == true {
        "route-confirmed"
    } else {
        "missing-identity"
    };
    ui_event("tracking-save",&format!("source=prompt protocol={protocol} preference={preference} tracking={auto} reason={reason} success={}",result.is_ok()));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_identity_cannot_disable_existing_tracking() {
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-fallback-{}",
            random_hex().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("backup_settings.json");
        for protocol in ["smb", "webdav"] {
            let prior=format!("remote_type={protocol}\nremote_address_mode=auto\nremote_tracking_preference=auto\nremote_{protocol}_identity=existing\n{protocol}_url=old\n{protocol}_remote_user=u\n{protocol}_remote_pass=p\n");
            fs::write(&path, &prior).unwrap();
            let revision = super::super::super::sha256_reader_hex(prior.as_bytes()).unwrap();
            let fallback = serde_json::json!({"protocol":protocol,"url":"http://192.168.1.2/","identity":"","confirmedFixed":false,"revision":revision});
            let error = save(&path, &fallback.to_string()).unwrap_err();
            assert!(error.to_string().contains("保留原自動追蹤"));
            assert_eq!(fs::read_to_string(&path).unwrap(), prior);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn connection_commit_preserves_other_fields_and_rejects_stale_revision() {
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-connection-{}",
            random_hex().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("backup_settings.json");
        let original="remote_type=webdav\nremote_address_mode=auto\nwebdav_url=''\nwebdav_remote_user=''\nwebdav_remote_pass=''\nuser=0\n# preserved\n";
        fs::write(&path, original).unwrap();
        let revision = super::super::super::sha256_reader_hex(original.as_bytes()).unwrap();
        let body=serde_json::json!({"protocol":"webdav","url":"http://192.168.1.2:8080/dav/","identity":"","user":"fixture","password":"testpass","revision":revision}).to_string();
        save(&path, &body).unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains("\"schema\": \"speedbackup.settings.v1\""));
        let values = super::super::super::web_settings::parse_runtime(&saved).unwrap();
        assert!(values.iter().any(|f| f.key == "user" && f.value == "0"));
        assert!(values
            .iter()
            .any(|f| f.key == "remote_address_mode" && f.value == "manual"));
        assert!(values
            .iter()
            .any(|f| f.key == "webdav_remote_pass" && f.value == "testpass"));
        assert!(save(&path, &body).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
        assert!(values
            .iter()
            .any(|f| f.key == "remote_tracking_preference" && f.value == "auto"));
        let mut fields = values;
        for field in &mut fields {
            if field.key == "remote_tracking_preference" {
                field.value = "manual".into();
            }
        }
        let saved = super::super::super::web_settings::serialize_fields(&fields).unwrap();
        fs::write(&path, &saved).unwrap();
        let revision = super::super::super::sha256_reader_hex(saved.as_bytes()).unwrap();
        let smb = serde_json::json!({"statusSearch":true,"protocol":"smb","url":"smb://192.168.1.2/share","identity":"smb:0123456789abcdef0123456789abcdef","user":"fixture","password":"testpass","revision":revision});
        save(&path, &smb.to_string()).unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        let fields = super::super::super::web_settings::parse_runtime(&updated).unwrap();
        assert!(fields
            .iter()
            .any(|f| f.key == "remote_address_mode" && f.value == "manual"));
        let mut fields = fields;
        for f in &mut fields {
            if f.key == "remote_tracking_preference" {
                f.value = "auto".into();
            }
        }
        let mut prior = super::super::super::web_settings::serialize_fields(&fields).unwrap();
        fs::write(&path, &prior).unwrap();
        for protocol in ["smb", "webdav"] {
            let mut req = smb.clone();
            if protocol == "webdav" {
                req["protocol"] = "webdav".into();
                req["url"] = "http://192.168.1.2:8080/dav/".into();
                req["identity"]=serde_json::json!({"scheme":"http","service":"test._webdav._tcp.local.","hostname":"nas.local."}).to_string().into();
            }
            for mode in ["auto", "manual"] {
                if mode == "manual" {
                    req["identity"] = "".into();
                    req["confirmedFixed"] = true.into();
                }
                req["revision"] = super::super::super::sha256_reader_hex(prior.as_bytes())
                    .unwrap()
                    .into();
                save(&path, &req.to_string()).unwrap();
                prior = fs::read_to_string(&path).unwrap();
                let rows = super::super::super::web_settings::parse_runtime(&prior).unwrap();
                assert!(rows
                    .iter()
                    .any(|f| f.key == "remote_tracking_preference" && f.value == "auto"));
                assert!(rows
                    .iter()
                    .any(|f| f.key == "remote_address_mode" && f.value == mode));
            }
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}

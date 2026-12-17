//! Package policy is independent of live admission and ownership of a freezer token.
fn off(value: &str) -> bool {
    matches!(
        value,
        "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
    )
}
pub(super) fn listed(list: &str, pkg: &str) -> bool {
    list.split_ascii_whitespace().any(|item| item == pkg)
}

pub(super) fn critical(p: &str) -> bool {
    matches!(
        p,
        "android"
            | "system"
            | "com.android.systemui"
            | "com.android.phone"
            | "com.android.server.telecom"
            | "com.android.nfc"
            | "com.android.bluetooth"
            | "com.android.shell"
            | "com.android.permissioncontroller"
            | "com.google.android.permissioncontroller"
            | "com.android.vending"
            | "com.google.android.gms"
            | "com.google.android.gsf"
    ) || p.starts_with("com.android.providers.")
}
pub(super) fn never(p: &str) -> bool {
    critical(p)
        || p.starts_with("com.android.launcher")
        || matches!(
            p,
            "com.google.android.apps.nexuslauncher"
                | "com.miui.home"
                | "com.sec.android.app.launcher"
                | "com.oppo.launcher"
                | "com.coloros.launcher"
                | "com.huawei.android.launcher"
                | "com.vivo.launcher"
        )
}
pub(super) fn home_or_ime(p: &str) -> bool {
    p.starts_with("com.android.launcher")
        || p.starts_with("com.baidu.input")
        || p.starts_with("com.sohu.inputmethod.sogou")
        || matches!(
            p,
            "com.google.android.apps.nexuslauncher"
                | "com.miui.home"
                | "net.oneplus.launcher"
                | "com.oppo.launcher"
                | "com.coloros.launcher"
                | "com.huawei.android.launcher"
                | "com.vivo.launcher"
                | "com.google.android.inputmethod.latin"
        )
}
pub(super) fn frozen_writer(pkg: &str, home: &str, ime: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    if pkg == home || pkg == ime {
        return true;
    }
    // A secondary launcher with a resolved, different default must pass
    // the ordinary stable-gone gate. Unknown or current roles stay protected.
    if pkg.starts_with("com.android.launcher") && home.contains('.') && !home.contains('/') {
        return false;
    }
    let keyboard = pkg == "com.google.android.inputmethod.latin"
        || pkg.starts_with("com.baidu.input")
        || pkg.starts_with("com.sohu.inputmethod.sogou");
    home_or_ime(pkg) && (!keyboard || ime.is_empty() || ime == "__unset__")
}
#[test]
fn writer_only_protects_the_selected_keyboard_or_unknown_default() {
    let a = "com.google.android.inputmethod.latin";
    let b = "com.sohu.inputmethod.sogou.xiaomi";
    for (pkg, other) in [(a, b), (b, a)] {
        assert!(!frozen_writer(pkg, "", other));
        assert!(frozen_writer(pkg, "", pkg));
        assert!(frozen_writer(pkg, pkg, other));
        assert!(frozen_writer(pkg, "", ""));
    }
    assert!(frozen_writer(
        "com.google.android.apps.nexuslauncher",
        "",
        ""
    ));
    let secondary = "com.android.launcher3";
    assert!(!frozen_writer(secondary, "com.miui.home", ""));
    for role in ["", "__unset__", secondary] {
        assert!(frozen_writer(secondary, role, ""));
    }
    assert!(!frozen_writer("com.fixture", "", ""));
}
pub(super) fn hard(p: &str, restore: bool) -> bool {
    matches!(
        p,
        "com.tencent.mm"
            | "com.tencent.mobileqq"
            | "com.tencent.tim"
            | "com.tencent.wework"
            | "com.eg.android.AlipayGphone"
            | "com.taobao.taobao"
            | "com.ss.android.ugc.aweme"
    ) || (restore && p == "com.google.android.googlequicksearchbox")
}
pub(super) fn classify(args: &[String]) -> Option<String> {
    let [pkg, restore, home, ime, use_home, use_ime, extra_fast, extra_risk, freeze, net, net_policy] =
        args
    else {
        return None;
    };
    let p = pkg.as_str();
    if p.is_empty()
        || !p
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_'))
    {
        return None;
    }
    let critical = critical(p);
    let never = never(p);
    let hard = hard(p, restore == "1");
    let home = p == home && !off(use_home);
    let ime = p == ime && !off(use_ime);
    let fast = p != "com.baidu.netdisk"
        && (hard || home || ime || p.starts_with("com.baidu.input") || listed(extra_fast, p));
    let risk = hard || listed(extra_risk, p);
    let protected = critical
        || risk
        || fast
        || home
        || ime
        || matches!(
            p,
            "com.google.android.inputmethod.latin"
                | "com.miui.home"
                | "net.oneplus.launcher"
                | "com.google.android.apps.nexuslauncher"
        )
        || p.starts_with("com.sohu.inputmethod.sogou")
        || p.starts_with("com.android.launcher");
    let block = !off(net)
        && match net_policy.as_str() {
            "all" | "full" | "on" | "enable" | "enabled" => true,
            "none" | "off" | "disable" | "disabled" => false,
            _ => risk,
        };
    let permitted =
        (!never || home || ime) && !off(freeze) && !matches!(freeze.as_str(), "none" | "disabled");
    let global = permitted
        && (hard
            || matches!(
                freeze.as_str(),
                "all" | "full" | "on" | "enable" | "enabled" | "1" | "true" | "TRUE"
            ));
    let mut flags = vec!["v1"];
    for (yes, name) in [
        (critical, "critical"),
        (never, "never"),
        (hard, "hard"),
        (home, "home"),
        (ime, "ime"),
        (risk, "risk"),
        (fast, "fast"),
        (protected, "protected"),
        (block, "net"),
        (global, "global"),
        (permitted && fast, "scope"),
        (permitted, "escalate"),
    ] {
        if yes {
            flags.push(name);
        }
    }
    Some(flags.join(" "))
}

pub(super) fn new_install(args: &[String]) -> bool {
    matches!(args,[toggle,stage,installed,existing,confirmed,visible] if !off(toggle) && stage=="restore_app_scope" && installed=="1" && !matches!(existing.as_str(),"1"|"true"|"TRUE"|"yes"|"YES") && matches!(confirmed.as_str(),"true"|"1") && visible=="1")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_exceptions_and_scope() {
        let mut input = [
            "com.google.android.googlequicksearchbox",
            "0",
            "",
            "",
            "1",
            "1",
            "",
            "",
            "auto",
            "1",
            "smart",
        ]
        .map(String::from);
        let has = |a: &[String], s: &str| classify(a).is_some_and(|v| listed(&v, s));
        assert!(!has(&input, "hard"));
        input[1] = "1".into();
        for key in ["hard", "risk", "global", "net", "protected"] {
            assert!(has(&input, key))
        }
        input[0] = "com.baidu.netdisk".into();
        input[6] = input[0].clone();
        assert!(!has(&input, "fast"));
        input[0] = "com.miui.home".into();
        input[8] = "all".into();
        assert!(!has(&input, "global") && !has(&input, "escalate"));
        input[2] = input[0].clone();
        assert!(has(&input, "global") && has(&input, "home"));
        input[8] = "off".into();
        assert!(!has(&input, "scope") && !has(&input, "escalate"));
        input[0] = "com.example".into();
        input[8] = "auto".into();
        input[6] = "com.example.extra com.example2".into();
        assert!(!has(&input, "fast"));
        input[7] = "com.example".into();
        assert!(has(&input, "net") && !has(&input, "scope"));
    }
    #[test]
    fn confirmed_fresh_install_required() {
        let mut a = ["1", "restore_app_scope", "1", "0", "true", "1"].map(String::from);
        assert!(new_install(&a));
        for (i, bad) in ["off", "backup_app_scope", "0", "yes", "unknown", "0"]
            .into_iter()
            .enumerate()
        {
            let prev = std::mem::replace(&mut a[i], bad.into());
            assert!(!new_install(&a));
            a[i] = prev;
        }
    }
}

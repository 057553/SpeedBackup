"""Exercise the production Rust partial-profile merge."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

from archive_attempt_test import ROOT


class PartialProfileTest(unittest.TestCase):
    def test_partial_profile(self):
        src = (ROOT / 'rust/src/storage/profile.rs').read_text(encoding='utf-8')
        # Compile the real ordered JSON representation and pure merge with the
        # host rustc. Android libc and the Android applet binary are not required.
        value = src[src.index('#[derive(Clone, Debug)]'):src.index('#[path = "json_parse.rs"]')]
        methods = src[src.index('impl V {'):src.index('fn alt(')]
        merge = src[src.index('fn merge_published_fields('):src.index('fn stage_published_fields(')]
        self.assertIn('Some("stage-published-fields") if args.len() == 8', src)
        checks = r'''
fn field(s: &str) -> V { V::String(s.into()) }
fn map(v: &[(&str, V)]) -> V {
    V::Object(v.iter().map(|(k,v)| (k.to_string(),v.clone())).collect())
}
fn fixture(new: bool) -> V {
    let version=if new {"new"} else {"old"};
    let bytes=if new {"20"} else {"10"};
    let app=map(&[("PackageName",field("com.q.app")),("apk_version",field(version)),
                  ("keystore",field(if new {"true"} else {"false"})),("app_state",field(version))]);
    let mut data=map(&[("Size",field(bytes)),("change_fingerprint",field(version)),("custom",field(version))]);
    if !new {data.put("archive_input_bytes",field("10"));}
    map(&[("Q",app),("user",data.clone()),("user_de",data),("Backup time",field(version))])
}
fn f<'a>(doc: &'a V,k: &str,v: &str)->Option<&'a str>{ doc.get(k)?.get(v)?.text() }
fn main() {
    let old=fixture(false); let new=fixture(true);
    let partial=merge_published_fields(old.clone(),&new,"Q","com.q.app"," apk user_de").unwrap();
    assert_eq!(f(&partial,"Q","apk_version"),Some("new")); assert_eq!(f(&partial,"Q","keystore"),Some("false"));
    assert_eq!(f(&partial,"Q","app_state"),Some("old")); assert_eq!(partial.get("Backup time").unwrap().text(),Some("old"));
    assert_eq!(partial.get("user").unwrap().emit(false,0),old.get("user").unwrap().emit(false,0));
    assert_eq!(f(&partial,"user_de","Size"),Some("20"));assert_eq!(f(&partial,"user_de","custom"),Some("old"));
    assert_eq!(f(&partial,"user_de","change_fingerprint"),Some("new"));assert_eq!(f(&partial,"user_de","archive_input_bytes"),None);
    let only_user=merge_published_fields(old.clone(),&new,"Q","com.q.app","user").unwrap();
    assert_eq!(f(&only_user,"Q","keystore"),Some("true"));assert_eq!(f(&only_user,"Q","apk_version"),Some("old"));
    for bad in ["","apk timeline","key/../../other"] {
        assert!(merge_published_fields(old.clone(),&new,"Q","com.q.app",bad).is_err());
    }
    assert!(merge_published_fields(obj(),&new,"Q","com.q.app","apk").is_err());
    assert!(merge_published_fields(old.clone(),&new,"Q","other.app","apk").is_err());
    let mut dup=old.clone(); if let V::Object(v)=&mut dup {v.push(("Q".into(),obj()));}
    assert!(merge_published_fields(dup,&new,"Q","com.q.app","apk").is_err());
}
'''
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            source = tmp / 'fixture.rs'
            exe = tmp / ('fixture.exe' if os.name == 'nt' else 'fixture')
            source.write_text(value + methods + merge + checks, encoding='utf-8')
            subprocess.run(['rustc', '--edition', '2021', '-A', 'dead_code', str(source), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

if __name__ == '__main__':
    unittest.main()

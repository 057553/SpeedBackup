from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
def inventory_cases():
    header = "RESTORE_MAPS_1\t0\n"
    rows = "com.fixture.one\t12345\t9007199254740993\ncom.fixture.two\t-1\t2\ncom.fixture.three\t12347\t-1\n"
    valid = header + rows + "END_RESTORE_MAPS_1\t3\n"
    cases = {
        "valid": (valid, "", True),
        "leading_zero_user": (valid, "", True),
        "unowned_directory": (valid, "", False),
        "mismatched_directory": (valid, "", False),
        "invalid_user": (valid, "", False),
        "stage_failure": (valid, "", False),
        "transport_failure": (valid, "", False),
        "wrong_user": (valid.replace("MAPS_1\t0", "MAPS_1\t10"), "", False),
        "missing_header": (rows + "END_RESTORE_MAPS_1\t3\n", "", False),
        "missing_footer": (header + rows, "", False),
        "wrong_count": (valid.replace("MAPS_1\t3", "MAPS_1\t4"), "", False),
        "duplicate": (header + rows + rows + "END_RESTORE_MAPS_1\t6\n", "", False),
        "extra_footer": (valid + "END_RESTORE_MAPS_1\t3\n", "", False),
        "after_footer": (valid + "com.extra\t10\t20\n", "", False),
        "invalid_uid": (valid.replace("12345", "1x"), "", False),
        "negative_uid": (valid.replace("12345", "-2"), "", False),
        "invalid_version": (valid.replace("9007199254740993", "1e9"), "", False),
        "extra_column": (valid.replace("12345\t", "12345\textra\t"), "", False),
        "invalid_package": (valid.replace("com.fixture.one", "../escape"), "", False),
        "embedded_nul": (valid.replace("com.fixture.one", "com.fixture.\0one"), "", False),
        "empty": (header + "END_RESTORE_MAPS_1\t0\n", "", False),
        "no_uid": (header + "com.fixture.one\t-1\t1\nEND_RESTORE_MAPS_1\t1\n", "", False),
        "no_version": (header + "com.fixture.one\t1\t-1\nEND_RESTORE_MAPS_1\t1\n", "", False),
        "native_parser_failure": (valid, "", False),
        "publish_failure": (valid, "", False),
        "partial_publish": (valid, "", False),
        "old_dex_format": ('{"packageName":"com.fixture.one","uid":12345}\n', "", False),
    }
    return cases


def test_maps():
    cases = inventory_cases()
    with tempfile.TemporaryDirectory(prefix="sb-inventory-ci-") as temporary:
        assert Path(temporary).resolve().parent == Path(tempfile.gettempdir()).resolve()
        for name, (fixture, injection, expected) in cases.items():
            folder = Path(temporary) / name
            folder.mkdir()
            (folder / "input").write_bytes(fixture.encode())
            if name in ("publish_failure", "partial_publish"):
                (folder / (".pkg_uid" if name == "publish_failure" else ".pkg_ver")).mkdir()
            if name == "stage_failure":
                (folder / "stage").touch()
            if name == "native_parser_failure":
                (folder / "input").write_bytes(b"\xff")
            result = subprocess.run([os.environ["INVENTORY_FIXTURE"],"publish",str(folder),name],
                                    capture_output=True, timeout=20)
            assert (result.returncode == 0) == expected, (name, result.returncode, result.stderr)
            paths = [folder / filename for filename in (".pkg_uid", ".pkg_ver", ".installed_pkgs")]
            if expected:
                assert paths[0].read_text() == "com.fixture.one\t12345\ncom.fixture.three\t12347\n"
                assert paths[1].read_text() == "com.fixture.one\t9007199254740993\ncom.fixture.two\t2\n"
                assert paths[2].read_text() == "com.fixture.one\ncom.fixture.two\ncom.fixture.three\n"
            else:
                assert all(not path.is_file() for path in paths), name
            assert not (folder / "stage").is_dir(), name
    return len(cases)


def test_backup_maps():
    valid = ("BACKUP_MAPS_1\t10\n"
             "com.a\t1012345\t9007199254740993\t/base path/base.apk\t/base path/split.apk\n"
             "com.b\t-1\t0\nandroid\t1000\t-1\t/system/framework/framework-res.apk\n"
             "END_BACKUP_MAPS_1\t3\n")
    with tempfile.TemporaryDirectory(prefix="sb-backup-inventory-") as temporary:
        for name, data in {"valid": valid, "truncated": valid.rsplit("END_", 1)[0],
                           "wrong_user": valid.replace("_1\t10", "_1\t0"),
                           "malformed_path": valid.replace("/base path/base", "relative/base"),
                           "legacy_dex": '{"packageName":"com.a"}\n'}.items():
            folder = Path(temporary) / name
            folder.mkdir()
            (folder / "input").write_text(data,encoding="utf8",newline="\n")
            result = subprocess.run([os.environ["INVENTORY_FIXTURE"],"publish",str(folder),"backup"], timeout=20)
            assert (result.returncode == 0) == (name=="valid"), name
            if name=="valid":
                assert (folder / ".pkg_uid").read_text() == "com.a\t1012345\nandroid\t1000\n"
                assert (folder / ".pkg_ver").read_text() == "com.a\t9007199254740993\ncom.b\t0\n"
                assert (folder / ".pkg_apk_paths").read_text() == (
                    "com.a\t/base path/base.apk\ncom.a\t/base path/split.apk\nandroid\t/system/framework/framework-res.apk\n")
            else:
                assert not list(folder.glob(".pkg_*"))


def test_restore_preflight_order():
    batch = (ROOT / "rust/src/tasks/restore_batch.rs").read_text(encoding="utf8")
    workflow = "".join(batch[batch.index("fn workflow("):].split()).replace(",)", ")")
    steps = ["installer::recover(", "restore_selection::select(", "installer::prepare(", "execute(job,", "prepare(job,raw,", "apps(job,", "process_helpers::frozen(", "flush(job)", "blocks::release_all(", "guard::after_state(job,false)", "guard::after_state(job,true)", "system_session::restore_system("]
    offsets = [workflow.index(step) for step in steps]
    assert offsets == sorted(offsets), list(zip(steps, offsets))
    assert "restore_old_process_exit_unconfirmed" in workflow[offsets[6]:offsets[7]]
    return len(steps)


def test_package_lookup_index():
    with tempfile.TemporaryDirectory(prefix="sb-package-index-") as temporary:
        folder = Path(temporary)
        def row(key, action, reason):
            return "\t".join(["1", "app", key] + [""] * 21 + [action, reason])
        rows = [row("package", "apkAction", "apkReason"), row("com.app.z", "", "missing action"),
                row("com.app", "skip", "first"), row("com.app", "install", "duplicate"),
                row("com.app_a", "install", ""), row("android", "skip", "dotless"),
                "2\tapp\tcom.short", row("com.final", "install", "no trailing newline")]
        (folder / ".restore_package_compare_map.tsv").write_bytes("\n".join(rows).encode())
        (folder / ".installed_pkgs").write_bytes(b"com.app\ncom.app\ncom.app.z\ncom.app_a\nandroid\n001\n")
        def indexed(name, kind):
            result = subprocess.run([os.environ["INVENTORY_FIXTURE"], "package-lookup-index",
                                     str(folder / name), kind], check=True, capture_output=True, text=True)
            return result.stdout.splitlines()
        assert indexed(".restore_package_compare_map.tsv", "plan") == [
            "com.app\tskip\tfirst", "com.app.z\t\tmissing action", "com.app_a\tinstall\t",
            "com.final\tinstall\tno trailing newline", "com.short\t\t"]
        assert indexed(".installed_pkgs", "installed") == ["com.app\t", "com.app.z\t", "com.app_a\t"]


def test_parallel_restore_receipts():
    """Run the actual restore worker predicates on the host."""
    def source(file, start, end):
        raw = (ROOT / "rust/src" / file).read_text("utf8")
        a = raw.index(start)
        return raw[a:raw.index(end, a)]
    body = """
use std::{collections::HashSet, path::Path, fs, io};
type Result<T> = io::Result<T>;
fn invalid() -> io::Error { io::ErrorKind::InvalidData.into() }
mod workflow {
    pub fn read_regular(path:&std::path::Path)->std::io::Result<std::fs::File>{
        std::fs::File::open(path)
    }
}
"""
    body += source("runtime/workflow.rs", "fn wave_conflict(", "// Both admission")
    body += source("tasks/ownership.rs", "fn owns(", "fn decimal(")
    body += source("tasks/restore_finish.rs", "pub(super) fn failures(", "#[cfg(test)]").replace("pub(super) ", "")
    body += r"""
fn main()->io::Result<()>{
    let root=std::env::current_dir()?;
    let job=root.join("local-restore/1");
    fs::create_dir_all(&job)?;
    let name=job.to_str().unwrap();
    assert!(owns(&root,&job,name,"1"));
    assert!(!owns(&root,&job,name,"2"));
    assert!(!owns(&root,&job,name,"01"));
    assert!(!owns(&root,&root,name,"1"));
    assert!(wave_conflict("u123 pother", "u123 papp"));
    assert!(wave_conflict("d33:456", "u1 papp d33:456"));
    assert!(!wave_conflict("u12 d33:45 pother", "u123 d33:456 papp"));
    let receipt=job.join("payload.result");
    assert!(failures(&job,0).is_err());
    for bad in ["0", "0\n1\n", "-1\n", "00\n"]{
        fs::write(&receipt,bad)?;
        assert!(failures(&job,0).is_err());
    }
    fs::write(&receipt,"0\n")?;
    assert_eq!(failures(&job,0)?,0);
    assert!(failures(&job,143).is_err());
    Ok(())
}
"""
    with tempfile.TemporaryDirectory(prefix="sb-pool-") as folder:
        exe = Path(folder) / "restore-pool.exe"
        subprocess.run(["rustc", "--edition=2021", "-", "-o", exe], input=body.encode(), check=True)
        subprocess.run([exe], cwd=folder, check=True)


def inventory_tools(folder):
    """Compile the production map parser and publisher with a local inventory source."""
    def extract_rust(mod,name):
     s=(ROOT / ('rust/src/'+mod+'.rs')).read_text('utf8')
     return re.search(r'(?ms)^(?:pub\(crate\) )?fn '+name+r'\(.*?^}',s)[0]+'\n'
    s='use std::{fs::{self,File},io::{self,BufRead,BufReader,BufWriter,Write},collections::{HashSet,BTreeSet},path::Path};\n'
    # Use the real Unix publisher where available. The Windows host only
    # stages new files in a private fixture directory before publish_maps.
    # The standalone rustc fixture has no Cargo library dependency. Reuse
    # the native flags (including their architecture guards) from lib.rs.
    native = (ROOT / "rust/src/lib.rs").read_text(encoding="utf8")
    flags = re.findall(
        r"(?m)^#\[cfg\([^\n]+\)\]\npub const O_(?:NOFOLLOW|DIRECTORY)_NATIVE: i32 = 0o[0-7]+;",
        native,
    )
    if len(flags) != 4:
        raise RuntimeError("Native open flags missing from the inventory fixture")
    s += "extern crate self as speedbackup_native_rs;\n" + "\n".join(flags) + "\n"
    publisher = (ROOT / "rust/src/storage/publish_file.rs").as_posix()
    s += f'#[cfg(unix)] mod speedscan {{ #[path = r#"{publisher}"#] pub mod publish_file; }}\n'
    s += r"""
#[cfg(windows)]
mod speedscan {
    pub mod publish_file {
        use std::{fs, io::{self, Write}, path::Path};
        pub fn publish_bytes_guarded(bytes: &[u8], path: &Path, mode: Option<u32>,
            preserve: bool, guard: &mut dyn FnMut() -> io::Result<()>) -> io::Result<u64> {
            assert_eq!(mode, Some(0o600));
            assert!(!preserve);
            guard()?;
            fs::File::create_new(path)?.write_all(bytes)?;
            Ok(bytes.len() as u64)
        }
    }
}
"""
    for mod,names in [('runtime/process_helpers','read_stdin_lines_lossy is_valid_android_pkg included_in_plain_inventory cmd_pkg_list_validate'),('runtime/shell_helpers','is_lookup_index_pkg file_has_exact_line package_lookup_index count_noncomment count_nonempty is_inventory_pkg_name is_uint_or_neg1 prepare_inventory_maps inventory_text')]:
     for name in names.split():s+=extract_rust(mod,name)
    s+=extract_rust('storage/restore_inventory','owned_root')
    s+=extract_rust('storage/restore_inventory','publish_maps').replace('shell_helpers::inventory_text','inventory_text')
    s+='''fn fixture(root:&Path,case:&str)->io::Result<()>{
        let backup=case=="backup";
        let user=match case{"invalid_user"=>"invalid","leading_zero_user"=>"000","backup"=>"10",_=>"0"};
        let user=user.parse::<u32>().map_err(io::Error::other)?.to_string();
        if !owned_root(root,if case=="unowned_directory"{"0"}else{"1"},if case=="mismatched_directory"{"/other"}else{root.to_str().ok_or(io::ErrorKind::InvalidData)?}) || case=="transport_failure"{
            return Err(io::ErrorKind::InvalidData.into())
        }
        let stage=root.join("stage");
        fs::create_dir(&stage)?;
        let result=fs::read_to_string(root.join("input")).and_then(|raw|publish_maps(&raw,&user,&stage,root,backup));
        fs::remove_dir_all(&stage)?;
        result
    }
    '''
    s+='''fn main(){
    let a:Vec<_>=std::env::args().skip(1).collect();
    let code=match a[0].as_str(){
    "publish"=>i32::from(fixture(Path::new(&a[1]),&a[2]).is_err()),
    "prepare-inventory-maps"=>i32::from(prepare_inventory_maps(Path::new(&a[1]),&a[2],Path::new(&a[3]),&a[4]).is_err()),
    "pkg-list-validate"=>cmd_pkg_list_validate(&a[1..]),
    "count-noncomment"|"count-nonempty"=>{
     let counter=if a[0]=="count-noncomment"{count_noncomment}else{count_nonempty};
     match counter(Path::new(&a[1])){Ok(n)=>{println!("{n}");0},Err(_)=>1}
    },
    "package-lookup-index"=>match package_lookup_index(Path::new(&a[1]),&a[2]){Ok(rows)=>{for row in rows{println!("{row}");}0},Err(_)=>1},
    "file-has-exact-line"=>i32::from(!file_has_exact_line(Path::new(&a[1]),&a[2..]).unwrap_or(false)),
    other=>{eprintln!("unavailable: {other}");2}
    };
    std::process::exit(code)
    }'''

    binary = folder / ("inventory.exe" if os.name == "nt" else "inventory")
    subprocess.run(["rustc","--edition","2021","-","-o",str(binary)],input=s.encode(),check=True)
    env = folder / "fixture-env"
    env.write_text('_inventory_native() { "$INVENTORY_FIXTURE" "$@"; }\n_speedscan_cmd() { _inventory_native "$@"; }\n', encoding="utf8",newline="\n")
    os.environ["BASH_ENV"] = env.as_posix()
    os.environ["INVENTORY_FIXTURE"] = binary.as_posix()


def test_restore_callbacks():
    assert not (ROOT / "tools/tools.sh").exists()
    rust = (ROOT / "rust/src/tasks/restore.rs").read_text(encoding="utf8")
    rust += (ROOT / "rust/src/tasks/extract.rs").read_text(encoding="utf8")
    rust += (ROOT / "rust/src/tasks/restore_finish.rs").read_text(encoding="utf8")
    rust += (ROOT / "rust/src/tasks/restore_batch.rs").read_text(encoding="utf8")
    rust += (ROOT / "rust/src/tasks/install.rs").read_text(encoding="utf8")
    rust += (ROOT / "rust/src/storage/restore_selection.rs").read_text(encoding="utf8")
    for path in ("tasks/ownership.rs", "tasks/external.rs", "storage/post_state.rs"):
        rust += (ROOT / "rust/src" / path).read_text(encoding="utf8")
    events = set(re.findall(r'"(r-[a-z-]+)"', rust))
    assert not events, events


def main():
    test_restore_callbacks()
    test_backup_maps()
    count = test_maps()
    order_cases = test_restore_preflight_order()
    test_package_lookup_index()
    test_parallel_restore_receipts()
    print(f"PASS {count} inventory cases, {order_cases} restore preflight cases, package lookup indexes and parallel restore checks")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sb-inventory-native-") as folder:
        inventory_tools(Path(folder))
        main()

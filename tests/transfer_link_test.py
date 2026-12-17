"""Run on a connected Android test phone: python tests/transfer_link_test.py SERIAL.
No root, network requests, or changes to device settings.
"""
import pathlib
import subprocess
import sys

SCRIPT = r'''
set -e
cd "$tmp"
_speed_debug_log_path(){ echo "$tmp/$1"; }
_speed_debug_log(){ :; }
_speedscan_cmd(){ "$tmp/speednative" speedscan "$@"; }
echoRgb(){ :; }
if _speedscan_cmd smb-runtime write-check "$tmp" "$tmp" "$tmp/smbclient" smb://fixture/share "" -N "$tmp/conf" "$$" "" "" Backup_zstd_0 "$tmp" "$tmp/remote_smb_write_precheck.log"; then exit 10; fi
grep -q 'stage=mkdir rc=0 reason=output_match' remote_smb_write_precheck.log
grep -q NT_STATUS_ACCESS_DENIED remote_smb_write_precheck.log
if grep -q sample-secret remote_smb_write_precheck.log; then exit 11; fi
_speedscan_cmd smb-runtime classify <<< 'NT_STATUS_OBJECT_NAME_COLLISION making remote directory \Backup_zstd_0' || exit 12
events(){
    { cat; echo __complete__; } | _speedscan_cmd transfer-link-events wlan2 12:34:56:78:90:ab 100 105
}
e=$(print -r -- '98.1 I hostapd : wlan2: AP-DISABLED
101.1 I hostapd : wlan20: AP-DISABLED
102.1 I hostapd : wlan2: AP-STA-DISCONNECTED 12:34:56:78:90:ac' | events)
[[ "$e" = 'none_seen none_seen none_seen' ]] || exit 13
e=$(print -r -- '101.1 I hostapd : wlan2: AP-STA-DISCONNECTED 12:34:56:78:90:ab
102.1 I hostapd : wlan2: AP-STA-CONNECTED 12:34:56:78:90:ab
103.1 I hostapd : wlan2: AP-DISABLED
104.1 I hostapd : wlan2: AP-ENABLED' | events)
[[ "$e" = 'restarted rejoined none_seen' ]] || exit 14
e=$(print -r -- '101.1 I hostapd : wlan2: AP-DISABLED' | _speedscan_cmd transfer-link-events wlan2 '' 100 105)
[[ -z "$e" ]] || exit 15
echo PASS
'''

if __name__ == "__main__":
    body = SCRIPT
    import re
    import tempfile
    adb = ["adb", "-s", sys.argv[1]]
    binary = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path(__file__).resolve().parents[1] / "tools/speednative"
    tmp = subprocess.check_output(adb + ["shell", "mktemp", "-d", "/data/local/tmp/sb-link.XXXXXXXX"]).decode().strip()
    if not re.fullmatch(r"/data/local/tmp/sb-link\.[A-Za-z0-9]{8}", tmp):
        raise RuntimeError("invalid fixture workspace")
    try:
        with tempfile.TemporaryDirectory() as local:
            mock = pathlib.Path(local) / "smbclient"
            mock.write_bytes(b"#!/system/bin/sh\ncat >/dev/null\nprint -r -- 'NT_STATUS_ACCESS_DENIED making remote directory \\Backup_zstd_0'\nprint -r -- 'password=sample-secret'\n")
            for path in (binary, mock):
                subprocess.run(adb + ["push", str(path), tmp + "/" + path.name], check=True)
                subprocess.run(adb + ["shell", "chmod", "700", tmp + "/" + path.name], check=True)
            subprocess.run(adb + ["shell", "-T", "sh"], input=("tmp="+tmp+"\n"+body).encode("utf8"), check=True)
    finally:
        subprocess.run(adb + ["shell", "rm", "-rf", "--", tmp], check=True)

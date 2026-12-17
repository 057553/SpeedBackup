"""Exercise native stream watcher on Android; no backup data touched."""
import argparse, pathlib, re, subprocess, uuid
root = pathlib.Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser()
p.add_argument('--adb', default='C:/platform-tools/adb.exe')
p.add_argument('--serial', required=True)
p.add_argument('--long-seconds', type=int, default=2)
p.add_argument('--binary',type=pathlib.Path,default=root/'tools/speednative')
a = p.parse_args()
remote = '/data/local/tmp/sb-progress-test-'+uuid.uuid4().hex
script = 'TEST_SECONDS='+str(max(2,a.long_seconds))+'\n' + r"""
fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=$((fail+1)); fi; }
remote_type=webdav
SPEED_DEBUG_RUN_READY=0
TMPDIR=$1
ln -s speednative "$1/eventwait"
EVENT_EVENTWAIT_BIN="$1/eventwait"
_speed_debug_log_path() { echo "$progress_path"; }
_speed_debug_log() { :; }
_speed_time_refresh() { :; }
run_job() {
    rm -f "$TMPDIR/.remote_stream_fatal"
    sleep "$TEST_SECONDS" & child=$!
    read -r stat <"/proc/$child/stat" || return 1
    set -- ${stat##*) }
    _WEBDAV_PROC_STARTTIME_RET=${20}
    "$EVENT_EVENTWAIT_BIN" stream-job "$child" "$_WEBDAV_PROC_STARTTIME_RET" "$TMPDIR/.remote_stream_fatal" upload regression "$progress_path" \
        "${SPEEDBACKUP_STREAM_PIPELINE_IDLE_MS:-auto}" "$SPEEDBACKUP_STREAM_PIPELINE_WEBDAV_IDLE_MS" "$SPEEDBACKUP_REMOTE_STREAM_EVENTWAIT_TIMEOUT_MS" 0 30000
    rc=$?
    wait "$child" 2>/dev/null || true
}
SPEEDBACKUP_STREAM_PIPELINE_WEBDAV_IDLE_MS=250
SPEEDBACKUP_REMOTE_STREAM_EVENTWAIT_TIMEOUT_MS=$((TEST_SECONDS*1000+10000))
progress_path=/dev/null
run_job
check disabled-log '[ "$rc" = 0 ]'
SPEEDBACKUP_FILES="$1"
resolved="$1/webdav_daemon_info.log"
: > "$resolved"
progress_path=$resolved
rm "$resolved"
( sleep .2; : > "$resolved" ) & logger=$!
run_job
wait "$logger"
check delayed-log '[ "$rc" = 125 ]'
run_job
check valid-log '[ "$rc" = 125 ]'
SPEEDBACKUP_STREAM_PIPELINE_IDLE_MS=25000
run_job
check explicit-timeout-preserved '[ "$rc" = 0 ]'
unset SPEEDBACKUP_STREAM_PIPELINE_IDLE_MS
rm "$resolved"
mkdir "$resolved"
run_job
check directory-rejected '[ "$rc" = 0 ]'
progress_path=/dev/null
run_job
check live-child-with-disabled-logs '[ "$rc" = 0 ]'
# The generic native watcher still accepts /dev/null; production stream jobs
# now reject it. Keep this control case to demonstrate the original failure.
sleep 2 & child=$!
echo "$child" > "$1/pids"
"$1/speednative" eventwait pipeline-watch "$1/pids" - /dev/null 250 5000 old-behavior
rc=$?
wait "$child"
check original-false-idle-reproduced '[ "$rc" = 125 ]'
exit "$fail"
"""
cmd = [a.adb, '-s', a.serial]
subprocess.run(cmd+['shell','mkdir',remote],check=True)
try:
    subprocess.run(cmd+['push',str(a.binary),remote+'/speednative'],check=True,stdout=subprocess.DEVNULL)
    subprocess.run(cmd+['shell','chmod','700',remote+'/speednative'],check=True)
    run=subprocess.run(cmd+['shell','sh','-s','--',remote],input=script.encode(),stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    print(run.stdout.decode(errors='replace'))
    raise SystemExit(run.returncode)
finally:
    # Only the UUID-owned fixture directory, never production data.
    assert re.fullmatch('/data/local/tmp/sb-progress-test-[a-f0-9]{32}',remote)
    subprocess.run(cmd+['shell','rm','-rf',remote],check=True)

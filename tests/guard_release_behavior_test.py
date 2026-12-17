"""Host behavior test of the production release orchestrator (requires JDK).
Run: python -m unittest discover -s tests -p guard_release_behavior_test.py
"""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
JAVA = ROOT / 'dex/app/src/main/java/com/xayah/dex'

STUBS = r'''
package com.xayah.dex;
class ProcessObserverUtil {
 static String[] samples; static int reads;
 static String wchanStatus(int u,String p,String e) { return e.equals("frozen") ? "CGFREEZER_WCHAN_DONE ok=false\n" : samples[reads++]; }
 static String stopAsync(int t,int u,String p) { return "PROCESS_OBSERVER_DONE "; }
 static String topStatus(int u) { return ""; }
 static String foregroundStatus(int u,String[] p,int n) { return ""; }
 static boolean resumePausedPids(int u,String p,String s) { return true; }
}
class CgroupFreezeUtil {
 static int corrections; static boolean stopOk; static boolean restoreScope = true;
 static class FreezeSession { String owner=restoreScope?"restore_app_scope":"backup_app_scope"; }
 static FreezeSession releaseScope(int t,int u,String p){return new FreezeSession();}
 static boolean onlyPreservedFreezes(FreezeSession scope,String w){return false;}
 static String correctiveThawPackage(FreezeSession scope,String w,int t,boolean checkOnly){return "";}
 static String refreshPrimaryAppScopePackageFreeze(int u,String p,String r,int t) { return ""; }
 static String stop(int t,int u,String p) { return new OperationResult("cgroup-stop",stopOk).token(t).restoration(stopOk,stopOk).appendTo(""); }
 static String correctiveThawPackage(int u,String p,int t) { corrections++; return "THAW_UID\n"; }
 static String restorePersistedPackage(int u,String p,String r) { return new OperationResult("cgroup-restore-package",true).restoration(true,true).appendTo(""); }
}
class UidNetworkBlockUtil {
 static String stop(int t,int u,String p) { return new OperationResult("uidnet-stop",true).token(t).restoration(true,true).appendTo(""); }
 static String restorePersistedPackage(int u,String p,String r) { return ""; }
}
class GuardReleaseBehavior {
 static final String BAD="CGFREEZER_WCHAN_DONE ok=false reason=expect_mismatch\n";
 static final String GOOD="CGFREEZER_WCHAN_DONE ok=true unknown=0\n";
 static void check(boolean expected,int budget,int corrections,boolean stopOk,String... samples) {
  ProcessObserverUtil.samples=samples; ProcessObserverUtil.reads=0;
  CgroupFreezeUtil.corrections=0; CgroupFreezeUtil.stopOk=stopOk;
  String out=BackupGuardRelease.release(new String[]{"backupGuardRelease","0","com.test.app","1","2","3","1000",""+budget,"-","1","700","0"});
  if(OperationResult.isOk(out,"backup-guard-release")!=expected || CgroupFreezeUtil.corrections!=corrections || ProcessObserverUtil.reads!=samples.length) throw new AssertionError(out);
  if(!expected && !out.contains("cgroupOk=false")) throw new AssertionError(out);
 }
 public static void main(String[] args) {
  check(true,1,1,true,BAD,GOOD);
  check(false,1,1,true,BAD,BAD);
  check(false,2,2,true,BAD,BAD,BAD);
  check(true,2,2,true,BAD,BAD,GOOD);
  check(false,0,0,true,BAD);
  check(false,1,1,false,BAD,BAD,BAD);
  check(true,1,1,false,BAD,BAD,GOOD); // fresh sample confirms successful persisted rescue
  check(true,1,0,true,"CGFREEZER_WCHAN_DONE ok=true unknown=1\n");
  check(false,1,0,true,"PROCESS_OBSERVER_WCHAN_ERROR reason=native_response\n");
  CgroupFreezeUtil.restoreScope=false;
  check(true,2,0,true,BAD); // externally frozen PID is restored to its original state
  check(false,2,0,false,BAD); // a failed token restore cannot be overridden by observation
 }
}
'''

class GuardReleaseBehaviorTest(unittest.TestCase):
    def test_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            stub = directory / 'GuardReleaseBehavior.java'
            stub.write_text(STUBS, encoding='utf-8')
            subprocess.run(['javac', '-d', tmp, str(JAVA / 'OperationResult.java'),
                            str(JAVA / 'BackupGuardRelease.java'), str(stub)], check=True)
            subprocess.run(['java', '-cp', tmp, 'com.xayah.dex.GuardReleaseBehavior'], check=True)

    def test_late_callback_requires_departure_and_native_acknowledgment(self):
        freezer = (JAVA / 'CgroupFreezeUtil.java').read_text(encoding='utf-8')
        start = freezer.index('    static synchronized boolean observeDepartedBackupPid(')
        end = freezer.index('    static synchronized String observePrimaryUidBound(', start)
        methods = freezer[start:end].replace('"/proc/"', '"fixture/"')
        daemon = (JAVA / 'DaemonBootstrap.java').read_text(encoding='utf-8')
        proc_stat = daemon[daemon.index('final class ProcStat {'):]
        harness = r'''
import java.io.File;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

class DepartedObserverBehavior {
    static String owner = "backup_app_scope";
    static boolean nativeObserver = true;
    static String reply = "COVERED";
    static int dispatched;
    static int warnings;
    static String expectedEvent = "death";

    record FreezeSession(String owner, boolean nativeUidObserver) {}

    static List<FreezeSession> activePrimaryAppScopeSessions(int user, String pkg, int token) {
        return List.of(new FreezeSession(owner, nativeObserver));
    }

    static String observePrimaryUidEvent(int user, String pkg, int uid, int pid, String event) {
        if (user != 0 || !pkg.equals("com.fixture") || uid != 10001 || pid != 7 || !event.equals(expectedEvent))
            throw new AssertionError("incorrect reconciliation request");
        dispatched++;
        return reply;
    }

    static void writePrimaryIntegrityMarker(int user, String pkg, String reason, boolean warning) {
        if (!warning || !reason.equals("observer-refresh-pending"))
            throw new AssertionError("must not poison primary scope for pending backup refresh");
        warnings++;
    }

    static void check(boolean expected, int expectedCalls) {
        dispatched = 0;
        if (observeDepartedBackupPid(0, "com.fixture", 10001, 7) != expected || dispatched != expectedCalls)
            throw new AssertionError("result or dispatch mismatch: " + reply + "/" + dispatched);
    }

    public static void main(String[] args) throws Exception {
        Path stat = Path.of("fixture/7/stat");
        Files.createDirectories(stat.getParent());
        check(true, 1);
        for (String state : List.of("Z", "X", "x")) {
            Files.writeString(stat, "7 (name) extra) " + state + " 1 2 3 4");
            check(true, 1);
        }
        reply = "INVALIDATED"; check(true, 1);
        reply = "RESCAN"; check(false, 1);
        reply = "HARD"; check(false, 1);
        reply = "COVERED";
        owner = "restore_app_scope"; check(false, 0);
        owner = "backup_app_scope"; nativeObserver = false; check(false, 0);
        nativeObserver = true;
        for (String state : List.of("S", "R", "D", "T")) {
            Files.writeString(stat, "7 (live) " + state + " 1 2 3 4");
            check(false, 0);
        }
        Files.writeString(stat, "malformed"); check(false, 0);
        expectedEvent = "refresh";
        reply = "RESCAN";
        if (!reconcileBackupObserverRefresh(0, "com.fixture", 10001, 7).equals("RESCAN") || warnings != 1)
            throw new AssertionError("pending refresh did not produce an advisory record");
        reply = "COVERED";
        if (!reconcileBackupObserverRefresh(0, "com.fixture", 10001, 7).equals("COVERED") || warnings != 1)
            throw new AssertionError("verified coverage should not create a warning");
        owner = "restore_app_scope";
        dispatched = 0;
        if (!reconcileBackupObserverRefresh(0, "com.fixture", 10001, 7).equals("HARD") || dispatched != 0)
            throw new AssertionError("restore must keep its original strict refresh rule");
    }
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / 'DepartedObserverBehavior.java'
            source.write_text(harness + methods + '\n}\n' + proc_stat, encoding='utf-8')
            subprocess.run(['javac', source.name], cwd=tmp, check=True)
            subprocess.run(['java', 'DepartedObserverBehavior'], cwd=tmp, check=True)

    def test_new_v1_receipt_uses_exact_managed_group(self):
        java = (JAVA / 'CgroupFreezeUtil.java').read_text(encoding='utf-8')
        methods = java[java.index('    private static String managedV1Receipt('):
                       java.index('    private static boolean isOwnedV1PidFrozen(')]
        methods += java[java.index('    private static String valueOfKey('):
                        java.index('    private static int parseInt(')]
        harness = r'''
class ReceiptTest {
    public static void main(String[] args) {
        String group = "/sys/fs/cgroup/freezer/speedbackup_frozen_7/";
        String row = "CGFREEZER_FREEZE_DONE ok=true backend=v1 pid=7 path=/sys/fs/cgroup/freezer/cgroup.procs groupState=" + group + "freezer.state";
        if (!(group + "cgroup.procs").equals(managedV1Receipt(row, 7))) throw new AssertionError();
        for (String bad : new String[]{row.replace("pid=7","pid=70"), row.replace("ok=true","ok=false"),
                row.replace("backend=v1","backend=v2"), row.replace("frozen_7","frozen_8")}) {
            if (managedV1Receipt(bad, 7) != null) throw new AssertionError(bad);
        }
    }
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / 'ReceiptTest.java'
            source.write_text(harness + methods + '\n}\n', encoding='utf-8')
            subprocess.run(['javac', source.name], cwd=tmp, check=True)
            subprocess.run(['java', 'ReceiptTest'], cwd=tmp, check=True)

    def test_native_backup_fast_dispatch_releases_global_monitor(self):
        freezer = (JAVA / 'CgroupFreezeUtil.java').read_text(encoding='utf-8')
        start = freezer.index('    static String observeBackupProcessFast(')
        end = freezer.index('    static synchronized String observePrimaryUid(', start)
        harness = r'''
import java.util.List;

class CgroupFreezeUtil {
    static boolean primaryIntegrityPoisoned, nativeOwner = true, temporaryRestore;
    static String owner = "backup_app_scope";
    static int requests, targetFreezes;
    static String outcome = "COVERED";
    static boolean ownedFrozen = true;

    static class AudioPlaybackGuard {
        static boolean blocks(int user, String pkg) { return false; }
    }

    static class OperationResult {
        static boolean isOk(String result, String kind) {
            return result.equals("ok") && kind.equals("cgroup-refresh");
        }
    }

    static String refreshPrimaryAppScopePackageFreeze(int user, String pkg, String reason, int timeout, int pid) {
        if (user != 0 || !pkg.equals("com.fixture") || pid != 7 || !reason.equals("native-leaf-event-bound"))
            throw new AssertionError("event refresh did not preserve exact PID");
        targetFreezes++;
        return "ok";
    }

    static boolean isOwnedPidFrozen(int user, String pkg, int pid) { return ownedFrozen; }
    static class FreezeEntry {
        int pid;
        long procStartTime;
    }

    static int renameSignals, accountingHints;
    static int observedUid = 10001; static int readStatusUid(int pid) { return observedUid; }
    static int mainHints;
    static class RenameWatcher {
        boolean writeHint(int pid, long birth) {
            if (Thread.holdsLock(CgroupFreezeUtil.class) || pid != 7 || birth != -10001L)
                throw new AssertionError("invalid framework hint");
            mainHints++;
            return true;
        }
        boolean requestWatch(int pid, long birth) {
            if (Thread.holdsLock(CgroupFreezeUtil.class) || pid != 7 || birth != 0)
                throw new AssertionError("accounting hint blocked or claimed a birth");
            accountingHints++;
            return true;
        }
        void awaitRename(int pid, long birth, long deadline) throws InterruptedException {
            if (Thread.holdsLock(CgroupFreezeUtil.class) || pid != 7 || birth != 42)
                throw new AssertionError("rename waited under global lock or on stale birth");
            renameSignals++;
        }
    }

    static class FreezeSession {
        int observedUid;
        RenameWatcher renameObserver = new RenameWatcher();
        final String owner;
        final boolean nativeUidObserver;
        final int token;
        final int userId = 0;
        final String packageName = "com.fixture";
        boolean activePrimary = true, nativeV1Observer, nativeV2LeafObserver, respawnGuard = temporaryRestore;
        final List<FreezeEntry> entries = List.of();

        FreezeSession(String owner, boolean nativeUidObserver, int token) {
            this.owner = owner;
            this.nativeUidObserver = nativeUidObserver;
            this.token = token;
        }
    }

    static final java.util.Map<Integer, FreezeSession> SESSIONS = new java.util.HashMap<>();
    static boolean isV1BackupScope(FreezeSession session) { return session.nativeV1Observer; }
    static long procStartTime(int pid) { return 42; }
    static String cmdline = "com.fixture";
    static String readProcCmdline(int pid) { return cmdline; }
    static class android {
        static class os { static class SystemClock {
            static long elapsedRealtime() { return System.nanoTime() / 1000000L; }
            static long elapsedRealtimeNanos() { return System.nanoTime(); }
        } }
        static class util { static class Log { static void i(String tag, String line) {} } }
    }
    static int v1TargetFreezes;
    static boolean raceV2;
    static String refreshPrimaryAppScopePackageFreezeLocked(int user, String pkg, String reason, int timeout,
                                                           int pid, boolean exactV1Observer, long birth) {
        if (birth != 42) return "stale";
        if (!Thread.holdsLock(CgroupFreezeUtil.class) || !exactV1Observer || pid != 7)
            throw new AssertionError("v1 targeted dispatch did not preserve scope ownership");
        v1TargetFreezes++;
        return "ok";
    }

    static List<FreezeSession> activePrimaryAppScopeSessions(int user, String pkg, int skipToken) {
        if (Thread.holdsLock(CgroupFreezeUtil.class)) throw new AssertionError("event token lookup held global monitor");
        return List.of(new FreezeSession(owner, nativeOwner, 1337));
    }

    static long ownedV1KillBirth(int token, int uid, int pid) {
        throw new AssertionError("bound callback used V1 death ownership");
    }

    static String sendPrimaryUidEvent(int user, String pkg, int uid, int pid, String event, int token, long ownedBirth) {
        if (Thread.holdsLock(CgroupFreezeUtil.class)) throw new AssertionError("monitor held across native IPC");
        if (raceV2 && "refresh".equals(event)) {
            if (pid != 7 || token != 1337 || uid != 10001 || ownedBirth != -1)
                throw new AssertionError("lost scope on v2 revalidation");
            return "INVALIDATED";
        }
        if (user != 0 || !pkg.equals("com.fixture") || uid != 10001 || pid != 7
                || !"bound".equals(event) || token != 1337 || ownedBirth != -1) throw new AssertionError("invalid native ownership");
        requests++;
        return outcome;
    }

    public static void main(String[] args) {
        String statLine = "7 (a ) b) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 123456 0";
        if (startFromStat(statLine) != 123456 || startFromStat("7 (b) R") != -1
                || startFromStat(statLine.replace("123456", "123X")) != -1
                || realUidFromStatus("Name: x\nUid:\t10201 10202 10203 10204") != 10201
                || realUidFromStatus("Uid: 0 0 0 0") != 0 || realUidFromStatus("Uid:\n12") != -1
                || realUidFromStatus("BadUid: 1") != -1 || realUidFromStatus("Uid: 2147483648") != -1)
            throw new AssertionError("proc field parsing");
        if (positiveDecimal("pid=23 ", 4, 6) != 23 ||
                positiveDecimal("9223372036854775807", 0, 19) != Long.MAX_VALUE)
            throw new AssertionError("valid event number");
        for (String bad : new String[]{"", "0", "-1", "+2", "3 ", "9223372036854775808"})
            if (positiveDecimal(bad, 0, bad.length()) != -1) throw new AssertionError(bad);
        if (!"COVERED".equals(observeBackupProcessFast(0, "com.fixture", 10001, 7, "bound")))
            throw new AssertionError("backup callback not dispatched");
        outcome = "TARGET";
        if (!"COVERED".equals(observeBackupProcessFast(0, "com.fixture", 10001, 7, "bound")) || targetFreezes != 1)
            throw new AssertionError("native request did not freeze exactly once");
        ownedFrozen = false;
        if (!"RESCAN".equals(observeBackupProcessFast(0, "com.fixture", 10001, 7, "bound")) || targetFreezes != 2)
            throw new AssertionError("unconfirmed exact freeze was treated as coverage");
        owner = "restore_app_scope";
        checkRejected(7);
        temporaryRestore = true;
        if (nativeBackupObserverToken(0, "com.fixture") != 1337)
            throw new AssertionError("temporary restore guard missing exact events");
        temporaryRestore = false;
        checkRejected(7);
        owner = "backup_app_scope";
        nativeOwner = false;
        checkRejected(7);
        nativeOwner = true;
        checkRejected(-1);
        primaryIntegrityPoisoned = true;
        checkRejected(7);
        primaryIntegrityPoisoned = false;
        FreezeSession v1 = new FreezeSession(owner, true, 1337);
        v1.nativeV1Observer = true;
        SESSIONS.put(v1.token, v1);
        ownedFrozen = true;
        if (!"COVERED".equals(observeBackupProcessFast(0, "com.fixture", 10001, 7, "bound"))
                || v1TargetFreezes != 1 || requests != 3)
            throw new AssertionError("v1 exact refresh used redundant observer IPC");
        cmdline = "<pre-initialized>";
        hintMainBirth(0, "com.fixture", 10001, 7);
        hintMainBirth(0, "com.fixture", 110001, 7);
        hintMainBirth(0, "com.fixture", 10001, 0);
        if (mainHints != 1 || v1TargetFreezes != 1)
            throw new AssertionError("framework hint crossed users or caused a freeze");
        int[] prepared = {0};
        if (observeLeafProcessHint(0, "com.fixture", 7, () -> {
            if (accountingHints != 1 || Thread.holdsLock(CgroupFreezeUtil.class))
                throw new AssertionError("v1 preparation preceded Rust hint or held the session lock");
            prepared[0]++;
        }) || prepared[0] != 1 || v1TargetFreezes != 1 || accountingHints != 1)
            throw new AssertionError("unready hint reached worker");
        synchronized (CgroupFreezeUtil.class) {
            if (observeExactBackupPidLocked(0, "com.fixture", 7, 1337, 41))
                throw new AssertionError("stale rename receipt accepted");
            if (!observeExactBackupPidLocked(0, "com.fixture", 7, 1337, 42) || v1TargetFreezes != 2)
                throw new AssertionError("rename birth not forwarded");
        }
        ownedFrozen = false;
        if (reconcileBoundRename(0, "com.fixture", 10001, 7) || renameSignals != 1)
            throw new AssertionError("v1 rename alone must not certify suspension");
        ownedFrozen = true;
        if (!reconcileBoundRename(0, "com.fixture", 10001, 7) || renameSignals != 2)
            throw new AssertionError("v1 verified receipt missed after rename");
        renameSignals = 0;
        v1.nativeV1Observer = false;
        v1.nativeV2LeafObserver = true;
        if (observeLeafProcessHint(0, "com.fixture", 7) || accountingHints != 2)
            throw new AssertionError("v2 hint must supply birth hint without asserting coverage");
        ownedFrozen = false;
        if (reconcileBoundRename(0, "com.fixture", 10001, 7) || renameSignals != 1)
            throw new AssertionError("rename notification accepted without a receipt");
        ownedFrozen = true;
        if (!reconcileBoundRename(0, "com.fixture", 10001, 7) || renameSignals != 2)
            throw new AssertionError("verified receipt missed after rename");
        observedUid = 0;
        if (reconcileBoundRename(0, "com.fixture", 10001, 7, true) || renameSignals != 3)
            throw new AssertionError("pre-specialization start claimed a frozen receipt");
        observedUid = 10002;
        if (reconcileBoundRename(0, "com.fixture", 10001, 7, true) || renameSignals != 3)
            throw new AssertionError("unrelated UID requested a rename");
        observedUid = 10001;
        raceV2 = true;
        if (!"INVALIDATED".equals(observeBackupProcessFast(0, "com.fixture", 10001, 7, "bound"))
                || v1TargetFreezes != 2 || targetFreezes != 2)
            throw new AssertionError("v2 transient argv led to a package scan or false success");
    }

    static void checkRejected(int pid) {
        if (observeBackupProcessFast(0, "com.fixture", 10001, pid, "bound") != null || requests != 3)
            throw new AssertionError("ineligible callback ran fast path");
    }
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / 'CgroupFreezeUtil.java'
            guard = freezer[freezer.index('    private static boolean usesLeafEvents('):freezer.index('    private static void startBackupEventSources(')]
            parser = freezer[freezer.index('    private static long positiveDecimal('):
                             freezer.index('    private static void readRenameEvents(')]
            source.write_text(harness + guard + parser + freezer[start:end] + '\n}\n', encoding='utf-8')
            subprocess.run(['javac', source.name], cwd=tmp, check=True)
            subprocess.run(['java', 'CgroupFreezeUtil'], cwd=tmp, check=True)

    def test_provider_event_wait(self):
        observer = (JAVA / 'ProcessObserverUtil.java').read_text(encoding='utf-8')
        start = observer.index('        private final Object providerSignal')
        end = observer.index('        synchronized void reconcileAfterGap', start)
        wait = observer[start:end].replace('android.os.SystemClock.elapsedRealtime()',
                                          '(System.nanoTime() / 1000000L)')
        harness = r'''
import java.util.concurrent.atomic.*;
class ProviderEvents {
    AtomicBoolean running = new AtomicBoolean(true), gapPending = new AtomicBoolean(false);
    AtomicInteger actions = new AtomicInteger(1), matches = new AtomicInteger(), nativeLogdMatches = new AtomicInteger();
    boolean nativeLogdEnabled, subscriptionChecked;
    NativeLogdObserver nativeLogdObserver;
    static class NativeLogdObserver {
        AtomicBoolean active = new AtomicBoolean(true), eventGap = new AtomicBoolean();
        AtomicInteger reconnects = new AtomicInteger();
    }
''' + wait + r'''
    public static void main(String[] args) throws Exception {
        ProviderEvents p = new ProviderEvents();
        p.subscriptionChecked = true;
        if (!p.awaitProvider(false,0,0,1)) throw new AssertionError();
        long start = System.nanoTime();
        if (!p.awaitProvider(true,0,0,1) || System.nanoTime()-start < 349000000L)
            throw new AssertionError("quiet window shortened");
        Thread event = new Thread(() -> {
            synchronized(p.providerSignal) {
                p.matches.incrementAndGet();
                p.signalProvider();
            }
        });
        synchronized(p.providerSignal) {
            event.start();
            if (p.awaitProvider(true,0,0,1)) throw new AssertionError("missed process");
        }
        event.join();
        p.nativeLogdEnabled = true;
        if (p.awaitProvider(true,1,0,1)) throw new AssertionError("missing reader");
        p.nativeLogdObserver = new NativeLogdObserver();
        p.nativeLogdObserver.eventGap.set(true);
        if (p.awaitProvider(true,1,0,1)) throw new AssertionError("gap");
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / 'ProviderEvents.java'
            source.write_text(harness, encoding='utf-8')
            subprocess.run(['javac', source.name], cwd=tmp, check=True)
            subprocess.run(['java', 'ProviderEvents'], cwd=tmp, check=True, timeout=10)

    def test_uid_only_death_keeps_backup_observer_fast_path(self):
        observer = (JAVA / 'ProcessObserverUtil.java').read_text(encoding='utf-8')
        start = observer.index('        void onProcessEvent(')
        end = observer.index('        private String observeBackupProcessFast(', start)
        callback = observer[start:end].replace('android.os.SystemClock.elapsedRealtime()', '1L')
        harness = r'''
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

class ObserverIdentityBehavior {
    void signalProvider() {}
    final AtomicBoolean running = new AtomicBoolean(true);
    final AtomicInteger events = new AtomicInteger();
    final AtomicInteger matches = new AtomicInteger();
    final int targetUid = 10001, userId = 0;
    final String packageName = "com.fixture";
    long firstProcessMatchMs;
    boolean callbacksReady = true, fastPathPoisoned;
    int nativeCalls, fallbackCalls, gapCount;

    int userIdFromUid(int uid) { return uid / 100000; }
    String readCmdline(int pid) { return pid > 0 ? packageName : ""; }
    boolean isProcessDiedCallback(String callback) { return "onProcessDied".equals(callback); }
    String sanitize(String text) { return text; }
    void logLine(String line) {}
    void markGapDuringBootstrap() { gapCount++; }
    boolean nativeCoveredEvent(String outcome) { return "COVERED".equals(outcome); }

    String observeBackupProcessFast(int pid, int uid, String event) {
        if (!callbacksReady || pid <= 0 || fastPathPoisoned) return null;
        nativeCalls++;
        return "COVERED";
    }

    void performAction(String callback, int pid, int uid, String processName, String priorObservation) {
        fallbackCalls++;
        if (isProcessDiedCallback(callback) && pid <= 0) fastPathPoisoned = true;
    }

    public static void main(String[] args) {
        ObserverIdentityBehavior observer = new ObserverIdentityBehavior();
        observer.onProcessEvent("onProcessDied", 0, 10001, "dead", "true", 4);
        observer.onProcessEvent("onProcessDied", -1, 10001, "dead", "true", 4);
        observer.onProcessEvent("onProcessDied", 7, 10001, "dead", "true", 4);
        observer.onProcessEvent("onForegroundActivitiesChanged", 8, 10001, "foreground", "true", 1);
        if (observer.nativeCalls != 2 || observer.fallbackCalls != 0 || observer.fastPathPoisoned)
            throw new AssertionError("UID-only death reached native fallback or disabled later PID events");
        observer.callbacksReady = false;
        observer.onProcessEvent("onProcessDied", 0, 10001, "dead", "true", 4);
        if (observer.gapCount != 1 || observer.fallbackCalls != 0)
            throw new AssertionError("bootstrap reconciliation was lost");
    }
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / 'ObserverIdentityBehavior.java'
            source.write_text(harness + callback + '\n}\n', encoding='utf-8')
            subprocess.run(['javac', source.name], cwd=tmp, check=True)
            subprocess.run(['java', 'ObserverIdentityBehavior'], cwd=tmp, check=True)

    def test_logd_bound_dispatch_is_independent_of_inflight_start(self):
        observer = (JAVA / 'ProcessObserverUtil.java').read_text(encoding='utf-8')
        start = observer.index('        private static ThreadPoolExecutor eventExecutor(')
        end = observer.index('        final Object transportLock', start)
        harness = r'''
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

class ObserverDispatchBehavior {
    static class CgroupFreezeUtil {
        static final ThreadLocal<Boolean> prioritized = ThreadLocal.withInitial(() -> false);
        static void prioritizeLeafEventThread() { prioritized.set(true); }
    }
    final AtomicBoolean active = new AtomicBoolean(true);
    final CountDownLatch startEntered = new CountDownLatch(1);
    final CountDownLatch releaseStart = new CountDownLatch(1);
    final CountDownLatch boundDelivered = new CountDownLatch(1);
    final CountDownLatch gapDelivered = new CountDownLatch(1);
    final CountDownLatch errorReconciled = new CountDownLatch(1);
    final AtomicBoolean simulateExit = new AtomicBoolean(true);
    final ExecutorService startEvents = eventExecutor("start", 1, 1, new ThreadPoolExecutor.AbortPolicy());
    final ExecutorService boundEvents = eventExecutor("bound", 1, 1, new ThreadPoolExecutor.AbortPolicy());
    final ExecutorService gapEvents = eventExecutor("gap", 1, 1, new ThreadPoolExecutor.DiscardPolicy());
    final Session session = new Session();

    String valueOfLineKey(String line, String key) {
        return line.substring(line.indexOf('=') + 1);
    }

    class Session {
        void signalProvider() {}
        final AtomicBoolean running = new AtomicBoolean(true);
        void logLine(String msg) {
            if (!msg.contains("LOGD_EVENT_FAILED")) throw new AssertionError(msg);
        }
        void reconcileAfterGap(String reason) {
            if (reason.equals("logd-event-failed")) errorReconciled.countDown();
            if (CgroupFreezeUtil.prioritized.get()) throw new AssertionError("gap thread boosted");
            if ("logd-queue-overflow".equals(reason)) gapDelivered.countDown();
        }
        void onNativeLogdLine(String line) {
            if (CgroupFreezeUtil.prioritized.get()) throw new AssertionError("observer thread boosted");
            if (line.endsWith("am_proc_bound")) {
                if (simulateExit.getAndSet(false)) throw new IllegalStateException("proc entry disappeared");
                boundDelivered.countDown();
                return;
            }
            startEntered.countDown();
            try {
                if (!releaseStart.await(5, TimeUnit.SECONDS))
                    throw new AssertionError("start handler not released");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public static void main(String[] args) throws Exception {
        ObserverDispatchBehavior fixture = new ObserverDispatchBehavior();
        try {
            fixture.dispatchLogdLine("CGFREEZER_LOGD_EVENT type=am_proc_start");
            if (!fixture.startEntered.await(2, TimeUnit.SECONDS))
                throw new AssertionError("start handler not reached");
            fixture.dispatchLogdLine("CGFREEZER_LOGD_EVENT type=am_proc_start");
            fixture.dispatchLogdLine("CGFREEZER_LOGD_EVENT type=am_proc_start");
            if (!fixture.gapDelivered.await(2, TimeUnit.SECONDS) || fixture.releaseStart.getCount() != 1)
                throw new AssertionError("overflow blocked the reader or skipped reconciliation");
            fixture.dispatchLogdLine("CGFREEZER_LOGD_EVENT type=am_proc_bound");
            if (!fixture.errorReconciled.await(2, TimeUnit.SECONDS))
                throw new AssertionError("observer failure must trigger reconciliation");
            fixture.dispatchLogdLine("CGFREEZER_LOGD_EVENT type=am_proc_bound");
            if (!fixture.boundDelivered.await(2, TimeUnit.SECONDS) || fixture.releaseStart.getCount() != 1)
                throw new AssertionError("bound waited on the start handler");
        } finally {
            fixture.releaseStart.countDown();
            fixture.startEvents.shutdownNow();
            fixture.boundEvents.shutdownNow();
            fixture.gapEvents.shutdownNow();
        }
    }
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / 'ObserverDispatchBehavior.java'
            source.write_text(harness + observer[start:end] + '\n}\n', encoding='utf-8')
            subprocess.run(['javac', source.name], cwd=tmp, check=True)
            subprocess.run(['java', 'ObserverDispatchBehavior'], cwd=tmp, check=True)

class ObserverPolicyTest(unittest.TestCase):
    def test_default_stop_and_explicit_respawn_guard(self):
        observer = (JAVA / 'ProcessObserverUtil.java').read_text(encoding='utf-8')
        controller = (ROOT / 'rust/src/runtime/controller.rs').read_text(encoding='utf-8')
        guard = (ROOT / 'rust/src/guard/guard_orchestrator.rs').read_text(encoding='utf-8')
        policy = guard[guard.index('impl Policy {'):guard.index('fn inactive(')]
        self.assertIn('acquire(job,self.pkg,self.label,"app",stage,kind)', ''.join(guard.split()).replace(',)', ')'))
        self.assertIn('_ => "guard-stop".into()', policy)
        self.assertIn('_ if batch && restore => "guard-stop:nologd".into()', policy)
        self.assertNotIn('"guard-stop-restricted"', policy)
        self.assertNotIn('"guard-stop-appops"', policy)
        self.assertIn('cgroupFallbackInstantKill = true;', observer)
        self.assertIn('CgroupFreezeUtil.killPackage(userId, packageName, -1', observer)
        self.assertIn('"respawn-guard")?', ''.join(guard.split()).replace(',)', ')'))
        self.assertIn('ifprotect{"protect-writes"}', ''.join(guard.split()).replace(',)', ')'))
        self.assertNotIn('startIntegratedWakeBlockIfNeeded', observer)
        self.assertNotRegex(observer, r'AppWakeBlockUtil\.(?:start|hold)\(')
        self.assertNotRegex((JAVA / 'HiddenApiUtil.java').read_text(encoding='utf-8'), r'appWakeBlock(?:Start|Hold)')
        self.assertNotIn('_action="guard-stop-restricted"', controller)
        self.assertNotIn('_action="guard-stop-appops"', controller)
        self.assertIn('AppWakeBlockUtil.restorePersistedObserverToken(', observer)


class DaemonReadTest(unittest.TestCase):
    def test_interleaved_completion_does_not_forget_another_birth(self):
        src = (JAVA / 'CgroupFreezeUtil.java').read_text(encoding='utf-8')
        fields = src[src.index('        private final int[] completedPid'):src.index('        // Only the reader thread touches')]
        publish = src[src.index('        synchronized void publish('):src.index('        synchronized boolean requestWatch(')]
        code = 'class CompletionTest {\n' + fields + publish + '''
    public static void main(String[] args) {
        CompletionTest w = new CompletionTest();
        w.publish(7, 41);
        w.publish(8, 50);
        if (!w.completed(7,41) || !w.completed(8,50) || w.completed(7,42)
                || w.completed(0,0)) throw new AssertionError();
        for (int n=0; n<100; n++) w.publish(8,50);
        if (!w.completed(7,41)) throw new AssertionError();
        for (int n=100; n<132; n++) w.publish(n,n);
        if (w.completed(7,41) || !w.completed(131,131)) throw new AssertionError();
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / 'CompletionTest.java'
            file.write_text(code, encoding='utf-8')
            subprocess.run(['javac', file.name], cwd=tmp, check=True)
            subprocess.run(['java', 'CompletionTest'], cwd=tmp, check=True)


    def test_main_frame_reuse_matches_daemon_protocol(self):
        src = (JAVA / 'CgroupFreezeUtil.java').read_text(encoding='utf-8')
        start = src.index('    private static int putAscii(')
        end = src.index('    private static NativeRun runNativeDaemonCommand(', start)
        code = 'class FrameTest {\n' + src[start:end] + r'''
    public static void main(String[] args) {
        byte[] frame = new byte[256];
        for (int n : new int[]{Integer.MAX_VALUE, 7, 0, Integer.MIN_VALUE}) {
            String pkg = n == Integer.MAX_VALUE ? "a." + "b".repeat(126) : "a.b";
            long birth = n == 7 ? 1 : Long.MAX_VALUE;
            for (boolean v1 : new boolean[]{true, false}) {
                int length = encodeMainFrame(frame, pkg, n, 1000, n, birth, n, v1);
                String expected = "FREEZE_PKG_REFRESH " + pkg + " " + n + " 1000 " + n
                    + " " + birth + " " + n + (v1 ? " observer-main-v1\n" : " observer-main-v2\n");
                String actual = new String(frame, 0, length, java.nio.charset.StandardCharsets.US_ASCII);
                if (!expected.equals(actual)) throw new AssertionError(actual);
            }
        }
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / 'FrameTest.java'
            file.write_text(code, encoding='utf-8')
            subprocess.run(['javac', file.name], cwd=tmp, check=True)
            subprocess.run(['java', 'FrameTest'], cwd=tmp, check=True)

    def test_fragmented_and_oversized_leaf_receipts(self):
        src = (JAVA / 'CgroupFreezeUtil.java').read_text(encoding='utf-8')
        start = src.index('            byte[] buf =', src.index('private static NativeRun runNativeDaemonCommand('))
        end = src.index('            NativeRun r =', start)
        code = '''
import java.io.*;
class DaemonReadTest {
    static int read(InputStream in) throws IOException {
''' + src[start:end] + '''
        return total;
    }

    public static void main(String[] args) throws Exception {
        for (int size : new int[]{0, 1, 4095, 4096, 4097, 262144, 262145}) {
            InputStream fragments = new ByteArrayInputStream(new byte[size]) {
                public int read(byte[] b, int off, int length) {
                    return super.read(b, off, Math.min(length, 31));
                }
            };
            try {
                if (read(fragments) != size || size > 262144) throw new AssertionError(size);
            } catch (IOException e) {
                if (size <= 262144) throw e;
            }
        }
    }
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            file = pathlib.Path(tmp) / 'DaemonReadTest.java'
            file.write_text(code, encoding='utf-8')
            subprocess.run(['javac', file.name], cwd=tmp, check=True)
            subprocess.run(['java', 'DaemonReadTest'], cwd=tmp, check=True)


class FreezeSchedulingTest(unittest.TestCase):
    def test_short_rename_never_retires_birth_watch(self):
        reader = (ROOT / "rust/src/runtime/task_rename_events.rs").read_text(encoding="utf-8")
        hint = reader.split('writeln!(out, "CGFREEZER_RENAME_CANDIDATE ', 1)[1].split("return Ok(())", 1)[0]
        self.assertIn("subscribe(&mut pending, switch, pid, birth, uid)", hint)
        self.assertNotRegex(hint, r"\.push\(|retired\s*=")
        self.assertIn("verified.push((pid, identity.start_time))", reader)
        self.assertRegex(reader, r"if verified\.contains\(&\(pid,\s*birth\)\)\s*\{\s*p\.state\s*=\s*WatchState::Delivered")


    def test_freeze_observers_leave_cpu_scheduling_to_android(self):
        rust = ROOT / "rust/src"
        for path in (rust / "bin/cgfreezer.rs", rust / "runtime/task_rename_events.rs",
                     rust / "storage/backup_uid_scope.rs", rust / "guard/cgroup_lease.rs",
                     JAVA / "CgroupFreezeUtil.java", JAVA / "ProcessObserverUtil.java"):
            with self.subTest(source=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"),
                    r"\b(?:setpriority|sched_set(?:affinity|scheduler|attr|param)|nice|"
                    r"setThreadPriority|setPriority)\s*\(|\b(?:renice|taskset)\b")


if __name__ == '__main__':
    unittest.main()

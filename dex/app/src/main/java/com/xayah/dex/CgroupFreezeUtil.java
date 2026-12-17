package com.xayah.dex;

import android.os.Build;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PackageManagerHidden;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import dev.rikka.tools.refine.Refine;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * cgroup freezer tar-scope lifecycle guard with cgroup v2 primary, cgroup v1 native fallback, and persistent fail-safe restore.
 *
 * Official runtime surface is start/stop.  Start performs per-pid capability detection by resolving
 * /proc/<pid>/cgroup.  Primary backup/restore app scopes always select package-scope freeze,
 * even when the shell provides a first alive pid for logging/barrier facts, so all currently alive
 * package pids are frozen in one native package request.  ProcessObserver may open additional
 * pid-specific sessions for newly awakened pids during the same scope.  ProcessObserver cgroup and
 * wake-block cleanup defer to the primary app-scope token while it is active, so the final release
 * order is: primary package-scoped release, then deferred wake-block package restore.  Stop restores the original
 * frozen state and verifies cgroup.events.
 */
final class CgroupFreezeUtil {
    static final String VERSION = DexBuildInfo.VERSION;
    private static final String CGROUP_ROOT = "/sys/fs/cgroup";
    private static final String STATE_FILE = RunStateCleanup.Resource.CGROUP.statePath();
    private static final int MAX_PIDS = 16;
    private static final long ROOT_CACHE_TTL_MS = 60000L;
    private static final String DAEMON_SOCKET = RunStateCleanup.scopedPath("SPEEDBACKUP_CGROUP_FREEZER_SOCKET", "cg.sock");
    private static final String NATIVE_KILL_PACKAGE_CAP = "kill-package-live-rescan-v1";
    private static final long DAEMON_CACHE_TTL_MS = 60000L;
    private static long daemonCacheAt = 0L;
    private static Boolean daemonCacheOk = null;
    private static long daemonCacheGeneration = 0L;
    private static volatile boolean daemonMayHaveWorkers;
    private static Process daemonStartingProcess;
    private static volatile int inheritedFreezerPid = -1;
    private static volatile long inheritedFreezerStart = -1;
    private static void rememberInheritedFreezer(int pid) {
        inheritedFreezerStart = pid > 1 ? procStartTime(pid) : -1;
        inheritedFreezerPid = pid;
    }
    private static boolean inheritedStillPossible(int pid, long expected) {
        try {
            String stat = new String(java.nio.file.Files.readAllBytes(new File("/proc/" + pid + "/stat").toPath()), java.nio.charset.StandardCharsets.UTF_8);
            int i = stat.lastIndexOf(") ");
            if (i < 0 || i + 2 >= stat.length()) return true;
            if ("ZXx".indexOf(stat.charAt(i+2)) >= 0) return false;
            long tick = startFromStat(stat);
            return tick <= 0 || expected <= 0 || tick == expected;
        } catch (java.nio.file.NoSuchFileException gone) {
            return false;
        } catch (Exception unknown) {
            return true;
        }
    }
    private static final long DAEMON_RETRY_MS = 1000L;
    private static volatile boolean batchDaemonPinned = false;
    private static volatile long batchDaemonPinnedAt = 0L;
    private static final String[] HELPER_CANDIDATES = new String[] {
            GuardLifecycle.hostFiles("/.speedbackup/tools/speednative"),
            "/data/adb/modules/SpeedBackup/tools/speednative"
    };
    private static long rootCacheAt = 0L;
    private static CgroupRootInfo rootCache;
    private static final AtomicInteger NEXT_TOKEN = new AtomicInteger(DaemonBootstrap.tokenSeed(1000));
    private static final Map<Integer, FreezeSession> SESSIONS = new ConcurrentHashMap<>();


    // The root JVM and socket belong to one private run directory. Full cleanup
    // stops this daemon before deleting that directory; the next menu operation
    // gets a fresh run and JVM. Never reset within a run: later commit barriers
    // must retain a failure even after all primary tokens have been released.
    private static volatile boolean primaryIntegrityPoisoned;
    private static final String INTEGRITY_SESSION = java.util.UUID.randomUUID().toString();
    static String primaryIntegrityReceipt() { return primaryIntegrityPoisoned ? "CGROUP_INTEGRITY_FAILED\n" : "CGROUP_INTEGRITY_OK session=" + INTEGRITY_SESSION + "\n"; }
    static boolean primaryIntegrityFailed() { return primaryIntegrityPoisoned; }
    static void markPrimaryIntegrityFailure(int userId, String packageName, String reason) {
        primaryIntegrityPoisoned = true;
        writePrimaryIntegrityMarker(userId, packageName, reason, false);
    }

    private static void writePrimaryIntegrityMarker(int userId, String packageName, String reason, boolean warning) {
        File root = new File(RunStateCleanup.scopedTmpDir());
        try {
            android.system.StructStat st = android.system.Os.lstat(root.getPath());
            if (!GuardLifecycle.hostIdentity(root) || st.st_uid != 0
                    || (st.st_mode & 077) != 0 || !root.isDirectory()) throw new java.io.IOException("invalid run directory");
            java.nio.file.Path marker = new File(root, warning ? ".cgroup_freezer_warning" : ".cgroup_freezer_tainted").toPath();
            try (java.nio.channels.FileChannel out = java.nio.channels.FileChannel.open(marker,
                    java.nio.file.StandardOpenOption.WRITE, java.nio.file.StandardOpenOption.CREATE_NEW,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                android.system.Os.chmod(marker.toString(), 0600);
                byte[] bytes = ("primary_freezer_failure\nreason=" + safeWord(reason) + "\nuser=" + userId
                        + "\npackage=" + safePackage(packageName) + "\n").getBytes(StandardCharsets.UTF_8);
                java.nio.ByteBuffer buffer = java.nio.ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) out.write(buffer);
                out.force(true);
            } catch (java.nio.file.FileAlreadyExistsException firstFailureRetained) {
                // Retain the first reason.'
            }
        } catch (Throwable failure) {
            System.err.println("CGROUP_INTEGRITY_MARKER_FAILED poisoned=" + primaryIntegrityPoisoned
                    + " exception=" + failure.getClass().getSimpleName());
        }
    }

    private CgroupFreezeUtil() {}

    static String timelineUidRoot(int uid) throws java.io.IOException {
        String found = null;
        for (String layout : new String[]{"/apps", "/app", ""}) {
            String path = CGROUP_ROOT + layout + "/uid_" + uid;
            File control = new File(path, "cgroup.freeze");
            if (!control.isFile()) continue;
            if (found != null || !control.getPath().equals(control.getCanonicalPath()))
                throw new java.io.IOException("timeline_uid_layout_ambiguous");
            found = path;
        }
        if (found == null) throw new java.io.IOException("timeline_uid_layout_unavailable");
        return found;
    }

    /** Timeline-only whole-UID extension; general app freezer policy is unchanged. */
    static synchronized int startTimelineScope(int userId, int uid) throws Exception {
        final String pkg = "com.google.android.gms";
        if (findNativeHelper() == null) throw new java.io.IOException("timeline_native_freezer_required");
        if (uid / 100000 != userId || uid % 100000 < 10000 || uid % 100000 >= 99000)
            throw new java.io.IOException("timeline_uid_invalid");
        String parentPath = timelineUidRoot(uid) + "/cgroup.freeze";
        File parent = new File(parentPath);
        if (!"0".equals(readFileTrim(parent, 64)))
            throw new java.io.IOException("timeline_uid_already_frozen_or_unavailable");
        for (FreezeSession prior : SESSIONS.values()) {
            if (prior.userId == userId && pkg.equals(prior.packageName))
                throw new java.io.IOException("timeline_other_freeze_session_active");
        }
        for (FreezeSession prior : readAllPersistentSessions()) {
            if (prior.userId == userId && pkg.equals(prior.packageName))
                throw new java.io.IOException("timeline_persisted_freeze_requires_cleanup");
        }
        String result = "";
        int token = -1;
        String[] receipt = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            result = startLocked(userId, pkg, -1, 3000, "timeline", false);
            token = OperationResult.token(result, "cgroup-start");
            receipt = OperationResult.read(result, "cgroup-start");
            if (receipt != null && OperationResult.isCompleted(result, "cgroup-start")
                    && receipt[6].equals(receipt[7]) && result.contains("stateWritten=true")) {
                break;
            }
            if (token >= 0) {
                String released = stopLocked(token, userId, pkg);
                if (!OperationResult.isCompleted(released, "cgroup-stop"))
                    throw new java.io.IOException("timeline_freeze_cleanup_incomplete");
                token = -1;
            }
            if (attempt == 0) {
                try { Thread.sleep(250); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
            }
        }
        try {
            if (receipt == null || !OperationResult.isCompleted(result, "cgroup-start") || !receipt[6].equals(receipt[7])
                    || !result.contains("stateWritten=true")) {
                String detail = "no_receipt";
                int rIdx = result.lastIndexOf("reason=");
                if (rIdx >= 0) {
                    int end = rIdx + 7;
                    while (end < result.length() && result.charAt(end) > ' ') end++;
                    if (end > rIdx + 7) detail = result.substring(rIdx + 7, end);
                } else if (receipt != null && receipt.length > 7) {
                    detail = receipt[3] + "_" + receipt[7] + "of" + receipt[6];
                }
                throw new java.io.IOException("timeline_complete_freeze_required:" + sanitize(detail));
            }
            FreezeSession session = SESSIONS.get(token);
            if (session == null || (session.entries.isEmpty() && !OperationResult.isSkipped(result, "cgroup-start")))
                throw new java.io.IOException("timeline_freeze_session_missing");
            for (FreezeEntry e : session.entries) {
                if (e.uid != uid || !e.path.startsWith(parent.getParent() + "/"))
                    throw new java.io.IOException("timeline_process_outside_uid_scope");
            }
            FreezeEntry scope = new FreezeEntry();
            scope.token = token; scope.userId = userId; scope.packageName = pkg;
            scope.pid = -1; scope.uid = uid; scope.processName = pkg;
            scope.path = parentPath; scope.originalFreeze = "0"; scope.originalFrozen = "0";
            scope.startedAt = session.startedAt; scope.owner = "timeline";
            session.entries.add(0, scope);
            FreezeSession delta = new FreezeSession(); delta.entries.add(scope);
            if (!writePersistentSession(delta, new StringBuilder()))
                throw new java.io.IOException("timeline_scope_state_write_failed");
            // Persist release instructions before changing the UID parent.
            try (FileOutputStream state = new FileOutputStream(STATE_FILE, true)) { state.getFD().sync(); }
            writeFileText(parent, "1\n");
            if (!waitFrozenValue(parentPath, "1", 2500, new StringBuilder(), "TIMELINE_UID"))
                throw new java.io.IOException("timeline_uid_freeze_timeout");
            return token;
        } catch (Exception failure) {
            if (token >= 0) stopLocked(token, userId, pkg);
            throw failure;
        }
    }

    static synchronized void checkTimelineScope(int token, int userId, int uid) throws Exception {
        FreezeSession session = SESSIONS.get(token);
        if (session == null || session.userId != userId || !"timeline".equals(session.owner))
            throw new java.io.IOException("timeline_guard_expired");
        String root = timelineUidRoot(uid);
        if (session.entries.isEmpty() || session.entries.get(0).uid != uid
                || !(root + "/cgroup.freeze").equals(session.entries.get(0).path))
            throw new java.io.IOException("timeline_uid_scope_changed");
        if (!"1".equals(readFileTrim(new File(root, "cgroup.freeze"), 64))
                || !"1".equals(parseEventsValue(readFileTrim(new File(root, "cgroup.events"), 1024), "frozen")))
            throw new java.io.IOException("timeline_uid_not_frozen");
    }

    static String start(int userId, String packageName, int explicitPid, int timeoutMs, String owner) {
        return start(userId, packageName, explicitPid, timeoutMs, owner, false);
    }

    static String start(int userId, String packageName, int explicitPid, int timeoutMs, String owner, boolean protectWrites) {
        return start(userId, packageName, explicitPid, timeoutMs, owner, protectWrites, false);
    }

    static String start(int userId, String packageName, int explicitPid, int timeoutMs, String owner,
                        boolean protectWrites, boolean respawnGuard) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "start",
                () -> startLocked(userId, packageName, explicitPid, timeoutMs, owner, protectWrites, true,
                        respawnGuard && !protectWrites && "restore_app_scope".equals(owner)));
    }

    private static String startLocked(int userId, String packageName, int explicitPid, int timeoutMs, String owner, boolean protectWrites) {
        return startLocked(userId, packageName, explicitPid, timeoutMs, owner, protectWrites, true, false);
    }

    private static String startLocked(int userId, String packageName, int explicitPid, int timeoutMs,
                                      String owner, boolean protectWrites, boolean mayRescan, boolean respawnGuard) {
        long startMs = System.currentTimeMillis();
        String pkg = safePackage(packageName);
        int safeTimeoutMs = clamp(timeoutMs, 100, 5000, 1500);
        String safeOwner = safeWord(owner == null || owner.trim().isEmpty() ? "manual" : owner.trim());
        StringBuilder out = new StringBuilder(4096);
        out.append("CGROUP_FREEZE_START_BEGIN")
                .append(" user=").append(userId)
                .append(" package=").append(sanitize(pkg))
                .append(" pid=").append(explicitPid)
                .append(" timeoutMs=").append(safeTimeoutMs)
                .append(" owner=").append(sanitize(safeOwner))
                .append(" sdk=").append(Build.VERSION.SDK_INT)
                .append('\n');

        if (pkg.isEmpty()) {
            out.append("CGROUP_FREEZE_START_UNAVAILABLE reason=bad_args available=false\n");
            out.append(doneLine("START", false, -1, 0, 0, 0, "bad_args", startMs));
            return out.toString();
        }

        // A failed primary START may retain mutations when rollback fails. Do
        // not start a second scope that would adopt our own frozen state as its
        // baseline; the existing token must be recovered first.
        for (FreezeSession pending : SESSIONS.values()) {
            if (pending.userId == userId && pkg.equals(pending.packageName)
                    && isPrimaryAppScopeOwner(pending.owner) && !pending.activePrimary) {
                out.append(doneLine("START", false, pending.token, 0, 0, 0,
                        "pending_primary_recovery", startMs));
                return out.toString();
            }
        }
        if (AudioPlaybackGuard.blocks(userId, pkg)) {
            out.append("CGROUP_FREEZE_START_UNAVAILABLE reason=audio_playback_guard available=false\n");
            out.append(doneLine("START", false, -1, 0, 0, 0, "audio_playback_guard", startMs));
            return out.toString();
        }
        CgroupRootInfo rootInfo = inspectCgroupRoot();
        out.append("CGROUP_FREEZE_CHECK exists=").append(rootInfo.rootExists)
                .append(" controllersFile=").append(rootInfo.controllersFileExists)
                .append(" controllersReadable=").append(rootInfo.controllersReadable)
                .append(" hasFreezerController=").append(rootInfo.hasFreezer)
                .append(" controllers=").append(sanitize(rootInfo.controllers))
                .append('\n');
        String nativeBackendProbe = tryNativeBackendProbe(out, safeTimeoutMs);
        boolean nativeV1Available = nativeBackendProbe != null && nativeBackendProbe.contains("v1Freezer=true");
        if (!rootInfo.rootExists && !nativeV1Available) {
            out.append("CGROUP_FREEZE_START_UNAVAILABLE reason=no_cgroup_root available=false\n");
            out.append(doneLine("START", false, -1, 0, 0, 0, "no_cgroup_root", startMs));
            return out.toString();
        }

        int packageUid = -1; // Native validates each live PID's UID and package identity.
        int selectedPid = selectedPidForStartOwner(explicitPid, safeOwner);
        if (selectedPid != explicitPid) {
            out.append("CGROUP_FREEZE_START_SCOPE_POLICY package=").append(sanitize(pkg))
                    .append(" owner=").append(sanitize(safeOwner))
                    .append(" explicitPid=").append(explicitPid)
                    .append(" selectedPid=").append(selectedPid)
                    .append(" reason=primary_app_scope_package_freeze_all_alive_pids")
                    .append('\n');
        }
        List<PidInfo> pids;
        if (selectedPid > 0) {
            PidInfo direct = explicitPidInfo(pkg, userId, selectedPid, out);
            pids = new ArrayList<>();
            if (direct != null) pids.add(direct);
            if (pids.isEmpty()) {
                List<PidInfo> scanned = findPackagePids(pkg, userId, out);
                for (PidInfo p : scanned) if (p != null && p.pid == selectedPid) pids.add(p);
            }
        } else {
            pids = new ArrayList<>(); // Package freeze owns the single fresh scan.
        }
        out.append("CGROUP_FREEZE_START_PIDS package=").append(sanitize(pkg))
                .append(" count=").append(pids.size())
                .append(" packageUid=").append(packageUid)
                .append(" selectedPid=").append(selectedPid)
                .append(" explicitPid=").append(explicitPid)
                .append(" pids=").append(sanitize(renderPids(pids)))
                .append('\n');
        if (selectedPid > 0 && pids.isEmpty()) {
            out.append("CGROUP_FREEZE_START_UNAVAILABLE reason=no_alive_pid available=false\n");
            // A vanished event PID does not prove the whole package is absent.
            return out.toString() + startLocked(userId, pkg, -1, safeTimeoutMs, safeOwner, protectWrites, mayRescan, respawnGuard);
        }

        FreezeSession session = new FreezeSession();
        session.token = NEXT_TOKEN.incrementAndGet();
        session.userId = userId;
        session.packageName = pkg;
        session.owner = safeOwner;
        session.respawnGuard = respawnGuard;
        session.uidGuardRequested = protectWrites && "restore_app_scope".equals(safeOwner);
        session.startedAt = System.currentTimeMillis();
        int checked = 0;
        int skipped = 0;
        int frozen = 0;
        int alreadyFrozen = 0;
        String reason = "no_usable_pid";

        NativePackageFreezeResult packageFreeze = selectedPid > 0 ? null
                : tryNativeFreezePackage(session, pids, packageUid, safeTimeoutMs, out);
        if (packageFreeze != null && packageFreeze.noRetry) {
            out.append(doneLine("START", false, -1, 0, 0, pids.size(), "native_freeze_uncertain", startMs));
            return out.toString();
        }
        if (packageFreeze != null && packageFreeze.noAlive) {
            if (isPrimaryAppScopeOwner(session.owner) || "timeline".equals(session.owner)) {
                // Keep primary ownership while idle, so future starts are refreshed
                // under the same guard. There are no freeze mutations to recover yet.
                if (!writePersistentSession(session, out)) {
                    out.append(doneLine("START", false, -1, 0, 0, 0, "state_write_failed", startMs));
                    return out.toString();
                }
                out.append("CGROUP_FREEZE_IDLE_SESSION stateWritten=true\n");
                session.activePrimary = isPrimaryAppScopeOwner(session.owner);
                SESSIONS.put(session.token, session);
                // An idle IME still needs a native scope to invalidate its quiet
                // write window if the system rebinds it during extraction.
                if (session.respawnGuard) {
                    if (!beginBackupReadScope(session, out)) {
                        out.append(stopLocked(session.token, session.userId, session.packageName)).append('\n');
                        markPrimaryIntegrityFailure(userId, pkg, "idle_scope_unconfirmed");
                        out.append(doneLine("START", false, SESSIONS.containsKey(session.token) ? session.token : -1,
                                0, 0, 0, "idle_scope_unconfirmed", startMs));
                        return out.toString();
                    }
                    startBackupEventSources(session, out);
                }
            }
            out.append(doneLine("START", false, SESSIONS.containsKey(session.token) ? session.token : -1,
                    0, 0, 0, "no_alive_pid", startMs));
            return out.toString();
        }
        if (packageFreeze != null && packageFreeze.accepted) {
            checked = packageFreeze.checked;
            frozen = packageFreeze.frozen;
            skipped = packageFreeze.failed;
            alreadyFrozen = packageFreeze.alreadyFrozen;
            reason = packageFreeze.failed > 0 ? "ok_native_package_partial" : "ok_native_package";
        } else {
            if (selectedPid <= 0) pids = findPackagePids(pkg, userId, out);
            if (pids.isEmpty()) reason = "absence_unconfirmed";
            for (PidInfo p : pids) {
                if (checked >= MAX_PIDS) {
                    out.append("CGROUP_FREEZE_START_PID_SKIP reason=max_pids limit=").append(MAX_PIDS)
                            .append(" remaining=").append(pids.size() - checked).append('\n');
                    break;
                }
                checked++;
                StartPidResult r = freezePid(session, p, packageUid, safeTimeoutMs, out);
                if (r.ok) {
                    frozen++;
                    if (r.originallyFrozen) alreadyFrozen++;
                    reason = "ok";
                } else {
                    skipped++;
                    if ("no_usable_pid".equals(reason) && r.reason != null && !r.reason.isEmpty()) reason = r.reason;
                }
            }
        }

        if (frozen <= 0) {
            out.append("CGROUP_FREEZE_START_UNAVAILABLE reason=").append(sanitize(reason)).append(" available=false checked=").append(checked).append(" skipped=").append(skipped).append('\n');
            out.append(doneLine("START", false, -1, checked, 0, skipped, reason, startMs));
            return out.toString();
        }

        SESSIONS.put(session.token, session);
        boolean stateWritten = writePersistentSession(session, out);
        if (!stateWritten) {
            StopStats rollback = restoreSession(session, safeTimeoutMs, out, "CGROUP_FREEZE_START_ROLLBACK");
            if (rollback.failed == 0 && removePersistentToken(session.token)) SESSIONS.remove(session.token);
            out.append(doneLine("START", false, SESSIONS.containsKey(session.token) ? session.token : -1, checked, frozen, skipped, "state_write_failed", startMs));
            return out.toString();
        }
        if (isPrimaryAppScopeOwner(session.owner) && (skipped > 0 || checked < pids.size())) {
            StopStats rollback = restoreSession(session, safeTimeoutMs, out, "CGROUP_FREEZE_PARTIAL_ROLLBACK");
            if (rollback.failed == 0 && removePersistentToken(session.token)) SESSIONS.remove(session.token);
            // A sibling can depart or still be draining Binder while we
            // freeze the main process. Only retry from a fully restored,
            // forgotten backup session. Re-run every admission check.
            if (mayRescan && "backup_app_scope".equals(session.owner)
                    && packageFreeze != null && packageFreeze.accepted && !packageFreeze.noRetry
                    && !primaryIntegrityPoisoned && !SESSIONS.containsKey(session.token)
                    && rollback.failed == 0 && rollback.missingPath == 0
                    && rollback.restored == frozen && frozen == session.entries.size()) {
                out.append("CGROUP_FREEZE_PARTIAL_RESCAN rolledBack=").append(frozen)
                        .append(" checked=").append(checked).append('\n');
                return out.toString() + startLocked(userId, pkg, -1, safeTimeoutMs, safeOwner, protectWrites, false, respawnGuard);
            }
            out.append(doneLine("START", false, SESSIONS.containsKey(session.token) ? session.token : -1,
                    checked, frozen, skipped, "partial_package_freeze", startMs));
            return out.toString();
        }
        if (needsUidGuard(session) && !beginBackupReadScope(session, out)) {
            // A lost reply can follow a successful native mutation. End this exact
            // token before restoring its leaves or forgetting the recovery rows.
            String rollback = stopLocked(session.token, session.userId, session.packageName);
            out.append(rollback).append('\n');
            markPrimaryIntegrityFailure(userId, pkg, "backup_scope_unconfirmed");
            out.append(doneLine("START", false, SESSIONS.containsKey(session.token) ? session.token : -1,
                    checked, frozen, skipped, "backup_scope_unconfirmed", startMs));
            return out.toString();
        }
        session.activePrimary = isPrimaryAppScopeOwner(session.owner);
        startBackupEventSources(session, out);
        out.append("CGROUP_FREEZE_START_OK token=").append(session.token)
                .append(" user=").append(userId)
                .append(" package=").append(sanitize(pkg))
                .append(" owner=").append(sanitize(safeOwner))
                .append(" mode=auto")
                .append(" checked=").append(checked)
                .append(" frozenCount=").append(frozen)
                .append(" alreadyFrozen=").append(alreadyFrozen)
                .append(" skipped=").append(skipped)
                .append(" stateWritten=").append(stateWritten)
                .append('\n');
        out.append(summaryLine("start", session, checked, frozen, alreadyFrozen, skipped, stateWritten, 0, 0, 0, true, startMs));
        out.append(doneLine("START", true, session.token, checked, frozen, skipped, "ok", startMs));
        return out.toString();
    }

    static void stopOwnedSessions() {
        synchronized (CgroupFreezeUtil.class) {
            for (Integer token : new java.util.ArrayList<>(SESSIONS.keySet())) {
                try { stop(token, -1, ""); } catch (Throwable ignored) { }
            }
        }
    }

    static String stop(int token, int expectedUserId, String expectedPackageName) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "stop",
                () -> stopLocked(token, expectedUserId, expectedPackageName));
    }

    static synchronized FreezeSession releaseScope(int token, int user, String pkg) {
        FreezeSession session = SESSIONS.get(token);
        if (session == null) session = readPersistentSession(token);
        return session != null && session.userId == user && pkg.equals(session.packageName)
                && isPrimaryAppScopeOwner(session.owner) ? session : null;
    }

    private static String stopLocked(int token, int expectedUserId, String expectedPackageName) {
        long startMs = System.currentTimeMillis();
        String expectedPkg = safePackage(expectedPackageName);
        StringBuilder out = new StringBuilder(4096);
        out.append("CGROUP_FREEZE_STOP_BEGIN")
                .append(" token=").append(token)
                .append(" expectedUser=").append(expectedUserId)
                .append(" expectedPackage=").append(sanitize(expectedPkg))
                .append('\n');
        FreezeSession session = SESSIONS.get(token);
        if (session == null) {
            session = readPersistentSession(token);
        }
        if (session == null) {
            boolean deleted = removePersistentToken(token);
            out.append("CGROUP_FREEZE_STOP_MISSING token=").append(token).append(" stateDeleted=").append(deleted).append("\n");
            out.append("CGROUP_FREEZE_STOP_DONE ok=").append(deleted).append(" token=").append(token)
                    .append(" restored=0 missingPath=0 failed=0 stateDeleted=").append(deleted).append(" reason=missing elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return new OperationResult("cgroup-stop", deleted).token(token).restoration(true, deleted).appendTo(out.toString());
        }
        if (expectedUserId >= 0 && session.userId != expectedUserId) {
            SESSIONS.put(token, session);
            out.append("CGROUP_FREEZE_STOP_REJECTED token=").append(token)
                    .append(" reason=user_mismatch actualUser=").append(session.userId).append('\n');
            out.append("CGROUP_FREEZE_STOP_DONE ok=false token=").append(token)
                    .append(" restored=0 missingPath=0 failed=0 stateDeleted=false reason=user_mismatch elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return new OperationResult("cgroup-stop", false).token(token).restoration(false, false).appendTo(out.toString());
        }
        if (!expectedPkg.isEmpty() && !expectedPkg.equals(session.packageName)) {
            SESSIONS.put(token, session);
            out.append("CGROUP_FREEZE_STOP_REJECTED token=").append(token)
                    .append(" reason=package_mismatch actualPackage=").append(sanitize(session.packageName)).append('\n');
            out.append("CGROUP_FREEZE_STOP_DONE ok=false token=").append(token)
                    .append(" restored=0 missingPath=0 failed=0 stateDeleted=false reason=package_mismatch elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return new OperationResult("cgroup-stop", false).token(token).restoration(false, false).appendTo(out.toString());
        }
        try {
            if (needsUidGuard(session) && !session.entries.isEmpty()
                    && !backupScopeCommand(session, "SCOPE_END", -1, "", out)) {
                session.activePrimary = false;
                SESSIONS.put(token, session);
                markPrimaryIntegrityFailure(session.userId, session.packageName, "backup_scope_release_unconfirmed");
                return new OperationResult("cgroup-stop", false).token(token).restoration(false, false)
                        .appendTo(out.append("CGROUP_FREEZE_STOP_DONE ok=false reason=backup_scope_release_unconfirmed stateDeleted=false\n"));
            }
            session.activePrimary = false;
            boolean restoreDeferredToPrimaryScope = (isProcessObserverOwner(session.owner) || isPrimaryAppScopeOwner(session.owner))
                    && hasActivePrimaryAppScopeSession(session.userId, session.packageName, session.token);
            StopStats stats;
            if (restoreDeferredToPrimaryScope) {
                stats = new StopStats();
                if (!transferToPrimaryScope(session, out)) stats.failed++;
                out.append("CGROUP_FREEZE_STOP_RESTORE_DEFER_TO_PRIMARY_SCOPE token=").append(token)
                        .append(" user=").append(session.userId)
                        .append(" package=").append(sanitize(session.packageName))
                        .append(" owner=").append(sanitize(session.owner))
                        .append(" entries=").append(session.entries.size())
                        .append(" reason=primary_app_scope_still_active")
                        .append('\n');
            } else {
                stats = restoreSession(session, 1500, out, "CGROUP_FREEZE_STOP");
            }
            if (!restoreDeferredToPrimaryScope && stats.failed == 0
                    && !tryRestoreDeferredWakeBlockAfterPrimaryRelease(session, out, "CGROUP_FREEZE_STOP")) stats.failed++;
            boolean stateDeleted = stats.failed == 0 && removePersistentToken(token);
            boolean ok = stats.failed == 0 && stateDeleted;
            if (!ok) SESSIONS.put(token, session); else SESSIONS.remove(token);
            out.append(ok ? "CGROUP_FREEZE_STOP_OK" : "CGROUP_FREEZE_STOP_FAILED")
                    .append(" token=").append(token)
                    .append(" user=").append(session.userId)
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" restored=").append(stats.restored)
                    .append(" missingPath=").append(stats.missingPath)
                    .append(" failed=").append(stats.failed)
                    .append(" stateDeleted=").append(stateDeleted)
                    .append('\n');
            out.append(summaryLine("stop", session, session.entries.size(), 0, 0, 0, stateDeleted, stats.restored, stats.missingPath, stats.failed, ok, startMs));
            out.append("CGROUP_FREEZE_STOP_DONE ok=").append(ok)
                    .append(" token=").append(token)
                    .append(" restored=").append(stats.restored)
                    .append(" missingPath=").append(stats.missingPath)
                    .append(" failed=").append(stats.failed)
                    .append(" stateDeleted=").append(stateDeleted)
                    .append(" reason=").append(ok ? "ok" : "restore_or_delete_failed")
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append('\n');
            return new OperationResult("cgroup-stop", ok).token(token).counts(session.entries.size(), stats.restored, 0, stats.failed, stats.missingPath).restoration(stats.failed == 0, stateDeleted).appendTo(out.toString());
        } finally {
            stopBackupEventSources(session);
        }
    }

    private static boolean usesLeafEvents(FreezeSession session) {
        return "backup_app_scope".equals(session.owner)
                || (session.respawnGuard && "restore_app_scope".equals(session.owner));
    }

    private static void startBackupEventSources(FreezeSession session, StringBuilder out) {
        if (!session.activePrimary || !usesLeafEvents(session)) return;
        try {
            android.os.PowerManager power = HiddenApiHelper.getContext().getSystemService(android.os.PowerManager.class);
            if (power != null) {
                session.backupWakeLock = power.newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK, "SpeedBackup:FreezeGuard");
                session.backupWakeLock.setReferenceCounted(false);
                session.backupWakeLock.acquire();
                out.append("CGROUP_FREEZE_CPU_LOCK held=true token=").append(session.token).append('\n');
            }
        } catch (Exception unavailable) {
            out.append("CGROUP_FREEZE_CPU_LOCK held=false reason=").append(sanitize(unavailable.getClass().getSimpleName())).append('\n');
        }
        if (!session.nativeV1Observer && !session.nativeV2LeafObserver) return;
        try {
            String helper = findNativeHelper();
            if (helper == null || helper.isEmpty()) return;
            RenameWatcher watcher = new RenameWatcher();
            session.renameObserver = watcher;
            Thread reader = new Thread(() -> watcher.run(helper, session.userId, session.packageName, session.token, session.observedUid),
                    "speedbackup-task-rename-" + session.token);
            reader.setDaemon(true);
            reader.start();
        } catch (Exception unavailable) {
            out.append("CGROUP_FREEZE_RENAME_OBSERVER unavailable=true\n");
        }
    }

    // PR_SET_PDEATHSIG follows the Linux thread that spawned the child.
    // The daemon request thread exits after replying. Keep creation and
    // consumption together on the reader for the full observer lifetime.
    private static final class RenameWatcher {
        private Process child;
        private boolean closed;
        private boolean ready;
        private boolean renameEvents;
        // Session-local completion hints only. Callers always revalidate
        // birth, package and actual kernel ownership after waking.
        private final int[] completedPid = new int[32];
        private final long[] completedBirth = new long[32];
        private int nextCompletion;
        private final java.nio.ByteBuffer hint = java.nio.ByteBuffer.allocate(12);

        private boolean completed(int pid, long birth) {
            if (pid <= 0 || birth <= 0) return false;
            for (int i = 0; i < completedPid.length; i++)
                if (completedPid[i] == pid && completedBirth[i] == birth) return true;
            return false;
        }

        // Only the reader thread touches the spare. No connection or
        // request exists until the session and audio checks have passed.
        private LocalSocket spare;
        // ASCII package <=128 bytes, numeric fields and fixed words <=128.
        private final byte[] mainFrame = new byte[256];

        void prepareSocket() {
            if (spare != null) return;
            LocalSocket pending = new LocalSocket();
            try {
                pending.setSoTimeout(30000);
                spare = pending;
            } catch (java.io.IOException | RuntimeException unavailable) {
                try { pending.close(); } catch (java.io.IOException ignored) {}
            }
        }

        LocalSocket takeSocket() {
            LocalSocket result = spare;
            spare = null;
            return result;
        }

        synchronized void publish(int pid, long birth) {
            if (pid <= 0 || birth <= 0 || completed(pid, birth)) return;
            completedPid[nextCompletion] = pid;
            completedBirth[nextCompletion] = birth;
            nextCompletion = (nextCompletion + 1) % completedPid.length;
            notifyAll();
        }

        synchronized boolean requestWatch(int pid, long birth) {
            return birth >= 0 && writeHint(pid, birth);
        }

        synchronized boolean writeHint(int pid, long birth) {
            if (!ready || closed || child == null || pid <= 0) return false;
            try {
                // Zero is a speculative kernel leaf hint only. The Rust reader
                // pins the birth and only publishes fully identified targets.
                OutputStream requests = child.getOutputStream();
                hint.clear();
                requests.write(hint.putInt(pid).putLong(birth).array());
                requests.flush();
                return true;
            } catch (java.io.IOException unavailable) {
                return false;
            }
        }

        synchronized void awaitRename(int pid, long birth, long deadline) throws InterruptedException {
            if (birth <= 0 || completed(pid, birth) || !requestWatch(pid, birth)) return;
            while (ready && renameEvents && !closed && !completed(pid, birth)) {
                long left = deadline - android.os.SystemClock.elapsedRealtime();
                if (left <= 0) break;
                wait(left);
            }
        }

        void run(String helper, int user, String pkg, int token, int uid) {
            Process started = null;
            try {
                synchronized (this) { if (closed) return; }
                started = CgroupFreezeUtil.startPinned(new ProcessBuilder(helper, "cgfreezer", "watch-rename", pkg, String.valueOf(user),
                        String.valueOf(android.os.Process.myPid()), String.valueOf(uid)).redirectErrorStream(true));
                synchronized (this) {
                    if (closed) return;
                    child = started;
                }
                readRenameEvents(started, user, pkg, token, this);
            } catch (java.io.IOException | RuntimeException error) {
                android.util.Log.w("SpeedBackupGuard", "CGROUP_RENAME_ERROR token=" + token, error);
            } finally {
                synchronized (this) {
                    if (!closed) android.util.Log.w("SpeedBackupGuard", "CGROUP_RENAME_EXIT token=" + token);
                    child = null;
                    ready = false;
                    notifyAll();
                }
                LocalSocket pending = takeSocket();
                if (pending != null) try { pending.close(); } catch (java.io.IOException ignored) {}
                if (started != null) started.destroy();
            }
        }

        synchronized void destroy() {
            closed = true;
            notifyAll();
            if (child != null) child.destroy();
        }
    }

    private static long positiveDecimal(String text, int from, int end) {
        if (from >= end) return -1;
        long value = 0;
        for (int i = from; i < end; i++) {
            int digit = text.charAt(i) - '0';
            if (digit < 0 || digit > 9 || value > (Long.MAX_VALUE - digit) / 10) return -1;
            value = value * 10 + digit;
        }
        return value > 0 ? value : -1;
    }

    // Read just the requested field without allocating a String per
    // column. comm can contain whitespace and closing parentheses.
    private static long startFromStat(String stat) {
        int pos = stat.lastIndexOf(") ");
        if (pos < 0) return -1;
        pos += 2;
        for (int field = 3; field <= 22; field++) {
            while (pos < stat.length() && stat.charAt(pos) <= ' ') pos++;
            int first = pos;
            while (pos < stat.length() && stat.charAt(pos) > ' ') pos++;
            if (pos == first) return -1;
            if (field == 22) return positiveDecimal(stat, first, pos);
        }
        return -1;
    }

    private static int realUidFromStatus(String status) {
        int start = status.startsWith("Uid:") ? 0 : status.indexOf("\nUid:") + 1;
        if (start == 0 && !status.startsWith("Uid:")) return -1;
        start += 4;
        while (start < status.length() && (status.charAt(start) == ' ' || status.charAt(start) == '\t')) start++;
        int end = start;
        while (end < status.length() && status.charAt(end) > ' ') end++;
        if (end == start + 1 && status.charAt(start) == '0') return 0;
        long uid = positiveDecimal(status, start, end);
        return uid > Integer.MAX_VALUE ? -1 : (int) uid;
    }

    private static void readRenameEvents(Process child, int user, String pkg, int token, RenameWatcher watcher) throws java.io.IOException {
        try (java.io.BufferedReader reader = new java.io.BufferedReader(
                new java.io.InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            for (;;) {
                watcher.prepareSocket();
                if ((line = reader.readLine()) == null) break;
                if (line.startsWith("CGFREEZER_CAPS ") || line.startsWith("CGFREEZER_TIMING ")) {
                    android.util.Log.i("SpeedBackupGuard", line + " token=" + token);
                    continue;
                }
                if ("CGFREEZER_RENAME_READY".equals(line) || "CGFREEZER_HINT_READY".equals(line)) {
                    synchronized (watcher) {
                        watcher.renameEvents = "CGFREEZER_RENAME_READY".equals(line);
                        watcher.ready = true;
                    }
                    android.util.Log.i("SpeedBackupGuard", "CGROUP_FREEZE_RENAME_READY token=" + token
                            + " renameEvents=" + watcher.renameEvents);
                    continue;
                }
                if (line.startsWith("CGFREEZER_RENAME_UNAVAILABLE")) {
                    android.util.Log.w("SpeedBackupGuard", "CGROUP_RENAME_EXIT token=" + token + " " + sanitize(line));
                    continue;
                }
                long receivedNs = android.os.SystemClock.elapsedRealtimeNanos();
                // The watcher only emits ASCII integers. Parse in place so
                // a burst does not allocate a split array and four strings.
                boolean candidate = line.startsWith("CGFREEZER_RENAME_CANDIDATE ");
                if (!candidate && !line.startsWith("CGFREEZER_RENAME_PID ")) continue;
                int first = line.indexOf(' ') + 1;
                int endPid = line.indexOf(' ', first);
                if (endPid <= first) continue;
                int endUid = line.indexOf(' ', endPid + 1);
                if (endUid < 0) continue;
                long hintedUid = positiveDecimal(line, endPid + 1, endUid);
                if (hintedUid > Integer.MAX_VALUE || hintedUid / 100000 != user
                        || hintedUid % 100000 < 10000) continue;
                long birth = positiveDecimal(line, endUid + 1, line.length());
                if (birth <= 0) continue;
                long parsedPid = positiveDecimal(line, first, endPid);
                if (parsedPid > Integer.MAX_VALUE) continue;
                int pid = (int) parsedPid;
                if (pid <= 0 || primaryIntegrityPoisoned || AudioPlaybackGuard.blocks(user, pkg)) continue;
                boolean covered;
                // Both the speculative hint and the watcher's verified
                // main argv use the strict main-only daemon command.
                // Kernel comm can collide. Require an exclusive session
                // and exact main-process admission by the Rust daemon.
                long enteredNs = android.os.SystemClock.elapsedRealtimeNanos();
                long acquiredNs;
                synchronized (CgroupFreezeUtil.class) {
                    acquiredNs = android.os.SystemClock.elapsedRealtimeNanos();
                    FreezeSession owner = SESSIONS.get(token);
                    if (owner == null || owner.observedUid != hintedUid || owner.renameObserver != watcher || !(owner.nativeV1Observer || owner.nativeV2LeafObserver)
                            || !owner.activePrimary || primaryIntegrityPoisoned || !owner.nativeUidObserver
                            || !usesLeafEvents(owner) || owner.userId != user || !pkg.equals(owner.packageName)) continue;
                    // A concurrent leaf event may already have completed while
                    // this rename waited for the session lock. A comm hint alone
                    // cannot identify the main process. Require live full argv,
                    // matching birth, owner and kernel confirmation on reuse.
                    covered = hasOwnedFrozenBirth(owner, user, pkg, pid, birth)
                            && (!candidate || (pkg.equals(readProcCmdline(pid))
                                && procStartTime(pid) == birth));
                    if (!covered) {
                        String result = refreshPrimaryAppScopePackageFreezeLocked(user, pkg,
                                "native-leaf-main-event", 1000, pid, true, birth, owner);
                        covered = OperationResult.isOk(result, "cgroup-refresh")
                                && procStartTime(pid) == birth && isOwnedPidFrozen(user, pkg, pid);
                    }
                }
                android.util.Log.d("SpeedBackupGuard", "CGROUP_LEAF_HANDOFF pid=" + pid
                        + " rename=true ingressUs=" + receivedNs / 1000
                        + " queueUs=" + (acquiredNs - enteredNs) / 1000
                        + " workUs=" + (android.os.SystemClock.elapsedRealtimeNanos() - acquiredNs) / 1000
                        + " covered=" + covered + " candidate=" + candidate);
                if (candidate && !covered) watcher.requestWatch(pid, birth);
                if (covered) {
                    watcher.publish(pid, birth);
                    android.util.Log.i("SpeedBackupGuard", "CGROUP_FREEZE_RENAME_COVERED token=" + token + " pid=" + pid);
                }
            }
        }
    }

    private static void stopBackupEventSources(FreezeSession session) {
        if (session.renameObserver != null) {
            session.renameObserver.destroy();
            session.renameObserver = null;
        }
        if (session.backupWakeLock != null) {
            try {
                if (session.backupWakeLock.isHeld()) session.backupWakeLock.release();
                session.backupWakeLock = null;
                android.util.Log.i("SpeedBackupGuard", "CGROUP_FREEZE_CPU_LOCK held=false token=" + session.token);
            } catch (Exception unavailable) {
                android.util.Log.w("SpeedBackupGuard", "CGROUP_FREEZE_CPU_LOCK_RELEASE_FAILED token=" + session.token, unavailable);
            }
        }
    }

    static String observeBackupProcessFast(int user, String pkg, int uid, int pid, String event) {
        if (pid <= 0 || primaryIntegrityPoisoned) return null;
        final int token = nativeBackupObserverToken(user, pkg);
        if (token <= 0) return null;
        FreezeSession owner = SESSIONS.get(token);
        if (!"death".equals(event) && owner != null && (owner.nativeV1Observer || owner.nativeV2LeafObserver)
                && observeExactBackupPid(user, pkg, pid, token)) return "COVERED";
        // The daemon validates the token again. Do not hold the Java monitor
        // while waiting for its response, including a concurrent scope release.
        long ownedBirth = "death".equals(event) ? ownedV1KillBirth(token,uid,pid) : -1;
        String outcome = sendPrimaryUidEvent(user, pkg, uid, pid, event, token, ownedBirth);
        if (!"TARGET".equals(outcome)) return outcome;
        // A leaf can change argv while the daemon is returning TARGET.
        // Revalidate that same scope before resorting to a broad rescan.
        if (owner != null && (owner.nativeV1Observer || owner.nativeV2LeafObserver) && !"death".equals(event)) {
            if (observeExactBackupPid(user, pkg, pid, token)) return "COVERED";
            String current = sendPrimaryUidEvent(user, pkg, uid, pid, "refresh", token, -1);
            return "TARGET".equals(current) ? "RESCAN" : current;
        }
        String result = refreshPrimaryAppScopePackageFreeze(user, pkg, "native-leaf-event-" + event, 1000, pid);
        return OperationResult.isOk(result, "cgroup-refresh") && isOwnedPidFrozen(user, pkg, pid)
                ? "COVERED" : "RESCAN";
    }

    private static boolean observeExactBackupPid(int user, String pkg, int pid, int token) {
        // An early kernel hint commonly names a Zygote child with no package
        // argv yet. Do not occupy the session monitor with a doomed request.
        // Authoritative callbacks still submit the UID event on a miss.
        try {
            String name = readProcCmdline(pid);
            if (name.isEmpty() || !name.startsWith(pkg)) return false;
        } catch (RuntimeException unavailable) { /* native verification still required */ }
        long ingress = android.os.SystemClock.elapsedRealtimeNanos();
        long birth = procStartTime(pid);
        if (birth <= 0) return false;
        boolean covered;
        long acquired;
        synchronized (CgroupFreezeUtil.class) {
            acquired = android.os.SystemClock.elapsedRealtimeNanos();
            covered = observeExactBackupPidLocked(user, pkg, pid, token, birth);
        }
        long done = android.os.SystemClock.elapsedRealtimeNanos();
        if (done - ingress >= 10000000L) {
            android.util.Log.i("SpeedBackupGuard", "CGROUP_LEAF_HANDOFF pid=" + pid
                    + " rename=false ingressUs=" + ingress / 1000
                    + " queueUs=" + (acquired - ingress) / 1000 + " workUs=" + (done - acquired) / 1000
                    + " covered=" + covered);
        }
        return covered;
    }

    private static boolean hasOwnedFrozenBirth(FreezeSession owner, int user, String pkg, int pid, long birth) {
        for (FreezeEntry entry : owner.entries) {
            if (entry.pid == pid && entry.procStartTime == birth
                    && isOwnedPidFrozen(user, pkg, pid)) return true;
        }
        return false;
    }

    private static boolean observeExactBackupPidLocked(int user, String pkg, int pid, int token, long birth) {
        FreezeSession owner = SESSIONS.get(token);
        if (owner == null || !owner.activePrimary || (!owner.nativeV1Observer && !owner.nativeV2LeafObserver)) return false;
        if (owner.userId != user || !pkg.equals(owner.packageName) || primaryIntegrityPoisoned) return false;
        if (hasOwnedFrozenBirth(owner, user, pkg, pid, birth)) return true;
        String result = refreshPrimaryAppScopePackageFreezeLocked(user, pkg, "native-leaf-pid-event", 1000, pid, true, birth);
        return OperationResult.isOk(result, "cgroup-refresh") && isOwnedPidFrozen(user, pkg, pid);
    }

    static int nativeBackupObserverToken(int user, String pkg) {
        // Event ingress may run while another thread is waiting for Rust.
        // The daemon revalidates the live scope token on the mutation path.
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(user, pkg, -1);
        if (sessions.size() != 1) return -1;
        FreezeSession session = sessions.get(0);
        return session.nativeUidObserver && usesLeafEvents(session) ? session.token : -1;
    }

    static boolean matchesRespawnUid(int user, String pkg, int token, int uid) {
        FreezeSession owner = SESSIONS.get(token);
        return !primaryIntegrityPoisoned && owner != null && owner.activePrimary && owner.respawnGuard
                && owner.nativeUidObserver && "restore_app_scope".equals(owner.owner)
                && owner.userId == user && pkg.equals(owner.packageName) && owner.observedUid == uid
                && uid >= 0 && uid / 100000 == user && uid % 100000 >= 10000 && uid % 100000 <= 19999;
    }

    static boolean hasNativeLeafObserver(int user, String pkg) {
        FreezeSession owner = SESSIONS.get(nativeBackupObserverToken(user, pkg));
        return owner != null && (owner.nativeV1Observer || owner.nativeV2LeafObserver);
    }

    // Start and bound callbacks can arrive while argv still names the runtime.
    // Allow the independent rename reader to deliver the receipt first.
    // Never hold the global monitor, or accept a notification as proof.
    static boolean reconcileBoundRename(int user, String pkg, int uid, int pid) {
        return reconcileBoundRename(user, pkg, uid, pid, false);
    }

    static boolean reconcileBoundRename(int user, String pkg, int uid, int pid, boolean mainStart) {
        int token = nativeBackupObserverToken(user, pkg);
        FreezeSession owner = SESSIONS.get(token);
        if (owner == null || !(owner.nativeV1Observer || owner.nativeV2LeafObserver) || pid <= 0) return false;
        RenameWatcher watcher = owner.renameObserver;
        if (watcher == null || uid <= 0) return false;
        long birth = procStartTime(pid);
        if (birth <= 0) return false;
        int observed = readStatusUid(pid);
        // An exact framework start can arrive before specialization.
        // UID 0 is eligible only for a read-only birth hint. It can never
        // authorize mutation or satisfy the final receipt.
        boolean early = mainStart && owner.nativeV2LeafObserver && observed == 0;
        if (observed != uid && !early) return false;
        if (early && !watcher.requestWatch(pid, 0)) return false;
        String name = early ? "" : readProcCmdline(pid);
        if (name.isEmpty() || name.equals("<pre-initialized>") || name.startsWith("zygote")
                || (mainStart && (name.equals("usap64") || name.equals("usap32")))
                || name.endsWith("app_process64") || name.endsWith("app_process32")) {
            try {
                watcher.awaitRename(pid, birth, android.os.SystemClock.elapsedRealtime() + 500L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return SESSIONS.get(token) == owner && owner.renameObserver == watcher
                && !primaryIntegrityPoisoned && readStatusUid(pid) == uid && procStartTime(pid) == birth
                && isOwnedPidFrozen(user, pkg, pid);
    }

    // Pin a read-only subscription before the normal session transaction.
    // An Android start event alone cannot authorize a move or a receipt.
    static void hintMainBirth(int user, String pkg, int uid, int pid) {
        if (pid <= 0 || uid <= 0 || uid / 100000 != user || uid % 100000 < 10000
                || primaryIntegrityPoisoned) return;
        FreezeSession owner = SESSIONS.get(nativeBackupObserverToken(user, pkg));
        if (owner == null || !(owner.nativeV1Observer || owner.nativeV2LeafObserver)) return;
        RenameWatcher watcher = owner.renameObserver;
        if (watcher != null) watcher.writeHint(pid, -(long) uid);
    }

    static boolean observeLeafProcessHint(int user, String pkg, int pid) {
        return observeLeafProcessHint(user, pkg, pid, null);
    }

    static boolean observeLeafProcessHint(int user, String pkg, int pid, Runnable prepareLeaf) {
        if (primaryIntegrityPoisoned || pid <= 0 || AudioPlaybackGuard.blocks(user, pkg)) return false;
        int token = nativeBackupObserverToken(user, pkg);
        // Give Rust a birth hint before Zygote publishes argv. No
        // reply is required here. Keep the immediate check for
        // secondary processes and devices without perf tracepoints.
        FreezeSession owner = SESSIONS.get(token);
        if (owner != null && (owner.nativeV1Observer || owner.nativeV2LeafObserver)) {
            RenameWatcher watcher = owner.renameObserver;
            if (watcher != null) watcher.requestWatch(pid, 0);
            // Rust can pin the accounting birth while Java prepares the
            // empty v1 directory. Neither operation authorizes a move.
            if (prepareLeaf != null && owner.nativeV1Observer) prepareLeaf.run();
        }
        return observeExactBackupPid(user, pkg, pid, token);
    }

    static synchronized String observePrimaryUid(int user, String pkg, int uid, int pid, boolean died) {
        return observePrimaryUidEvent(user, pkg, uid, pid, died ? "death" : "refresh");
    }

    static synchronized boolean observeDepartedBackupPid(int user, String pkg, int uid, int pid) {
        if (pid <= 0) return false;
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(user, pkg, -1);
        if (sessions.size() != 1 || !sessions.get(0).nativeUidObserver
                || !"backup_app_scope".equals(sessions.get(0).owner) || !observerPidDeparted(pid)) return false;

        // AMS may deliver a foreground/service callback after SIGKILL and
        // before its onProcessDied notification. Ask the native guard to
        // reconcile the current scope without trying to refreeze that PID.
        String result = observePrimaryUidEvent(user, pkg, uid, pid, "death");
        return "COVERED".equals(result) || "INVALIDATED".equals(result);
    }

    private static boolean observerPidDeparted(int pid) {
        try {
            byte[] raw = java.nio.file.Files.readAllBytes(new File("/proc/" + pid + "/stat").toPath());
            String[] fields = ProcStat.fields(new String(raw, StandardCharsets.UTF_8));
            if (fields.length == 0) return false;
            return "Z".equals(fields[0]) || "X".equals(fields[0]) || "x".equals(fields[0]);
        } catch (java.nio.file.NoSuchFileException gone) {
            return true;
        } catch (Exception unavailable) {
            return false;
        }
    }

    static synchronized String reconcileBackupObserverRefresh(int user, String pkg, int uid, int pid) {
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(user, pkg, -1);
        if (sessions.size() != 1 || !sessions.get(0).nativeUidObserver
                || !"backup_app_scope".equals(sessions.get(0).owner)) return "HARD";

        String result = observePrimaryUidEvent(user, pkg, uid, pid, "refresh");
        if ("RESCAN".equals(result)) {
            // A Java receipt can straddle a UID restart. The native observer
            // still owns this scope and later process events must reach it.
            writePrimaryIntegrityMarker(user, pkg, "observer-refresh-pending", true);
        }
        return result;
    }

    static synchronized String observePrimaryUidBound(int user, String pkg, int uid, int pid) {
        return observePrimaryUidEvent(user, pkg, uid, pid, "bound");
    }

    private static String observePrimaryUidEvent(int user, String pkg, int uid, int pid, String event) {
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(user, pkg, -1);
        if (sessions.size() != 1 || !sessions.get(0).nativeUidObserver) return "RESCAN";
        String outcome = sendPrimaryUidEvent(user, pkg, uid, pid, event, sessions.get(0).token);
        return "TARGET".equals(outcome) ? "RESCAN" : outcome;
    }

    private static String sendPrimaryUidEvent(int user, String pkg, int uid, int pid, String event, int token) {
        return sendPrimaryUidEvent(user,pkg,uid,pid,event,token,-1);
    }

    private static String sendPrimaryUidEvent(int user, String pkg, int uid, int pid, String event, int token, long ownedBirth) {
        try {
            String command = "SCOPE_OBSERVER_EVENT " + user + " " + pkg + " " + uid + " "
                    + token + " " + pid + " " + event;
            if (ownedBirth>0) command += " " + ownedBirth;
            NativeRun reply = runNativeDaemonCommand(command, 3000);
            if (!reply.timedOut && reply.exitCode == 0) {
                String line = reply.output.trim();
                if ("CGFREEZER_SCOPE result=COVERED".equals(line)) return "COVERED";
                if ("CGFREEZER_SCOPE result=INVALIDATED".equals(line)) return "INVALIDATED";
                if ("CGFREEZER_SCOPE result=TARGET".equals(line)) return "TARGET";
                if ("CGFREEZER_SCOPE result=RESCAN".equals(line)) return "RESCAN";
            }
        } catch (Exception unavailable) {
            // An admitted UID hold requires a reply from its own daemon.
        }
        return "HARD";
    }

    static synchronized boolean recordPrimaryProcessDeath(int user, String pkg, int uid, int pid) {
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(user, pkg, -1);
        if (sessions.size() != 1 || pid <= 0) return false;
        try {
            String command = "SCOPE_PROCESS_DIED " + user + " " + pkg + " " + uid + " " + sessions.get(0).token + " " + pid;
            NativeRun reply = runNativeDaemonCommand(command, 1000);
            String status = reply.output.trim();
            return !reply.timedOut && reply.exitCode == 0
                    && ("CGFREEZER_SCOPE result=COVERED".equals(status)
                    || "CGFREEZER_SCOPE result=INVALIDATED".equals(status));
        } catch (Exception unavailable) {
            return false;
        }
    }

    static String refreshPrimaryAppScopePackageFreeze(int userId, String packageName, String reason, int timeoutMs) {
        return refreshPrimaryAppScopePackageFreeze(userId, packageName, reason, timeoutMs, -1);
    }

    static String refreshPrimaryAppScopePackageFreeze(int userId, String packageName, String reason, int timeoutMs, int eventPid) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "refreshPrimaryAppScopePackageFreeze",
                () -> refreshPrimaryAppScopePackageFreezeLocked(userId, packageName, reason, timeoutMs, eventPid, false, -1));
    }

    private static boolean isV1BackupScope(FreezeSession session) {
        return session.nativeUidObserver && usesLeafEvents(session)
                && !session.entries.isEmpty() && session.entries.stream().allMatch(entry -> isV1FreezerPath(entry.path));
    }

    static synchronized boolean hasV1BackupScope(int user, String pkg) {
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(user, pkg, -1);
        return sessions.size() == 1 && isV1BackupScope(sessions.get(0));
    }

    private static synchronized long ownedV1KillBirth(int token, int uid, int pid) {
        FreezeSession session = SESSIONS.get(token);
        if (session == null || !isV1BackupScope(session)) return -1;
        for (FreezeEntry entry : session.entries) {
            if (entry.pid == pid && entry.uid == uid && entry.procStartTime > 0
                    && "0".equals(entry.originalFreeze) && "0".equals(entry.originalFrozen)
                    && entry.procStartTime == procStartTime(pid)) return entry.procStartTime;
        }
        return -1;
    }

    private static String refreshPrimaryAppScopePackageFreezeLocked(int userId, String packageName, String reason, int timeoutMs,
                                                                  int eventPid, boolean exactLeafObserver, long eventBirth) {
        return refreshPrimaryAppScopePackageFreezeLocked(userId, packageName, reason, timeoutMs, eventPid,
                exactLeafObserver, eventBirth, null);
    }

    private static String refreshPrimaryAppScopePackageFreezeLocked(int userId, String packageName, String reason, int timeoutMs,
            int eventPid, boolean exactLeafObserver, long eventBirth, FreezeSession mainOwner) {
        if (AudioPlaybackGuard.blocks(userId, packageName)) return new OperationResult("cgroup-refresh", false).appendTo("CGROUP_FREEZE_PRIMARY_REFRESH_DONE ok=false reason=audio_playback_guard\n");
        long startMs = System.currentTimeMillis();
        String pkg = safePackage(packageName);
        int safeTimeoutMs = clamp(timeoutMs, 100, 5000, 1000);
        // Validate the sole active owner once under the monitor. Send
        // the exact request before allocating the package report, probe
        // and merge sets. Never replay a request with an unknown outcome.
        List<FreezeSession> sessions = activePrimaryAppScopeSessions(userId, pkg, -1);
        NativeRun mainReply = null;
        String mainRequest = null;
        String mainHelper = null;
        if (mainOwner != null) {
            if (!exactLeafObserver || sessions.size() != 1 || sessions.get(0) != mainOwner
                    || eventPid <= 0 || eventBirth <= 0 || pkg.isEmpty() || !pkg.equals(mainOwner.packageName)
                    || (mainHelper = findNativeHelper()) == null || mainHelper.isEmpty())
                return new OperationResult("cgroup-refresh", false).appendTo("CGROUP_FREEZE_PRIMARY_REFRESH_DONE ok=false reason=invalid_owner\n");
            // Only the rename reader uses this frame. Never reuse a PID,
            // birth, owner token or backend from an earlier delivery.
            RenameWatcher watcher = mainOwner.renameObserver;
            byte[] frame = watcher.mainFrame;
            int length = encodeMainFrame(frame, pkg, userId, safeTimeoutMs, eventPid,
                    eventBirth, mainOwner.token, mainOwner.nativeV1Observer);
            try {
                mainReply = sendDaemonFrame(frame, length, 30000, watcher.takeSocket());
                mainRequest = new String(frame, 0, length - 1, StandardCharsets.US_ASCII);
            } catch (Exception unavailable) {
                return new OperationResult("cgroup-refresh", false).appendTo("CGROUP_FREEZE_PRIMARY_REFRESH_DONE ok=false reason=main_event_io\n");
            }
        }
        String safeReason = safeWord(reason == null || reason.trim().isEmpty() ? "manual-refresh" : reason.trim());
        StringBuilder out = new StringBuilder(4096);
        if (!exactLeafObserver) {
            out.append("CGROUP_FREEZE_PRIMARY_REFRESH_BEGIN")
                    .append(" user=").append(userId)
                    .append(" package=").append(sanitize(pkg))
                    .append(" reason=").append(sanitize(safeReason))
                    .append(" timeoutMs=").append(safeTimeoutMs)
                    .append('\n');
        }
        if (pkg.isEmpty()) {
            out.append("CGROUP_FREEZE_PRIMARY_REFRESH_DONE ok=false reason=bad_args elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return new OperationResult("cgroup-refresh", false).appendTo(out.toString());
        }
        if (sessions.isEmpty()) {
            out.append("CGROUP_FREEZE_PRIMARY_REFRESH_DONE ok=true reason=no_primary_session refreshed=0 added=0 elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return new OperationResult("cgroup-refresh", true).appendTo(out.toString());
        }
        // The native package operation already performs a fresh identity-checked
        // scan. Do not precede it with another package lookup and /proc scan.
        Set<Integer> alivePids = new LinkedHashSet<>();
        int refreshed = 0;
        int added = 0;
        int failed = 0;
        int skipped = 0;
        for (FreezeSession session : sessions) {
            if (session == null) continue;
            FreezeSession probe = new FreezeSession();
            probe.token = session.token;
            probe.userId = session.userId;
            probe.packageName = session.packageName;
            probe.owner = session.owner;
            probe.startedAt = session.startedAt;
            probe.nativeV1Observer = session.nativeV1Observer;
            probe.nativeV2LeafObserver = session.nativeV2LeafObserver;
            int targetPid = sessions.size() == 1 && session.nativeUidObserver
                    && usesLeafEvents(session) ? eventPid : -1;
            List<FreezeEntry> frozenEntries = nativeFreezePackageNoThaw(probe, session.entries, safeTimeoutMs, out,
                    "primary-refresh-" + sanitize(safeReason), targetPid, exactLeafObserver, eventBirth, mainRequest, mainReply, mainHelper);
            if (frozenEntries == null) { failed++; continue; }
            Set<String> existing = sessionEntryScopeSet(session);
            // Keep every reported mutation for recovery even when the package barrier
            // was partial. Never replay a failed package request as per-PID freezes.
            if (probe.refreshSkipped) {
                skipped++;
            } else if (!probe.refreshComplete) failed++;
            alivePids.addAll(probe.inheritedRefreshPids);
            refreshed += probe.inheritedRefreshPids.size();
            FreezeSession delta = new FreezeSession();
            delta.token = session.token;
            delta.userId = session.userId;
            delta.packageName = session.packageName;
            delta.owner = session.owner;
            delta.startedAt = session.startedAt;
            for (FreezeEntry e : frozenEntries) {
                if (e == null || e.pid <= 0) continue;
                alivePids.add(e.pid);
                refreshed++;
                preserveScopeBaseline(e, session.entries);
                e.token = session.token;
                e.userId = session.userId;
                e.packageName = session.packageName;
                e.owner = session.owner;
                e.startedAt = session.startedAt;
                // Preserve the identity captured by native before freezing.
                if (!existing.contains(entryScopeKey(e))) {
                    session.entries.add(e);
                    delta.entries.add(e);
                    existing.add(entryScopeKey(e));
                    added++;
                }
            }
            if (probe.releaseChanged || !delta.entries.isEmpty()) {
                boolean durable = probe.releaseChanged ? replacePersistentSession(session, out) : writePersistentSession(delta, out);
                SESSIONS.put(session.token, session);
                if (!durable) {
                    failed++;
                    StopStats rollback = restoreSession(delta, safeTimeoutMs, out, "CGROUP_FREEZE_REFRESH_ROLLBACK");
                    if (rollback.failed == 0) session.entries.removeAll(delta.entries);
                }
            }
            out.append("CGROUP_FREEZE_PRIMARY_REFRESH_SESSION token=").append(session.token)
                    .append(" user=").append(session.userId)
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" owner=").append(sanitize(session.owner))
                    .append(" alive=").append(probe.refreshScanned)
                    .append(" entries=").append(session.entries.size())
                    .append(" delta=").append(delta.entries.size())
                    .append('\n');
        }
        boolean ok = failed == 0;
        boolean skipOnly = ok && skipped > 0 && refreshed == 0;
        out.append("CGROUP_FREEZE_PRIMARY_REFRESH_DONE ok=").append(ok)
                .append(" reason=").append(skipOnly ? "no_alive_pid" : ok ? "ok" : "partial_or_no_refresh")
                .append(" outcome=").append(skipOnly ? "skipped" : ok ? "ok" : "failed")
                .append(" skipped=").append(skipped)
                .append(" sessions=").append(sessions.size())
                .append(" alive=").append(alivePids.size())
                .append(" refreshed=").append(refreshed)
                .append(" added=").append(added)
                .append(" failed=").append(failed)
                .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                .append('\n');
        return new OperationResult("cgroup-refresh", ok && !skipOnly).skipped(skipOnly).counts(-1, refreshed, 0, failed, -1).appendTo(out.toString());
    }

    private static List<FreezeSession> activePrimaryAppScopeSessions(int userId, String packageName, int skipToken) {
        List<FreezeSession> result = new ArrayList<>();
        if (packageName == null || packageName.length() == 0) return result;
        // Journals are recovery evidence, not proof that their owner is active
        // in this daemon. Never defer a release to an abandoned on-disk scope.
        for (FreezeSession s : SESSIONS.values()) {
            if (s == null || s.token == skipToken) continue;
            if (s.activePrimary && s.userId == userId && packageName.equals(s.packageName) && isPrimaryAppScopeOwner(s.owner)) {
                result.add(s);
            }
        }
        return result;
    }

    // A PID can survive cgroup migration. Retain every owned path for recovery;
    // duplicate refreshes of the same identity/path must preserve its first state.
    private static void preserveScopeBaseline(FreezeEntry entry, List<FreezeEntry> earlier) {
        if (isV1FreezerPath(entry.path)) return;
        for (FreezeEntry old : earlier) {
            if (old.uid == entry.uid && old.pid == entry.pid && old.procStartTime == entry.procStartTime
                    && java.util.Objects.equals(old.path, entry.path)) {
                entry.originalFreeze = old.originalFreeze;
                entry.originalFrozen = old.originalFrozen;
                return;
            }
        }
    }
    private static String entryScopeKey(FreezeEntry e) {
        return e.pid + "\t" + e.uid + "\t" + e.procStartTime + "\t" + e.path;
    }
    private static Set<String> sessionEntryScopeSet(FreezeSession session) {
        Set<String> set = new LinkedHashSet<>();
        if (session != null) for (FreezeEntry e : session.entries) {
            if (e != null && e.pid > 0 && e.procStartTime > 0) set.add(entryScopeKey(e));
        }
        return set;
    }

    private static List<FreezeEntry> nativeFreezePackageNoThaw(FreezeSession session, List<FreezeEntry> ownedEntries, int timeoutMs,
                                                                StringBuilder out, String tag, int targetPid, boolean exactLeafObserver, long eventBirth,
                                                                String mainRequest, NativeRun mainReply, String mainHelper) {
        List<FreezeEntry> entries = new ArrayList<>();
        String helper = mainReply == null ? findNativeHelper() : mainHelper;
        if (helper == null || helper.isEmpty() || session == null) return entries;
        long startMs = System.currentTimeMillis();
        int commandTimeoutMs = 30000;
        try {
            String command = "FREEZE_PKG_REFRESH " + session.packageName + " " + session.userId + " " + timeoutMs;
            // Both daemon admission and the worker revalidate this exact birth.
            if (exactLeafObserver && (targetPid <= 0 || eventBirth <= 0)) return null;
            long birth = exactLeafObserver ? eventBirth : targetPid > 0 ? procStartTime(targetPid) : -1;
            String request = mainReply != null ? mainRequest : command + " " + targetPid + " " + birth + " " + session.token
                    + (exactLeafObserver ? (session.nativeV1Observer ? " observer-v1" : " observer-v2") : "");
            NativeRun run = mainReply != null ? mainReply : birth > 0 ? runNativeDaemonCommand(request, commandTimeoutMs) : null;
            if (exactLeafObserver && run != null) {
                android.util.Log.d("SpeedBackupGuard", "CGROUP_LEAF_SENT pid=" + targetPid
                        + " sentUs=" + run.sentUs + " socketUs=" + run.socketUs
                        + " receiptUs=" + android.os.SystemClock.elapsedRealtimeNanos() / 1000);
            }
            // A final rename can coincide with the prior worker exiting. A
            // target_not_ready receipt guarantees no mutation. Reconcile just
            // this birth with the scope owner before resubmitting it once.
            if (exactLeafObserver && run != null && !run.timedOut
                    && "CGFREEZER_FREEZE_PKG_DONE ok=false reason=target_not_ready".equals(run.output.trim())
                    && !ownedEntries.isEmpty() && procStartTime(targetPid) == birth
                    && readStatusUid(targetPid) == ownedEntries.get(0).uid
                    && session.packageName.equals(readProcCmdline(targetPid))) {
                if (mainReply != null && session.nativeV1Observer && request.endsWith(" observer-main-v1")) {
                    // The daemon checks the live scope and the exact main birth
                    // again. Only the final verified receipt can cover the PID.
                    String retry = request.substring(0, request.lastIndexOf(' ')) + " observer-reconcile-v1";
                    run = runNativeDaemonCommand(retry, commandTimeoutMs);
                    android.util.Log.d("SpeedBackupGuard", "CGROUP_LEAF_RECONCILED pid=" + targetPid
                            + " combined=true sentUs=" + run.sentUs);
                } else {
                    String state = sendPrimaryUidEvent(session.userId, session.packageName,
                            ownedEntries.get(0).uid, targetPid, "refresh", session.token);
                    if ("TARGET".equals(state) || "RESCAN".equals(state)) {
                        run = runNativeDaemonCommand(request, commandTimeoutMs);
                        android.util.Log.i("SpeedBackupGuard", "CGROUP_LEAF_RECONCILED pid=" + targetPid + " state=" + state);
                    }
                }
            }
            if (run == null || (!run.timedOut && "CGFREEZER_FREEZE_PKG_DONE ok=false reason=target_not_ready".equals(run.output.trim()))) {
                if (exactLeafObserver) return null;
                // A targeted start can lose its argv after admission. Only
                // the live daemon can mark this PID pending. No evidence of
                // suspension is manufactured and bound/rename still recheck.
                if (run != null && targetPid > 0 && (session.nativeV1Observer || session.nativeV2LeafObserver)
                        && !ownedEntries.isEmpty() && tag.endsWith("-native-logd-am_proc_start")) {
                    String state = sendPrimaryUidEvent(session.userId, session.packageName,
                            ownedEntries.get(0).uid, targetPid, "refresh", session.token);
                    if ("INVALIDATED".equals(state)) {
                        session.refreshSkipped = true;
                        android.util.Log.i("SpeedBackupGuard", "CGROUP_LEAF_START_PENDING pid=" + targetPid);
                        return entries;
                    }
                    if ("HARD".equals(state)) return null;
                }
                android.util.Log.i("SpeedBackupGuard", "CGROUP_PACKAGE_RESCAN pid=" + targetPid
                        + " tag=" + sanitize(tag) + " birth=" + birth
                        + " bootUs=" + android.os.SystemClock.elapsedRealtimeNanos() / 1000);
                run = runNativeCommand(helper,
                        new String[] {"refresh-package", session.packageName, String.valueOf(session.userId), String.valueOf(timeoutMs)},
                        command, commandTimeoutMs);
            }
            out.append("CGROUP_FREEZE_PRIMARY_REFRESH_NATIVE_PACKAGE tag=").append(sanitize(tag))
                    .append(" helper=").append(sanitize(helper))
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" user=").append(session.userId)
                    .append(" viaDaemon=").append(run.viaDaemon)
                    .append(" exit=").append(run.exitCode)
                    .append(" timedOut=").append(run.timedOut)
                    .append(" commandTimeoutMs=").append(commandTimeoutMs)
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append(" output=").append(sanitize(run.output))
                    .append('\n');
            if (containsToken(run.output, "noRetry=true")) {
                out.append("CGROUP_FREEZE_PRIMARY_REFRESH_RECEIPT exit=").append(run.exitCode)
                        .append(" timedOut=").append(run.timedOut)
                        .append(" noRetry=true output=").append(sanitize(run.output)).append('\n');
                return null;
            }
            String doneLine = "";
            String raw = run.output == null ? "" : run.output;
            for (String line : raw.split("\\n")) {
                if (line == null) continue;
                String trimmed = line.trim();
                if (trimmed.startsWith("CGFREEZER_FREEZE_PKG_DONE ")) doneLine = trimmed;
                if (!trimmed.startsWith("CGFREEZER_FREEZE_PKG_ENTRY ") || !containsToken(trimmed, "ok=true")) continue;
                int pid = parseInt(valueOfKey(trimmed, "pid"), -1);
                int uid = parseInt(valueOfKey(trimmed, "uid"), -1);
                String path = valueOfKey(trimmed, "path");
                String process = valueOfKey(trimmed, "process");
                String beforeFreeze = normalizeFreezeValue(valueOfKey(trimmed, "beforeFreeze"));
                String beforeFrozen = normalizeFreezeValue(valueOfKey(trimmed, "beforeFrozen"));
                if (pid <= 0 || path.isEmpty() || "-".equals(path)) continue;
                if (uid < 10000 || userIdFromUid(uid) != session.userId
                        || !isLivePackageProcess(pid, uid, process, session.packageName)
                        || nativeStartTime(trimmed) <= 0) continue;
                if (containsToken(trimmed, "inheritedManaged=true")) {
                    if (run.viaDaemon && verifiedInheritedRefresh(session, trimmed, pid, uid, process, path)) {
                        session.inheritedRefreshPids.add(pid);
                        for (FreezeEntry old : ownedEntries) {
                            if (old.pid == pid && old.uid == uid && old.procStartTime == nativeStartTime(trimmed)
                                    && path.equals(old.path) && "1".equals(old.originalFreeze)) old.sawThaw = true;
                        }
                    }
                    // Parent-only observations count towards coverage, never
                    // towards the per-PID restoration or ownership journal.
                    continue;
                }
                if (containsToken(trimmed, "existingManaged=true")) {
                    FreezeEntry owned = null;
                    for (FreezeEntry prior : ownedEntries) {
                        if (prior.pid == pid && prior.uid == uid && prior.procStartTime == nativeStartTime(trimmed)
                                && isV1FreezerPath(prior.path) && prior.path != null
                                && path.endsWith("/speedbackup_frozen_" + pid + "/cgroup.procs")
                                && process.equals(prior.processName)) { owned = prior; break; }
                    }
                    if (owned != null) {
                        // The journal path is the original group. Native supplies the current
                        // managed group only after matching the live process identity.
                        owned.v1ManagedProcs = path;
                        entries.add(owned);
                    } else out.append("CGROUP_FREEZE_PRIMARY_REFRESH_UNOWNED pid=").append(pid)
                            .append(" reason=missing_original_journal mutation=false\n");
                    continue;
                }
                boolean originallyFrozen = "1".equals(beforeFreeze) || "1".equals(beforeFrozen);
                FreezeEntry e = new FreezeEntry();
                e.token = session.token;
                e.userId = session.userId;
                e.packageName = session.packageName;
                e.pid = pid;
                e.uid = uid;
                e.processName = process;
                e.path = path;
                e.originalFreeze = "1".equals(beforeFreeze) ? "1" : "0";
                e.originalFrozen = originallyFrozen ? "1" : "0";
                e.startedAt = session.startedAt;
                e.procStartTime = nativeStartTime(trimmed);
                if (isV1FreezerPath(path)) e.v1ManagedProcs = managedV1Receipt(raw, pid);
                e.owner = session.owner;
                // Native actually refroze a cleared leaf. This is now our own
                // mutation, unlike an inherited-only observation above.
                if ("0".equals(beforeFreeze) && "0".equals(beforeFrozen) && !isV1FreezerPath(path)) {
                    for (FreezeEntry old : ownedEntries) {
                        if (old.pid == pid && old.uid == uid && old.procStartTime == e.procStartTime
                                && path.equals(old.path) && "1".equals(old.originalFreeze)) {
                            old.sawThaw = true;
                            old.originalFreeze = "0";
                            session.releaseChanged = true;
                            out.append("CGROUP_REFRESH_THAW_OBSERVED pid=").append(pid).append(" release=0\n");
                        }
                    }
                }
                preserveScopeBaseline(e, entries);
                entries.add(e);
            }
            int verified = entries.size() + session.inheritedRefreshPids.size();
            boolean accepted = !run.timedOut && run.exitCode == 0 && containsToken(doneLine, "ok=true") && verified > 0;
            session.refreshScanned = parseInt(valueOfKey(doneLine, "scanned"), -1);
            boolean noAlive = nativeNoAlive(run.timedOut, run.exitCode, doneLine, verified);
            session.refreshSkipped = noAlive;
            session.refreshComplete = noAlive || (accepted
                    && parseInt(valueOfKey(doneLine, "failed"), -1) == 0
                    && parseInt(valueOfKey(doneLine, "frozen"), -1) == verified
                    && parseInt(valueOfKey(doneLine, "checked"), -1) == verified);
            if (!session.refreshComplete) {
                out.append("CGROUP_FREEZE_PRIMARY_REFRESH_RECEIPT exit=").append(run.exitCode)
                        .append(" timedOut=").append(run.timedOut)
                        .append(" verified=").append(verified)
                        .append(" scanned=").append(session.refreshScanned)
                        .append(" checked=").append(parseInt(valueOfKey(doneLine, "checked"), -1))
                        .append(" frozen=").append(parseInt(valueOfKey(doneLine, "frozen"), -1))
                        .append(" failed=").append(parseInt(valueOfKey(doneLine, "failed"), -1))
                        .append(" nativeReason=").append(sanitize(valueOfKey(doneLine, "reason"))).append('\n');
            }
            // Successful rows remain recovery evidence on a partial/error response.
        } catch (Throwable t) {
            out.append("CGROUP_FREEZE_PRIMARY_REFRESH_NATIVE_PACKAGE_ERROR tag=").append(sanitize(tag))
                    .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append('\n');
        }
        return entries;
    }

    private static boolean verifiedInheritedRefresh(FreezeSession session, String row, int pid, int uid,
                                                     String process, String path) {
        if (!isPrimaryAppScopeOwner(session.owner) || !containsToken(row, "mutation=false")
                || !containsToken(row, "beforeFreeze=0") || !containsToken(row, "beforeFrozen=1")
                || parseInt(valueOfKey(row, "scopeToken"), -1) != session.token) return false;
        String parent = valueOfKey(row, "parent");
        String suffix = "/uid_" + uid;
        if (!(parent.equals(CGROUP_ROOT + suffix) || parent.equals(CGROUP_ROOT + "/apps" + suffix)
                || parent.equals(CGROUP_ROOT + "/app" + suffix))) return false;
        try {
            File control = new File(path);
            File group = control.getParentFile();
            if (group == null || !control.getName().equals("cgroup.freeze")
                    || !path.equals(control.getCanonicalPath()) || !group.getPath().startsWith(parent + "/")
                    || readStatusUid(pid) != uid || !process.equals(readProcCmdline(pid))) return false;
            // Membership plus starttime reject a reused PID, moved process or replaced leaf.
            String cgroup = "0::" + group.getPath().substring(CGROUP_ROOT.length());
            boolean member = false;
            for (String line : readFileTrim(new File("/proc/" + pid + "/cgroup"), 16384).split("\\n"))
                if (cgroup.equals(line)) member = true;
            return member && "1".equals(readFileTrim(new File(parent, "cgroup.freeze"), 64))
                    && "1".equals(parseEventsValue(readFileTrim(new File(parent, "cgroup.events"), 4096), "frozen"))
                    && "1".equals(parseEventsValue(readFileTrim(new File(group, "cgroup.events"), 4096), "frozen"))
                    && procStartTime(pid) == nativeStartTime(row);
        } catch (Exception unavailable) {
            return false;
        }
    }

    static boolean nativeNoAlive(boolean timedOut, int exitCode, String done, int entries) {
        return !timedOut && (exitCode == 0 || exitCode == 10) && entries == 0
                && "no_alive_pid".equals(valueOfKey(done, "reason"))
                && !containsToken(done, "noRetry=true")
                && parseInt(valueOfKey(done, "scanned"), -1) == 0
                && parseInt(valueOfKey(done, "checked"), -1) == 0
                && parseInt(valueOfKey(done, "frozen"), -1) == 0
                && parseInt(valueOfKey(done, "failed"), -1) == 0;
    }

    static String status() {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "status",
                () -> statusLocked()) + CgroupLockMetrics.summary();
    }

    private static String statusLocked() {
        StringBuilder out = new StringBuilder();
        out.append("CGROUP_FREEZE_STATUS")
                .append(" active=").append(SESSIONS.size())
                .append(" stateFile=").append(STATE_FILE)
                .append('\n');
        for (Map.Entry<Integer, FreezeSession> e : SESSIONS.entrySet()) {
            FreezeSession s = e.getValue();
            out.append("CGROUP_FREEZE_SESSION token=").append(e.getKey())
                    .append(" user=").append(s.userId)
                    .append(" package=").append(sanitize(s.packageName))
                    .append(" owner=").append(sanitize(s.owner))
                    .append(" entries=").append(s.entries.size())
                    .append(" ageMs=").append(System.currentTimeMillis() - s.startedAt)
                    .append('\n');
        }
        return out.toString();
    }

    static String restorePersistedPackage(int userId, String packageName, String reason) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "restorePersistedPackage",
                () -> restorePersistedPackageLocked(userId, packageName, reason, false));
    }

    static String restoreObserverPackage(int userId, String pkg, String reason) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "restoreObserverPackage",
                () -> restorePersistedPackageLocked(userId, pkg, reason, true));
    }
    private static String restorePersistedPackageLocked(int userId, String packageName, String reason, boolean observerOnly) {
        String pkg = safePackage(packageName);
        StringBuilder out = new StringBuilder();
        out.append("CGROUP_FREEZE_PERSISTENT_RESTORE_PACKAGE_BEGIN user=").append(userId)
                .append(" package=").append(sanitize(pkg))
                .append(" reason=").append(sanitize(reason)).append('\n');
        int[] skipped = {0};
        List<Integer> tokens = readPersistentTokensForPackage(userId, pkg, observerOnly, skipped);
        int ok = 0;
        int fail = 0;
        for (Integer token : tokens) {
            String r = stop(token, userId, pkg);
            out.append(sanitizeMultiLine(r)).append('\n');
            if (OperationResult.isOk(r, "cgroup-stop")) ok++; else fail++;
        }
        out.append("CGROUP_FREEZE_PERSISTENT_RESTORE_PACKAGE_DONE user=").append(userId)
                .append(" package=").append(sanitize(pkg))
                .append(" tokens=").append(tokens.size())
                .append(" ok=").append(ok)
                .append(" skipped=").append(skipped[0])
                .append(" fail=").append(fail)
                .append(" stateDeleted=").append(fail == 0 && skipped[0] == 0)
                .append('\n');
        return new OperationResult("cgroup-restore-package", fail == 0 && skipped[0] == 0).counts(tokens.size()+skipped[0], ok, skipped[0], fail, 0).restoration(fail == 0 && skipped[0] == 0, fail == 0 && skipped[0] == 0).identity(userId, pkg).appendTo(out.toString());
    }

    static String restorePersistedAll(String reason) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "restorePersistedAll",
                () -> restorePersistedAllLocked(reason));
    }

    private static String restorePersistedAllLocked(String reason) {
        StringBuilder out = new StringBuilder();
        out.append("CGROUP_FREEZE_PERSISTENT_RESTORE_ALL_BEGIN reason=").append(sanitize(reason)).append('\n');
        List<FreezeSession> recoverable = readAllPersistentSessions(out);
        List<Integer> tokens = new ArrayList<>();
        for (FreezeSession saved : recoverable) tokens.add(saved.token);
        boolean corrupt = out.indexOf("CGROUP_FREEZE_STATE_INVALID") >= 0;
        int ok = 0;
        int fail = 0;
        for (Integer token : tokens) {
            String r = stop(token, -1, "");
            out.append(sanitizeMultiLine(r)).append('\n');
            if (OperationResult.isOk(r, "cgroup-stop")) ok++; else fail++;
        }
        out.append("CGROUP_FREEZE_PERSISTENT_RESTORE_ALL_DONE tokens=").append(tokens.size())
                .append(" ok=").append(ok)
                .append(" fail=").append(fail)
                .append(" stateDeleted=").append(fail == 0)
                .append('\n');
        return new OperationResult("cgroup-restore-all", fail == 0 && !corrupt).counts(tokens.size(), ok, 0, fail, 0).appendTo(out);
    }

    static String cleanupStalePersistentStates(String reason, long ttlMs) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "cleanupStalePersistentStates",
                () -> cleanupStalePersistentStatesLocked(reason, ttlMs)) + CgroupLockMetrics.summary();
    }

    private static String cleanupStalePersistentStatesLocked(String reason, long ttlMs) {
        long now = System.currentTimeMillis();
        long ttl = ttlMs < 0 ? 0 : ttlMs;
        StringBuilder out = new StringBuilder();
        out.append("CGROUP_FREEZE_CLEANUP_STALE_BEGIN reason=").append(sanitize(reason))
                .append(" ttlMs=").append(ttl).append('\n');
        List<FreezeSession> sessions = readAllPersistentSessions(out);
        boolean corrupt = out.indexOf("CGROUP_FREEZE_STATE_INVALID") >= 0;
        int stale = 0;
        int ok = 0;
        int fail = 0;
        for (FreezeSession s : sessions) {
            if (ttl > 0 && now - s.startedAt < ttl) continue;
            stale++;
            String r = stop(s.token, -1, "");
            out.append(sanitizeMultiLine(r)).append('\n');
            if (OperationResult.isOk(r, "cgroup-stop")) ok++; else fail++;
        }
        // Full run recovery must include native mutations whose Dex receipt was
        // never written. Otherwise the shell could delete their only evidence.
        if (ttl == 0 && !recoverNativeLeases(out)) fail++;
        out.append("CGROUP_FREEZE_CLEANUP_STALE_DONE scanned=").append(sessions.size())
                .append(" stale=").append(stale)
                .append(" ok=").append(ok)
                .append(" fail=").append(fail)
                .append('\n');
        return new OperationResult("cgroup-cleanup", fail == 0 && !corrupt).counts(stale, ok, 0, fail, 0).appendTo(out);
    }

    static boolean isStartOk(String result) {
        return OperationResult.isOk(result, "cgroup-start");
    }

    private static boolean recoverNativeLeases(StringBuilder out) {
        File directory = new File(new File(DAEMON_SOCKET).getParentFile(), ".cgroup_leases");
        if (!directory.exists()) return true;
        File[] entries = directory.listFiles((dir, name) -> name.endsWith(".lease")
                || (name.startsWith(".leaf-slot") && new File(dir, name).length() != 0)
                || (name.startsWith("uid-") && name.endsWith(".hold")));
        if (entries != null && entries.length == 0) return true;
        try {
            if (entries == null || !ensureNativeDaemon()) throw new java.io.IOException("native_lease_recovery_unavailable");
            NativeRun result = runNativeDaemonCommand("RECOVER_LEASES", 30000);
            if (!result.timedOut && result.exitCode == 0
                    && containsToken(result.output, "CGFREEZER_LEASE_RECOVERY_DONE ok=true")) {
                out.append("CGROUP_FREEZE_NATIVE_LEASE_CLEANUP_OK\n");
                return true;
            }
        } catch (Throwable failure) {
            out.append("CGROUP_FREEZE_NATIVE_LEASE_CLEANUP_ERROR error=")
                    .append(sanitize(failure.toString())).append('\n');
        }
        out.append("CGROUP_FREEZE_NATIVE_LEASE_CLEANUP_FAILED stateRetained=true\n");
        return false;
    }

    static int parseToken(String result) {
        return OperationResult.token(result, "cgroup-start");
    }

    private static StartPidResult freezePid(FreezeSession session, PidInfo p, int packageUid, int timeoutMs, StringBuilder out) {
        StartPidResult result = tryNativeFreezePid(session, p, timeoutMs, out);
        if (result != null) return result;
        result = new StartPidResult();
        result.reason = "native_helper_required";
        return result;
    }

    private static String tryNativeBackendProbe(StringBuilder out, int timeoutMs) {
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty()) return null;
        try {
            NativeRun run = runNativeCommand(helper, new String[] {"backend-probe"}, "BACKEND_PROBE", Math.max(800, timeoutMs + 500));
            out.append("CGROUP_FREEZE_NATIVE_BACKEND_PROBE helper=").append(sanitize(helper))
                    .append(" viaDaemon=").append(run.viaDaemon)
                    .append(" exit=").append(run.exitCode)
                    .append(" timedOut=").append(run.timedOut)
                    .append(" output=").append(sanitize(run.output))
                    .append('\n');
            if (!run.timedOut && run.output != null) return run.output;
        } catch (Throwable t) {
            out.append("CGROUP_FREEZE_NATIVE_BACKEND_PROBE_ERROR error=")
                    .append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append('\n');
        }
        return null;
    }

    private static NativePackageFreezeResult tryNativeFreezePackage(FreezeSession session, List<PidInfo> pids,
                                                                                int packageUid, int timeoutMs,
                                                                                StringBuilder out) {
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty() || session == null || pids == null) return null;
        long startMs = System.currentTimeMillis();
        int commandTimeoutMs = pids.isEmpty() ? 30000
                : Math.min(30000, Math.max(3000, pids.size() * (timeoutMs + 500) + 1500));
        try {
            NativeRun run = runNativeCommand(helper,
                    new String[] {"freeze-package", session.packageName, String.valueOf(session.userId), String.valueOf(timeoutMs)},
                    "FREEZE_PKG " + session.packageName + " " + session.userId + " " + timeoutMs,
                    commandTimeoutMs);
            out.append("CGROUP_FREEZE_NATIVE_PACKAGE helper=").append(sanitize(helper))
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" user=").append(session.userId)
                    .append(" viaDaemon=").append(run.viaDaemon)
                    .append(" exit=").append(run.exitCode)
                    .append(" timedOut=").append(run.timedOut)
                    .append(" commandTimeoutMs=").append(commandTimeoutMs)
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append(" output=").append(sanitize(run.output))
                    .append('\n');

            List<FreezeEntry> parsed = new ArrayList<>();
            int already = 0;
            String doneLine = "";
            String raw = run.output == null ? "" : run.output;
            for (String line : raw.split("\\n")) {
                if (line == null) continue;
                String trimmed = line.trim();
                if (trimmed.startsWith("CGFREEZER_FREEZE_PKG_DONE ")) doneLine = trimmed;
                if (!trimmed.startsWith("CGFREEZER_FREEZE_PKG_ENTRY ") || !containsToken(trimmed, "ok=true")) continue;
                int pid = parseInt(valueOfKey(trimmed, "pid"), -1);
                int uid = parseInt(valueOfKey(trimmed, "uid"), -1);
                String path = valueOfKey(trimmed, "path");
                String process = valueOfKey(trimmed, "process");
                String beforeFreeze = normalizeFreezeValue(valueOfKey(trimmed, "beforeFreeze"));
                String beforeFrozen = normalizeFreezeValue(valueOfKey(trimmed, "beforeFrozen"));
                if (pid <= 0 || path.isEmpty() || "-".equals(path)) continue;
                if (uid < 0) {
                    for (PidInfo info : pids) if (info != null && info.pid == pid) { uid = info.uid; break; }
                }
                if (process.isEmpty() || "-".equals(process)) {
                    for (PidInfo info : pids) if (info != null && info.pid == pid) { process = info.cmdline; break; }
                }
                boolean originallyFrozen = "1".equals(beforeFreeze) || "1".equals(beforeFrozen);
                FreezeEntry e = new FreezeEntry();
                e.token = session.token;
                e.userId = session.userId;
                e.packageName = session.packageName;
                e.pid = pid;
                e.uid = uid;
                e.processName = process;
                e.path = path;
                e.originalFreeze = "1".equals(beforeFreeze) ? "1" : "0";
                e.originalFrozen = originallyFrozen ? "1" : "0";
                e.startedAt = session.startedAt;
                e.procStartTime = nativeStartTime(trimmed);
                if (isV1FreezerPath(path)) e.v1ManagedProcs = managedV1Receipt(raw, pid);
                e.owner = session.owner;
                preserveScopeBaseline(e, parsed);
                parsed.add(e);
                if (originallyFrozen) already++;
            }

            boolean accepted = !run.timedOut && run.exitCode == 0
                    && containsToken(doneLine, "ok=true") && !parsed.isEmpty();
            if (containsToken(raw, "noRetry=true")) {
                NativePackageFreezeResult uncertain = new NativePackageFreezeResult();
                uncertain.noRetry = true;
                return uncertain;
            }
            if (nativeNoAlive(run.timedOut, run.exitCode, doneLine, parsed.size())) {
                NativePackageFreezeResult absent = new NativePackageFreezeResult();
                absent.noAlive = true;
                return absent;
            }
            if (!accepted) {
                if (!parsed.isEmpty() || (doneLine.isEmpty() && containsToken(raw, "CGFREEZER_FREEZE_PKG_BEGIN"))) {
                    NativePackageFreezeResult uncertain = new NativePackageFreezeResult();
                    uncertain.noRetry = true;
                    return uncertain;
                }
                return null;
            }
            session.entries.addAll(parsed);
            NativePackageFreezeResult result = new NativePackageFreezeResult();
            result.accepted = true;
            result.checked = parseInt(valueOfKey(doneLine, "checked"), pids.size());
            result.frozen = parseInt(valueOfKey(doneLine, "frozen"), parsed.size());
            result.failed = parseInt(valueOfKey(doneLine, "failed"), Math.max(0, result.checked - result.frozen));
            result.alreadyFrozen = parseInt(valueOfKey(doneLine, "alreadyFrozen"), already);
            out.append("CGROUP_FREEZE_NATIVE_PACKAGE_ACCEPTED package=").append(sanitize(session.packageName))
                    .append(" user=").append(session.userId)
                    .append(" checked=").append(result.checked)
                    .append(" frozen=").append(result.frozen)
                    .append(" failed=").append(result.failed)
                    .append(" alreadyFrozen=").append(result.alreadyFrozen)
                    .append(" entries=").append(parsed.size())
                    .append(" uidPidByC=true requestAtomic=true transactionalRollback=false")
                    .append('\n');
            return result;
        } catch (Throwable t) {
            out.append("CGROUP_FREEZE_NATIVE_PACKAGE_ERROR package=").append(sanitize(session.packageName))
                    .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append('\n');
            return null;
        }
    }

    private static boolean tryRestoreDeferredWakeBlockAfterPrimaryRelease(FreezeSession session, StringBuilder out, String tagPrefix) {
        if (session == null || !isPrimaryAppScopeOwner(session.owner)) return true;
        if (!AppWakeBlockUtil.hasPersistedPackage(session.userId, session.packageName)) {
            out.append(tagPrefix).append("_PRIMARY_WAKE_BLOCK_RESTORE_SKIP user=")
                    .append(session.userId)
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" owner=").append(sanitize(session.owner))
                    .append(" reason=no_deferred_wakeblock")
                    .append('\n');
            return true;
        }
        try {
            String result = AppWakeBlockUtil.restorePersistedPackage(session.userId, session.packageName,
                    "cgroup-primary-final-release-" + safeWord(session.owner));
            out.append(tagPrefix).append("_PRIMARY_WAKE_BLOCK_RESTORE user=")
                    .append(session.userId)
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" owner=").append(sanitize(session.owner))
                    .append(" result=").append(sanitize(result))
                    .append('\n');
            return OperationResult.isOk(result, "wake-restore-package");
        } catch (Throwable t) {
            out.append(tagPrefix).append("_PRIMARY_WAKE_BLOCK_RESTORE_ERROR user=")
                    .append(session.userId)
                    .append(" package=").append(sanitize(session.packageName))
                    .append(" owner=").append(sanitize(session.owner))
                    .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append('\n');
            return false;
        }
    }

    static String deferProcessObserverTokenToPrimaryScope(int token, int expectedUserId, String expectedPackageName, String reason) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "deferProcessObserverTokenToPrimaryScope",
                () -> deferProcessObserverTokenToPrimaryScopeLocked(token, expectedUserId, expectedPackageName, reason));
    }

    private static String deferProcessObserverTokenToPrimaryScopeLocked(int token, int expectedUserId, String expectedPackageName, String reason) {
        long startMs = System.currentTimeMillis();
        String expectedPkg = safePackage(expectedPackageName);
        String safeReason = safeWord(reason);
        StringBuilder out = new StringBuilder(1024);
        out.append("CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_BEGIN")
                .append(" token=").append(token)
                .append(" expectedUser=").append(expectedUserId)
                .append(" expectedPackage=").append(sanitize(expectedPkg))
                .append(" reason=").append(sanitize(safeReason))
                .append('\n');
        FreezeSession session = SESSIONS.get(token);
        if (session == null) {
            session = readPersistentSession(token);
        }
        if (session == null) {
            removePersistentToken(token);
            out.append("CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_OK token=").append(token)
                    .append(" reason=missing stateDeleted=true elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        if (expectedUserId >= 0 && session.userId != expectedUserId) {
            SESSIONS.put(token, session);
            out.append("CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_REJECTED token=").append(token)
                    .append(" reason=user_mismatch actualUser=").append(session.userId)
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        if (!expectedPkg.isEmpty() && !expectedPkg.equals(session.packageName)) {
            SESSIONS.put(token, session);
            out.append("CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_REJECTED token=").append(token)
                    .append(" reason=package_mismatch actualPackage=").append(sanitize(session.packageName))
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        if (!isProcessObserverOwner(session.owner)) {
            SESSIONS.put(token, session);
            out.append("CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_REJECTED token=").append(token)
                    .append(" reason=owner_not_process_observer owner=").append(sanitize(session.owner))
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        if (!hasActivePrimaryAppScopeSession(session.userId, session.packageName, session.token)) {
            SESSIONS.put(token, session);
            out.append("CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_REJECTED token=").append(token)
                    .append(" reason=primary_app_scope_not_active owner=").append(sanitize(session.owner))
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        boolean stateDeleted = transferToPrimaryScope(session, out) && removePersistentToken(token);
        if (!stateDeleted) SESSIONS.put(token, session); else SESSIONS.remove(token);
        out.append("CGROUP_FREEZE_STOP_RESTORE_DEFER_TO_PRIMARY_SCOPE token=").append(token)
                .append(" user=").append(session.userId)
                .append(" package=").append(sanitize(session.packageName))
                .append(" owner=").append(sanitize(session.owner))
                .append(" entries=").append(session.entries.size())
                .append(" reason=primary_app_scope_still_active")
                .append(" mode=durable_ownership_transfer")
                .append('\n');
        out.append(stateDeleted ? "CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_OK" : "CGROUP_FREEZE_STOP_PROCESS_OBSERVER_DEFER_FAILED")
                .append(" token=").append(token)
                .append(" user=").append(session.userId)
                .append(" package=").append(sanitize(session.packageName))
                .append(" stateDeleted=").append(stateDeleted)
                .append(" restored=0 missingPath=0 failed=0")
                .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                .append('\n');
        return out.toString();
    }

    static synchronized boolean hasActivePrimaryAppScopeSession(int userId, String packageName, int skipToken) {
        return !activePrimaryAppScopeSessions(userId, packageName, skipToken).isEmpty();
    }

    // Persist the recipient before deleting the donor: a crash can duplicate ownership,
    // but must never lose the original state of a process frozen by the observer.
    private static boolean transferToPrimaryScope(FreezeSession donor, StringBuilder out) {
        List<FreezeSession> recipients = activePrimaryAppScopeSessions(donor.userId, donor.packageName, donor.token);
        if (recipients.isEmpty()) return false;
        FreezeSession recipient = recipients.get(0);
        FreezeSession merged = new FreezeSession();
        merged.token = recipient.token;
        merged.userId = recipient.userId;
        merged.packageName = recipient.packageName;
        merged.owner = recipient.owner;
        merged.startedAt = recipient.startedAt;
        merged.activePrimary = recipient.activePrimary;
        merged.observedUid = recipient.observedUid;
        merged.respawnGuard = recipient.respawnGuard;
        merged.nativeUidObserver = recipient.nativeUidObserver;
        merged.nativeV1Observer = recipient.nativeV1Observer;
        merged.nativeV2LeafObserver = recipient.nativeV2LeafObserver;
        merged.backupWakeLock = recipient.backupWakeLock;
        merged.renameObserver = recipient.renameObserver;
        merged.uidGuardRequested = recipient.uidGuardRequested;
        List<FreezeEntry> candidates = new ArrayList<>(recipient.entries);
        candidates.addAll(donor.entries);
        for (FreezeEntry entry : candidates) {
            int duplicate = -1;
            for (int i = 0; i < merged.entries.size(); i++) {
                FreezeEntry previous = merged.entries.get(i);
                if (previous.pid == entry.pid && previous.uid == entry.uid
                        && previous.procStartTime == entry.procStartTime
                        && java.util.Objects.equals(previous.path, entry.path)) { duplicate = i; break; }
            }
            if (duplicate >= 0) {
                FreezeEntry previous = merged.entries.get(duplicate);
                if (!isV1FreezerPath(entry.path)) {
                    previous.sawThaw |= entry.sawThaw;
                    // A zero request observed before a guard mutation supersedes any stale one.
                    if ("0".equals(previous.originalFreeze) || !"0".equals(entry.originalFreeze)) continue;
                } else if (previous.startedAt < entry.startedAt
                        || (previous.startedAt == entry.startedAt && "0".equals(previous.originalFreeze))) continue;
            }
            FreezeEntry copy = decodeEntry(encodeEntry(entry));
            if (copy == null) return false;
            copy.keptFrozen = entry.keptFrozen;
            copy.v1ManagedProcs = entry.v1ManagedProcs;
            copy.token = merged.token;
            copy.owner = merged.owner;
            copy.sawThaw = entry.sawThaw || (duplicate >= 0 && merged.entries.get(duplicate).sawThaw);
            if (duplicate < 0) merged.entries.add(copy); else merged.entries.set(duplicate, copy);
        }
        if (!replacePersistentSession(merged, out)) return false;
        SESSIONS.put(merged.token, merged);
        out.append("CGROUP_FREEZE_OWNERSHIP_TRANSFER donor=").append(donor.token)
                .append(" recipient=").append(merged.token).append(" entries=").append(merged.entries.size()).append('\n');
        return true;
    }

    private static boolean replacePersistentSession(FreezeSession replacement, StringBuilder out) {
        return publishFreezeState(replacement,out,true);
    }
    private static boolean publishFreezeState(FreezeSession replacement, StringBuilder out, boolean replace) {
        File state = new File(STATE_FILE);
        File temporary = new File(STATE_FILE + ".transfer." + android.os.Process.myPid());
        try {
            String raw = state.exists() ? new String(java.nio.file.Files.readAllBytes(state.toPath()), StandardCharsets.UTF_8) : "";
            try (FileOutputStream stream = new FileOutputStream(temporary, false)) {
                for (String line : raw.split("\\n")) {
                    if (line.trim().isEmpty()) continue;
                    FreezeEntry entry = decodeEntry(line);
                    if (replace && entry != null && entry.token == replacement.token) continue;
                    stream.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                }
                for (FreezeEntry entry : replacement.entries)
                    stream.write((encodeEntry(entry) + "\n").getBytes(StandardCharsets.UTF_8));
                stream.getFD().sync();
            }
            if (!temporary.renameTo(state)) throw new java.io.IOException("ownership transfer rename failed");
            TimelineUtil.syncDirectory(state.getAbsoluteFile().getParentFile());
            return true;
        } catch (Throwable failure) {
            temporary.delete();
            out.append("CGROUP_FREEZE_OWNERSHIP_TRANSFER_FAILED stateRetained=true error=")
                    .append(sanitize(failure.toString())).append('\n');
            return false;
        }
    }

    private static boolean isPrimaryAppScopeOwner(String owner) {
        String safeOwner = owner == null ? "" : owner.trim();
        return "backup_app_scope".equals(safeOwner) || "restore_app_scope".equals(safeOwner);
    }

    private static boolean isProcessObserverOwner(String owner) {
        String safeOwner = owner == null ? "" : owner.trim();
        return safeOwner.startsWith("processObserver");
    }

    private static int selectedPidForStartOwner(int explicitPid, String owner) {
        return explicitPid > 0 && isPrimaryAppScopeOwner(owner) ? -1 : explicitPid;
    }

    private static StartPidResult tryNativeFreezePid(FreezeSession session, PidInfo p, int timeoutMs, StringBuilder out) {
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty()) return null;
        long startMs = System.currentTimeMillis();
        StartPidResult result = new StartPidResult();
        try {
            NativeRun run = runNativeCommand(helper, new String[] {"freeze-pid", String.valueOf(p.pid), String.valueOf(timeoutMs), session.packageName, String.valueOf(session.userId)}, "FREEZE " + p.pid + " " + timeoutMs + " " + session.packageName + " " + session.userId, timeoutMs + 1200);
            out.append("CGROUP_FREEZE_NATIVE_HELPER_FREEZE pid=").append(p.pid)
                    .append(" helper=").append(sanitize(helper))
                    .append(" viaDaemon=").append(run.viaDaemon)
                    .append(" exit=").append(run.exitCode)
                    .append(" timedOut=").append(run.timedOut)
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append(" output=").append(sanitize(run.output))
                    .append('\n');
            if (run.timedOut || run.exitCode != 0 || !containsToken(run.output, "ok=true")) {
                result.reason = containsToken(run.output, "noRetry=true") ? "native_freeze_uncertain" : "native_helper_failed";
                return result;
            }
            String freezePath = valueOfKey(run.output, "path");
            String beforeFreeze = normalizeFreezeValue(valueOfKey(run.output, "beforeFreeze"));
            String beforeFrozen = normalizeFreezeValue(valueOfKey(run.output, "beforeFrozen"));
            String uidRaw = valueOfKey(run.output, "uid");
            int nativeUid = parseInt(uidRaw, p.uid);
            if (freezePath.isEmpty()) {
                result.reason = "native_helper_missing_path";
                return result;
            }
            boolean originallyFrozen = "1".equals(beforeFreeze) || "1".equals(beforeFrozen);
            FreezeEntry e = new FreezeEntry();
            e.token = session.token;
            e.userId = session.userId;
            e.packageName = session.packageName;
            e.pid = p.pid;
            e.uid = nativeUid;
            e.processName = p.cmdline;
            e.path = freezePath;
            e.originalFreeze = "1".equals(beforeFreeze) ? "1" : "0";
            e.originalFrozen = originallyFrozen ? "1" : "0";
            e.startedAt = session.startedAt;
            e.procStartTime = nativeStartTime(run.output);
            e.owner = session.owner;
            preserveScopeBaseline(e, session.entries);
            session.entries.add(e);
            result.ok = true;
            result.originallyFrozen = "1".equals(e.originalFrozen);
            result.reason = "ok_native";
            return result;
        } catch (Throwable t) {
            out.append("CGROUP_FREEZE_NATIVE_HELPER_ERROR pid=").append(p.pid)
                    .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append('\n');
            result.reason = "native_helper_exception";
            return result;
        }
    }

    private static Boolean tryNativeRestorePath(FreezeEntry e, String target, int timeoutMs, StringBuilder out, String tagPrefix) {
        // UID parent records have no Binder endpoint; restore them directly first.
        if (e.pid < 0 && "timeline".equals(e.owner)) return null;
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty()) return null;
        long startMs = System.currentTimeMillis();
        try {
            NativeRun run = runNativeCommand(helper, new String[] {"thaw-pid", String.valueOf(e.pid), e.path, target, String.valueOf(timeoutMs)}, "THAW_PID " + e.pid + " " + e.path + " " + target + " " + timeoutMs, timeoutMs + 1200);
            boolean ok = !run.timedOut && run.exitCode == 0 && containsToken(run.output, "ok=true");
            out.append(tagPrefix).append("_NATIVE_HELPER_RESTORE pid=").append(e.pid)
                    .append(" helper=").append(sanitize(helper))
                    .append(" viaDaemon=").append(run.viaDaemon)
                    .append(" target=").append(sanitize(target))
                    .append(" exit=").append(run.exitCode)
                    .append(" timedOut=").append(run.timedOut)
                    .append(" ok=").append(ok)
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append(" output=").append(sanitize(run.output))
                    .append('\n');
            return ok;
        } catch (Throwable t) {
            out.append(tagPrefix).append("_NATIVE_HELPER_RESTORE_ERROR pid=").append(e.pid)
                    .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append('\n');
            return Boolean.FALSE;
        }
    }

    static String ensureNativeDaemonForBatch(String reason) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "ensureNativeDaemonForBatch",
                () -> ensureNativeDaemonForBatchLocked(reason));
    }

    private static String ensureNativeDaemonForBatchLocked(String reason) {
        long startMs = System.currentTimeMillis();
        batchDaemonPinned = true;
        batchDaemonPinnedAt = startMs;
        String safeReason = reason == null || reason.trim().isEmpty() ? "batch" : reason.trim();
        String helper = findNativeHelper();
        boolean helloBefore = false;
        String helloBeforeOutput = "";
        try {
            NativeRun h = runNativeDaemonCommand("HELLO", 600);
            helloBeforeOutput = h.output == null ? "" : h.output;
            if (!h.timedOut && h.exitCode == 0 && helloBeforeOutput.contains("CGFREEZER_DAEMON_HELLO ok=true")) {
                helloBefore = true;
                if (daemonStartingProcess == null)
                    rememberInheritedFreezer(parseInt(valueOfKey(helloBeforeOutput, "pid"), -1));
                publishDaemonCache(Boolean.TRUE, System.currentTimeMillis());
            }
        } catch (Throwable t) {
            helloBeforeOutput = t.getClass().getSimpleName() + ":" + t.getMessage();
        }
        boolean ok = helloBefore;
        boolean started = false;
        String caps = "";
        if (!ok) {
            publishDaemonCache(null, 0L);
            ok = ensureNativeDaemon();
            started = ok;
        }
        if (ok) {
            try {
                NativeRun c = runNativeDaemonCommand("CAPS", 800);
                caps = c.output == null ? "" : c.output;
            } catch (Throwable t) {
                caps = t.getClass().getSimpleName() + ":" + t.getMessage();
            }
        }
        StringBuilder out = new StringBuilder();
        out.append("CGROUP_FREEZE_DAEMON_ENSURE ok=").append(ok)

                .append(" reason=").append(sanitize(safeReason))
                .append(" helper=").append(sanitize(helper == null ? "" : helper))
                .append(" socket=").append(sanitize(DAEMON_SOCKET))
                .append(" helloBefore=").append(helloBefore)
                .append(" started=").append(started)
                .append(" viaDaemon=").append(ok)
                .append(" persistent=true closeOnAppStop=false daemonNoExit=true perAppFastCommand=true uidPidByC=true pinned=").append(batchDaemonPinned)
                .append(" pinnedAt=").append(batchDaemonPinnedAt)
                .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                .append(" hello=").append(sanitize(helloBeforeOutput))
                .append(" caps=").append(sanitize(caps))
                .append('\n');
        // Keep the display preview above for older callers. Negotiation reads a
        // separate single native record; sanitizing it destroys token boundaries.
        if (caps.startsWith("CGFREEZER_DAEMON_CAPS ") && caps.indexOf('\n') < 0
                && caps.indexOf('\r') < 0 && caps.indexOf('\0') < 0) {
            out.append(caps).append('\n');
        } else {
            out.append("CGFREEZER_DAEMON_CAPS ok=false\n");
        }
        return new OperationResult("cgroup-daemon-ensure", ok).appendTo(out.toString());
    }

    static synchronized List<Integer> ownedPids(int token) {
        List<Integer> pids = new ArrayList<>();
        FreezeSession session = SESSIONS.get(token);
        if (session != null) for (FreezeEntry entry : session.entries) if (entry.pid > 0) pids.add(entry.pid);
        return pids;
    }

    private static long nativeStartTime(String output) {
        try { return Long.parseLong(valueOfKey(output, "startTime")); }
        catch (NumberFormatException invalid) { return -1; }
    }

    private static long procStartTime(int pid) {
        try {
            String stat = new String(java.nio.file.Files.readAllBytes(new File("/proc/" + pid + "/stat").toPath()), java.nio.charset.StandardCharsets.UTF_8);
            return startFromStat(stat);
        } catch (Exception e) { return -1; }
    }

    // A new v1 receipt reports the original restore destination in
    // path and the actual managed freezer in groupState. Keep them distinct.
    private static String managedV1Receipt(String raw, int pid) {
        String suffix = "/speedbackup_frozen_" + pid + "/freezer.state";
        for (String line : raw.split("\n")) {
            if (!line.startsWith("CGFREEZER_FREEZE_DONE ") || !"true".equals(valueOfKey(line, "ok"))
                    || !"v1".equals(valueOfKey(line, "backend"))
                    || !Integer.toString(pid).equals(valueOfKey(line, "pid"))) continue;
            String state = valueOfKey(line, "groupState");
            if (state.endsWith(suffix)) return state.substring(0, state.length() - "freezer.state".length()) + "cgroup.procs";
        }
        return null;
    }

    private static boolean isOwnedV1PidFrozen(FreezeEntry entry) {
        String group = "/speedbackup_frozen_" + entry.pid;
        if (entry.v1ManagedProcs == null || !entry.v1ManagedProcs.endsWith(group + "/cgroup.procs")) return false;
        try {
            File procs = new File(entry.v1ManagedProcs);
            if (!entry.v1ManagedProcs.equals(procs.getCanonicalPath())) return false;
            String pid = Integer.toString(entry.pid);
            if (!java.util.Arrays.asList(readFileTrim(procs, 4096).split("\\s+")).contains(pid)) return false;
            if (!"FROZEN".equals(readFileTrim(new File(procs.getParentFile(), "freezer.state"), 64))) return false;
            String cgroup = readFileTrim(new File("/proc/" + pid + "/cgroup"), 16384);
            for (String row : cgroup.split("\\n")) {
                String[] fields = row.split(":", 3);
                if (fields.length == 3 && group.equals(fields[2])
                        && java.util.Arrays.asList(fields[1].split(",")).contains("freezer")) {
                    return procStartTime(entry.pid) == entry.procStartTime && readStatusUid(entry.pid) == entry.uid;
                }
            }
        } catch (Exception unavailable) {
            return false;
        }
        return false;
    }

    static synchronized boolean isOwnedPidFrozen(int user, String pkg, int pid) {
        for (FreezeSession session : SESSIONS.values()) {
            if (session.userId != user || !pkg.equals(session.packageName)) continue;
            for (FreezeEntry entry : session.entries) {
                if (entry.pid != pid || entry.procStartTime <= 0 || entry.procStartTime != procStartTime(pid)) continue;
                if (readStatusUid(pid) != entry.uid || !isLivePackageProcess(pid, entry.uid, readProcCmdline(pid), pkg)) continue;
                if (isV1FreezerPath(entry.path)) {
                    if (isOwnedV1PidFrozen(entry)) return true;
                    continue;
                }
                try {
                    String members = readFileTrim(new File(new File(entry.path).getParentFile(), "cgroup.procs"), 65536);
                    boolean present = false;
                    for (String member : members.split("\\s+")) if (member.equals(Integer.toString(pid))) present = true;
                    if (!present) continue;
                    if ("1".equals(normalizeFreezeValue(readFileTrim(new File(entry.path), 64)))
                        && "1".equals(parseEventsValue(readFileTrim(eventsFileForFreezePath(entry.path), 4096), "frozen"))) return true; }
                catch (Exception ignored) { continue; }
            }
        }
        // A process born below our frozen UID can have a zero leaf request.
        // Such a PID deliberately has no per-leaf restoration entry.
        List<FreezeSession> owners = activePrimaryAppScopeSessions(user, pkg, -1);
        long birth = procStartTime(pid);
        if (owners.size() == 1 && birth > 0) {
            try {
                NativeRun response = runNativeDaemonCommand("SCOPE_PID_COVERED " + user + " " + pkg + " "
                        + owners.get(0).token + " " + pid + " " + birth, 1000);
                return !response.timedOut && response.exitCode == 0
                        && "CGFREEZER_SCOPE result=COVERED".equals(response.output.trim());
            } catch (Exception unavailable) {
                return false;
            }
        }
        return false;
    }

    static boolean resumePackagePids(int user, String pkg, String csv) {
        if (!csv.matches("[0-9]+(?:,[0-9]+)*")) return false;
        String helper = findNativeHelper();
        if (helper == null) return false;
        try {
            NativeRun result = runNativeCommand(helper, new String[]{"resume-pids", pkg, String.valueOf(user), csv},
                    "RESUME_PIDS " + pkg + " " + user + " " + csv, 1500);
            return result.exitCode == 0 && containsToken(result.output, "ok=true");
        } catch (Exception e) { return false; }
    }

    static String killPackage(int userId, String packageName, int eventPid,
                                           int timeoutMs, String owner) {
        return CgroupLockMetrics.measure(CgroupFreezeUtil.class, "killPackage",
                () -> killPackageLocked(userId, packageName, eventPid, timeoutMs, owner));
    }

    private static String killPackageLocked(int userId, String packageName, int eventPid,
                                           int timeoutMs, String owner) {
        if (AudioPlaybackGuard.blocks(userId, packageName)) return "CGROUP_NATIVE_KILL_DONE ok=false reason=audio_playback_guard remain=-1\n";
        long startMs = System.currentTimeMillis();
        String pkg = safePackage(packageName);
        int safeEventPid = eventPid > 0 ? eventPid : -1;
        int safeTimeoutMs = clamp(timeoutMs, 100, 3000, 700);
        String safeOwner = safeWord(owner == null || owner.trim().isEmpty() ? "native-kill" : owner.trim());
        StringBuilder out = new StringBuilder(8192);
        out.append("CGROUP_NATIVE_KILL_BEGIN")
                .append(" user=").append(userId)
                .append(" package=").append(sanitize(pkg))
                .append(" eventPid=").append(safeEventPid)
                .append(" timeoutMs=").append(safeTimeoutMs)
                .append(" owner=").append(sanitize(safeOwner))
                .append(" requiredCap=").append(NATIVE_KILL_PACKAGE_CAP)
                .append('\n');
        if (pkg.isEmpty() || userId < 0) {
            out.append("CGROUP_NATIVE_KILL_DONE ok=false reason=bad_args remain=-1 elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty()) {
            out.append("CGROUP_NATIVE_KILL_DONE ok=false reason=no_native_helper remain=-1 elapsedMs=")
                    .append(System.currentTimeMillis() - startMs).append('\n');
            return out.toString();
        }
        int commandTimeoutMs = Math.min(5000, Math.max(1200, safeTimeoutMs + 900));
        try {
            NativeRun run = runNativeCommand(helper,
                    new String[] {"kill-package", pkg, String.valueOf(userId), String.valueOf(safeEventPid), String.valueOf(safeTimeoutMs)},
                    "KILL_PKG " + pkg + " " + userId + " " + safeEventPid + " " + safeTimeoutMs,
                    commandTimeoutMs);
            String raw = run.output == null ? "" : run.output.trim();
            String doneLine = "";
            if (!raw.isEmpty()) {
                for (String line : raw.split("\n")) {
                    if (line == null) continue;
                    String trimmed = line.trim();
                    if (trimmed.startsWith("CGFREEZER_KILL_PKG_DONE ")) doneLine = trimmed;
                    if (!trimmed.isEmpty()) out.append(trimmed).append('\n');
                }
            }
            boolean doneOk = containsToken(doneLine, "ok=true");
            boolean commandOk = !run.timedOut && doneOk && (run.viaDaemon || run.exitCode == 0);
            int remain = parseInt(valueOfKey(doneLine, "remain"), -1);
            int signaled = parseInt(valueOfKey(doneLine, "signaled"), 0);
            int passes = parseInt(valueOfKey(doneLine, "passes"), 0);
            String reason = valueOfKey(doneLine, "reason");
            if (reason.isEmpty()) reason = commandOk ? "ok" : "native_command_failed";
            out.append("CGROUP_NATIVE_KILL_DONE ok=").append(commandOk)
                    .append(" package=").append(sanitize(pkg))
                    .append(" user=").append(userId)
                    .append(" eventPid=").append(safeEventPid)
                    .append(" owner=").append(sanitize(safeOwner))
                    .append(" helper=").append(sanitize(helper))
                    .append(" viaDaemon=").append(run.viaDaemon)
                    .append(" exit=").append(run.exitCode)
                    .append(" timedOut=").append(run.timedOut)
                    .append(" remain=").append(remain)
                    .append(" signaled=").append(signaled)
                    .append(" passes=").append(passes)
                    .append(" reason=").append(sanitize(reason))
                    .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append('\n');
        } catch (Throwable t) {
            out.append("CGROUP_NATIVE_KILL_DONE ok=false package=").append(sanitize(pkg))
                    .append(" user=").append(userId)
                    .append(" eventPid=").append(safeEventPid)
                    .append(" owner=").append(sanitize(safeOwner))
                    .append(" reason=exception error=")
                    .append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                    .append(" remain=-1 elapsedMs=").append(System.currentTimeMillis() - startMs)
                    .append('\n');
        }
        return out.toString();
    }

    static boolean isNativePackageKillOk(String output) {
        if (output == null || output.isEmpty()) return false;
        for (String line : output.split("\n")) {
            String trimmed = line == null ? "" : line.trim();
            if (trimmed.startsWith("CGROUP_NATIVE_KILL_DONE ") && containsToken(trimmed, "ok=true")) return true;
        }
        return false;
    }

    // ProcessBuilder closes nonstandard child fds. Keep a root-owned descriptor
    // in this parent until exec completes, so ancestor renames cannot swap the image.
    static Process startPinned(ProcessBuilder builder) throws java.io.IOException {
        String path=builder.command().get(0);
        try {
            java.io.FileDescriptor fd=android.system.Os.open(path,android.system.OsConstants.O_RDONLY
                    | android.system.OsConstants.O_NOFOLLOW | android.system.OsConstants.O_NONBLOCK,0);
            try (android.os.ParcelFileDescriptor pin=android.os.ParcelFileDescriptor.dup(fd)) {
                android.system.StructStat exe=android.system.Os.fstat(pin.getFileDescriptor());
                if (!android.system.OsConstants.S_ISREG(exe.st_mode) || exe.st_uid!=0 || exe.st_nlink!=1
                        || (exe.st_mode&0022)!=0 || (exe.st_mode&0100)==0)
                    throw new java.io.IOException("unsafe native helper");
                builder.command().set(0,"/proc/"+android.os.Process.myPid()+"/fd/"+pin.getFd());
                return builder.start();
            } finally { android.system.Os.close(fd); }
        } catch (android.system.ErrnoException e) { throw new java.io.IOException("native helper unavailable",e); }
    }

    static String nativeHelperPath() {
        return findNativeHelper();
    }

    static String nativeDaemonSocketPath() {
        return ensureNativeDaemon() ? DAEMON_SOCKET : null;
    }

    private static String findNativeHelper() {
        for (String path : HELPER_CANDIDATES) {
            try {
                File f = new File(path);
                android.system.StructStat base = android.system.Os.lstat(f.getParentFile().getParent());
                if (!android.system.OsConstants.S_ISDIR(base.st_mode) || base.st_uid != 0 || (base.st_mode & 0022) != 0) continue;
                android.system.StructStat dir = android.system.Os.lstat(f.getParent());
                android.system.StructStat exe = android.system.Os.lstat(path);
                if (android.system.OsConstants.S_ISDIR(dir.st_mode) && dir.st_uid == 0
                        && (dir.st_mode & 0022) == 0 && android.system.OsConstants.S_ISREG(exe.st_mode)
                        && exe.st_uid == 0 && exe.st_nlink == 1 && (exe.st_mode & 0022) == 0
                        && f.canExecute()) return path;
            } catch (android.system.ErrnoException | SecurityException ignored) {}
        }
        return null;
    }

    private static synchronized void publishDaemonCache(Boolean ok, long at) {
        daemonCacheOk = ok;
        daemonCacheAt = at;
        daemonCacheGeneration++;
    }

    private static synchronized void invalidateDaemonCache(long generation) {
        // An older failed request must not discard a newer successful startup.
        if (generation == daemonCacheGeneration) publishDaemonCache(Boolean.FALSE, System.currentTimeMillis());
    }

    private static NativeRun runNativeCommand(String helper, String[] helperArgs, String daemonCommand, int timeoutMs) throws Exception {
        final boolean ready;
        final long generation;
        synchronized (CgroupFreezeUtil.class) {
            ready = ensureNativeDaemon();
            generation = daemonCacheGeneration;
        }
        // Only lifecycle/cache work is newly serialized; do not hold its monitor
        // around an otherwise independent socket request or native fallback.
        if (ready) {
            try {
                NativeRun daemonRun = runNativeDaemonCommand(daemonCommand, timeoutMs);
                if (!daemonRun.timedOut && daemonRun.exitCode == 0 && daemonRun.output != null && daemonRun.output.trim().length() > 0) {
                    daemonRun.viaDaemon = true;
                    return daemonRun;
                }
            } catch (Throwable ignored) {}
            // Empty/nonzero/timeout replies are transport failures too. Do not
            // leave the batch-pinned hot path pointing at a dead daemon.
            invalidateDaemonCache(generation);
            return uncertainDaemonResult(daemonCommand);
        }
        // A failed HELLO/transport does not prove its native worker exited.
        // Never overlap it with a CLI mutation; recover through the daemon.
        synchronized (CgroupFreezeUtil.class) {
            if (daemonMayHaveWorkers) return uncertainDaemonResult(daemonCommand);
            return runNativeHelper(helper, helperArgs, timeoutMs);
        }
    }

    private static NativeRun uncertainDaemonResult(String command) {
        NativeRun r = new NativeRun();
        r.exitCode = 75;
        r.timedOut = true;
        r.viaDaemon = true;
        r.output = "CGFREEZER_COMMAND_UNCERTAIN noRetry=true command=" + command.split(" ", 2)[0];
        return r;
    }

    // A replacement JVM may initially see its predecessor's freezer.
    // Require a reaped child or a vanished inherited peer. Only the native
    // owner lock + nonblocking connect may authorize removing a stale socket.
    static synchronized boolean recoverIdleFreezer() {
        if (!"1".equals(System.getenv("SPEEDBACKUP_NATIVE_PREWARM_ENABLED"))) return false;
        if (daemonStartingProcess != null) {
            if (daemonStartingProcess.isAlive()) return false;
        } else if (inheritedFreezerPid <= 1) {
            // Ping can succeed before the asynchronous prewarm records the inherited peer.
            // Observe it now, but never start a replacement on this unconfirmed request.
            try {
                NativeRun hello = runNativeDaemonCommand("HELLO", 600);
                if (!hello.timedOut && hello.exitCode == 0 && hello.output != null
                        && hello.output.contains("CGFREEZER_DAEMON_HELLO ok=true")) {
                    int pid = parseInt(valueOfKey(hello.output, "pid"), -1);
                    if (pid > 1) {
                        rememberInheritedFreezer(pid);
                        daemonMayHaveWorkers = true;
                    }
                }
            } catch (Exception ignored) { /* Missing evidence is not permission to replace. */ }
            DiagnosticLog.write("daemon_health.log", "FREEZER_RECOVERY deferred=true inheritedPid=" + inheritedFreezerPid);
            return false;
        } else if (inheritedStillPossible(inheritedFreezerPid, inheritedFreezerStart)) return false;
        publishDaemonCache(null, 0L);
        boolean ok = ensureNativeDaemon();
        DiagnosticLog.write("daemon_health.log", "FREEZER_RECOVERY epochMs=" + System.currentTimeMillis()
                + " owner=" + android.os.Process.myPid() + " inheritedPid=" + inheritedFreezerPid + " ready=" + ok);
        return ok;
    }

    static synchronized boolean ensureNativeDaemon() {
        long now = System.currentTimeMillis();
        if (daemonCacheOk != null && Boolean.TRUE.equals(daemonCacheOk) && batchDaemonPinned) {
            return true;
        }
        if (daemonCacheOk != null && now - daemonCacheAt >= 0 && now - daemonCacheAt < (Boolean.TRUE.equals(daemonCacheOk) ? DAEMON_CACHE_TTL_MS : DAEMON_RETRY_MS)) {
            return Boolean.TRUE.equals(daemonCacheOk);
        }
        try {
            NativeRun hello = runNativeDaemonCommand("HELLO", 600);
            if (!hello.timedOut && hello.output.contains("CGFREEZER_DAEMON_HELLO ok=true")) {
                daemonMayHaveWorkers = true;
                publishDaemonCache(Boolean.TRUE, now);
                return true;
            }
        } catch (Throwable ignored) {}
        if (daemonStartingProcess != null && daemonStartingProcess.isAlive()) {
            publishDaemonCache(Boolean.FALSE, now);
            return false;
        }
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty()) {
            publishDaemonCache(Boolean.FALSE, now);
            return false;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(helper, "cgfreezer", "daemon", DAEMON_SOCKET);
            pb.environment().put("SPEEDBACKUP_FREEZER_OWNER_PID", String.valueOf(android.os.Process.myPid()));
            // Replies use the local socket and guard diagnostics go to
            // logcat directly. Discard unused process output in the kernel
            // instead of waking an ART reader for each formatting fragment.
            pb.redirectErrorStream(true).redirectOutput(new File("/dev/null"));
            final Process started = startPinned(pb);
            daemonStartingProcess = started;
            daemonMayHaveWorkers = true;
            for (int i = 0; i < 10; i++) {
                sleepQuiet(80);
                try {
                    NativeRun hello = runNativeDaemonCommand("HELLO", 600);
                    if (!hello.timedOut && hello.output.contains("CGFREEZER_DAEMON_HELLO ok=true")) {
                        publishDaemonCache(Boolean.TRUE, System.currentTimeMillis());
                        return true;
                    }
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        publishDaemonCache(Boolean.FALSE, System.currentTimeMillis());
        return false;
    }

    // Read-only query against the current run's existing daemon. Do not start
    // a daemon here: the shell retains the established fallback path.
    static String wchanPidList(int userId, String pids, String expect) throws Exception {
        return runNativeDaemonCommand("WCHAN_PID_LIST " + userId + " " + pids + " " + expect, 1500).output;
    }

    // A mixed package can have Android-frozen siblings even after a successful
    // release. Exempt only exact live identities verified at stop, never unknowns.
    static boolean onlyPreservedFreezes(FreezeSession scope, String wchan) {
        if (scope == null) return false;
        int matched = 0, expected = -1;
        for (String row : wchan.split("\n")) {
            if (row.startsWith("CGFREEZER_WCHAN_DONE ")) {
                if (!containsToken(row, "reason=expect_mismatch")) return false;
                expected = parseInt(valueOfKey(row, "mismatch"), -1);
            }
            if (!row.startsWith("CGFREEZER_WCHAN_ENTRY ") || !containsToken(row, "match=false")) continue;
            if (!containsToken(row, "freezeKind=v2")) return false;
            int pid = parseInt(valueOfKey(row, "pid"), -1);
            int uid = parseInt(valueOfKey(row, "uid"), -1);
            boolean preserved = false;
            for (FreezeEntry e : scope.entries) {
                if (e.keptFrozen && e.pid == pid && e.uid == uid && e.procStartTime > 0
                        && procStartTime(pid) == e.procStartTime) { preserved = true; break; }
            }
            if (!preserved) return false;
            matched++;
        }
        return matched > 0 && matched == expected;
    }

    // Backup correction must never thaw the entire package: its siblings
    // may still be held by Android. Reuse the native identity-checked batch.
    static synchronized String correctiveThawPackage(FreezeSession scope, String wchan, int timeoutMs, boolean verifyOnly) {
        if (scope == null || !"backup_app_scope".equals(scope.owner)
                || !activePrimaryAppScopeSessions(scope.userId, scope.packageName, -1).isEmpty()) return "";
        StringBuilder out = new StringBuilder();
        for (FreezeEntry e : scope.entries) {
            if (!e.sawThaw || !"0".equals(e.originalFreeze) || isV1FreezerPath(e.path) || e.pid <= 0
                    || e.procStartTime <= 0 || e.uid < 10000 || e.path == null
                    || !e.path.endsWith("/pid_" + e.pid + "/cgroup.freeze")) continue;
            boolean mismatch = false;
            for (String row : wchan.split("\n")) {
                if (row.startsWith("CGFREEZER_WCHAN_ENTRY ") && containsToken(row, "match=false")
                        && containsToken(row, "freezeKind=v2") && containsToken(row, "pid=" + e.pid)
                        && containsToken(row, "uid=" + e.uid)) { mismatch = true; break; }
            }
            if (!mismatch || procStartTime(e.pid) != e.procStartTime || readStatusUid(e.pid) != e.uid) continue;
            String group = "/uid_" + e.uid + "/pid_" + e.pid;
            String path = e.path.substring(0, e.path.length() - "/cgroup.freeze".length());
            if (!(path.equals(CGROUP_ROOT + group) || path.equals(CGROUP_ROOT + "/apps" + group)
                    || path.equals(CGROUP_ROOT + "/app" + group))) continue;
            try {
                if (!java.util.Arrays.asList(readFileTrim(new File("/proc/" + e.pid + "/cgroup"), 16384).split("\n"))
                        .contains("0::" + path.substring(CGROUP_ROOT.length()))) continue;
                if (!"1".equals(readFileTrim(new File(e.path), 64))) continue;
                if (verifyOnly) return "CGROUP_BACKUP_CORRECTIVE_STILL_FROZEN pid=" + e.pid + "\n";
                FreezeSession retry = new FreezeSession();
                retry.userId = scope.userId;
                retry.packageName = scope.packageName;
                retry.owner = scope.owner;
                retry.entries.add(e);
                StopStats restored = tryRestoreBatch(retry, timeoutMs, out, "CGROUP_BACKUP_CORRECTIVE", true);
                if (restored == null || restored.failed != 0)
                    out.append("CGROUP_BACKUP_CORRECTIVE_FAILED pid=").append(e.pid).append('\n');
            } catch (Exception failure) {
                out.append("CGROUP_BACKUP_CORRECTIVE_FAILED pid=").append(e.pid).append('\n');
            }
        }
        return out.toString();
    }

    static String correctiveThawPackage(int userId, String pkg) throws Exception {
        return correctiveThawPackage(userId,pkg,700);
    }

    static String correctiveThawPackage(int userId, String pkg,int timeoutMs) throws Exception {
        if (userId < 0 || pkg == null || pkg.isEmpty() || !pkg.equals(safePackage(pkg))) {
            throw new IllegalArgumentException("invalid package");
        }
        String restored = restorePersistedPackage(userId, pkg, "local-read-corrective");
        if (!OperationResult.isOk(restored, "cgroup-restore-package")) return restored;
        // A shared UID or externally held parent may have unrelated frozen members.
        // Limit the corrective pass to the original package's live processes.
        String thaw = runNativeDaemonCommand("THAW_PKG " + pkg + " " + userId + " " + timeoutMs,
                Math.max(1500, timeoutMs + 500)).output;
        return restored + "\n" + thaw;
    }

    static NativeRun runNativeDaemonCommand(String command, int timeoutMs) throws Exception {
        return runNativeDaemonCommand(command, timeoutMs, null);
    }

    private static int putAscii(byte[] frame, int at, String value) {
        for (int i = 0; i < value.length(); i++) frame[at++] = (byte) value.charAt(i);
        return at;
    }

    private static int putNumber(byte[] frame, int at, long value) {
        frame[at++] = ' ';
        if (value < 0) frame[at++] = '-';
        int first = at;
        do {
            frame[at++] = (byte) ('0' + Math.abs(value % 10));
            value /= 10;
        } while (value != 0);
        for (int end = at - 1; first < end; first++, end--) {
            byte tmp = frame[first];
            frame[first] = frame[end];
            frame[end] = tmp;
        }
        return at;
    }

    private static int encodeMainFrame(byte[] frame, String pkg, int user, int timeout,
                                       int pid, long birth, int token, boolean v1) {
        int at = putAscii(frame, 0, "FREEZE_PKG_REFRESH ");
        at = putAscii(frame, at, pkg);
        at = putNumber(frame, at, user);
        at = putNumber(frame, at, timeout);
        at = putNumber(frame, at, pid);
        at = putNumber(frame, at, birth);
        at = putNumber(frame, at, token);
        return putAscii(frame, at, v1 ? " observer-main-v1\n" : " observer-main-v2\n");
    }

    private static NativeRun runNativeDaemonCommand(String command, int timeoutMs, LocalSocket prepared) throws Exception {
        // The single daemon reader starts a blocking read on accept.
        // Finish encoding before waking it, including for concurrent death events.
        byte[] frame = (command + "\n").getBytes(StandardCharsets.UTF_8);
        return sendDaemonFrame(frame, frame.length, timeoutMs, prepared);
    }

    private static NativeRun sendDaemonFrame(byte[] frame, int length, int timeoutMs, LocalSocket prepared) throws Exception {
        LocalSocket socket = prepared != null ? prepared : new LocalSocket();
        long entered = android.os.SystemClock.elapsedRealtimeNanos();
        try {
            socket.connect(new LocalSocketAddress(DAEMON_SOCKET, LocalSocketAddress.Namespace.FILESYSTEM));
            if (prepared == null) {
                try { socket.setSoTimeout(Math.max(100, timeoutMs)); } catch (Throwable ignored) {}
            }
            OutputStream os = socket.getOutputStream();
            os.write(frame, 0, length);
            long sent = android.os.SystemClock.elapsedRealtimeNanos();
            // LocalSocket writes directly to the socket. Its flush can poll
            // the peer's receive queue in 10 ms steps on older Android.
            // Half-close after the complete frame. Only the daemon reply
            // and EOF constitute a receipt, never the write itself.
            try { socket.shutdownOutput(); } catch (Throwable ignored) {}
            // A single leaf receipt normally fits in one read. Decode
            // directly from this array and grow only for bulk responses.
            // Never accept a truncated reply as a complete receipt.
            InputStream in = socket.getInputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            while (true) {
                if (total == buf.length) {
                    if (total == 262144) {
                        if (in.read() != -1) throw new java.io.IOException("daemon reply too large");
                        break;
                    }
                    buf = java.util.Arrays.copyOf(buf, buf.length * 2);
                }
                int n = in.read(buf, total, buf.length - total);
                if (n < 0) break;
                if (n == 0) throw new java.io.IOException("empty daemon read");
                total += n;
            }
            NativeRun r = new NativeRun();
            r.sentUs = sent / 1000;
            r.socketUs = (sent - entered) / 1000;
            r.exitCode = 0;
            r.timedOut = false;
            r.output = new String(buf, 0, total, StandardCharsets.UTF_8).trim();
            r.viaDaemon = true;
            return r;
        } catch (Throwable t) {
            if (t instanceof Exception) throw (Exception) t;
            throw new Exception(t);
        } finally {
            try { socket.close(); } catch (Throwable ignored) {}
        }
    }

    private static NativeRun runNativeHelper(String helper, String[] args, int timeoutMs) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(helper);
        cmd.add("cgfreezer");
        for (String arg : args) cmd.add(arg == null ? "" : arg);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process proc = startPinned(pb);
        ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
        Thread reader = new Thread(() -> {
            try (InputStream in = proc.getInputStream()) {
                byte[] buf = new byte[1024];
                int total = 0;
                int n;
                while ((n = in.read(buf)) >= 0 && total < 262144) {
                    out.write(buf, 0, n);
                    total += n;
                }
            } catch (Throwable ignored) {}
        }, "cgfreezer-reader");
        reader.setDaemon(true);
        reader.start();
        boolean done = proc.waitFor(Math.max(100, timeoutMs), TimeUnit.MILLISECONDS);
        if (!done) {
            try { proc.destroy(); } catch (Throwable ignored) {}
            try { proc.destroyForcibly(); } catch (Throwable ignored) {}
        }
        try { reader.join(200); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        NativeRun r = new NativeRun();
        r.timedOut = !done;
        r.exitCode = done ? proc.exitValue() : -999;
        r.output = new String(out.toByteArray()).trim();
        return r;
    }

    private static boolean containsToken(String output, String token) {
        return output != null && token != null && output.contains(token);
    }

    private static String valueOfKey(String output, String key) {
        if (output == null || key == null || key.isEmpty()) return "";
        String prefix = key + "=";
        String normalized = output.replace('\n', ' ').replace('\r', ' ');
        String[] parts = normalized.split("\\s+");
        for (String part : parts) {
            if (part != null && part.startsWith(prefix)) return part.substring(prefix.length());
        }
        return "";
    }

    private static int parseInt(String raw, int fallback) {
        try { return Integer.parseInt(raw == null ? "" : raw.trim()); } catch (Throwable ignored) { return fallback; }
    }
    private static boolean isV1FreezerPath(String path) {
        return path != null && path.contains("cgroup.procs") && !path.endsWith("cgroup.freeze");
    }

    private static boolean definitelyAbsent(File path) {
        if (path == null) return false;
        try {
            java.nio.file.Files.readAttributes(path.toPath(), java.nio.file.attribute.BasicFileAttributes.class,
                    java.nio.file.LinkOption.NOFOLLOW_LINKS);
            return false;
        } catch (java.nio.file.NoSuchFileException missing) { return true; }
        catch (Exception unavailable) { return false; }
    }

    private static StopStats tryRestoreBatch(FreezeSession session, int timeoutMs, StringBuilder out, String tag) {
        return tryRestoreBatch(session, timeoutMs, out, tag, false);
    }

    private static StopStats tryRestoreBatch(FreezeSession session, int timeoutMs, StringBuilder out, String tag, boolean singleRetry) {
        if (session.entries.size() < (singleRetry ? 1 : 2) || "timeline".equals(session.owner)) return null;
        StringBuilder plan = new StringBuilder();
        for (FreezeEntry e : session.entries) {
            if (e.pid <= 0 || e.uid < 10000 || e.procStartTime <= 0 || !"0".equals(e.originalFreeze)
                    || e.path == null || !e.path.endsWith("/cgroup.freeze") || e.path.matches(".*[\\s,:].*")
                    || !new File(e.path).exists() || procStartTime(e.pid) != e.procStartTime || readStatusUid(e.pid) != e.uid) return null;
            if (plan.length() > 0) plan.append(',');
            plan.append(e.pid).append(':').append(e.uid).append(':').append(e.procStartTime).append(':').append(e.path);
        }
        long budget = session.entries.size() * (timeoutMs + 1200L) + 1500;
        if (plan.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 3600 || budget > 300000) return null;
        StopStats stats = new StopStats();
        stats.failed = session.entries.size();
        try {
            // No mutation has been sent if ensure fails; normal per-entry path remains available.
            if (!ensureNativeDaemon()) return null;
            NativeRun run = runNativeDaemonCommand("THAW_BATCH " + session.packageName + " " + session.userId + " " + timeoutMs + " " + plan, (int) budget);
            out.append(tag).append("_NATIVE_BATCH output=").append(sanitize(run.output)).append('\n');
            if (run.timedOut || run.exitCode != 0) return stats;
            String done = "";
            int count = 0, restored = 0;
            for (String line : (run.output == null ? "" : run.output).split("\\n")) {
                if (line.startsWith("CGFREEZER_THAW_BATCH_DONE ")) done = line;
                if (!line.startsWith("CGFREEZER_THAW_BATCH_ENTRY ")) continue;
                if (count >= session.entries.size() || parseInt(valueOfKey(line,"index"),-1) != count
                        || parseInt(valueOfKey(line,"pid"),-1) != session.entries.get(count).pid) return stats;
                count++;
                if (containsToken(line,"ok=true")) restored++;
            }
            if (count != session.entries.size() || parseInt(valueOfKey(done,"checked"),-1) != count
                    || parseInt(valueOfKey(done,"restored"),-1) != restored
                    || parseInt(valueOfKey(done,"failed"),-1) != count-restored) return stats;
            stats.restored = restored;
            stats.failed = count-restored;
            return stats;
        } catch (Throwable failure) {
            out.append(tag).append("_NATIVE_BATCH_FAILED stateRetained=true error=").append(sanitize(failure.toString())).append('\n');
            return stats; // A possibly dispatched batch is never replayed per PID.
        }
    }

    private static StopStats restoreSession(FreezeSession session, int timeoutMs, StringBuilder out, String tagPrefix) {
        StopStats batch = tryRestoreBatch(session, timeoutMs, out, tagPrefix);
        if (batch != null) return batch;
        StopStats stats = new StopStats();
        List<FreezeEntry> ordered = new ArrayList<>(session.entries);
        if ("timeline".equals(session.owner)) ordered.sort((a, b) -> Boolean.compare(b.pid < 0, a.pid < 0));
        for (FreezeEntry e : ordered) {
            boolean v1Entry = isV1FreezerPath(e.path);
            File f = new File(e.path == null ? "" : e.path);
            try {
                String target = "1".equals(e.originalFreeze) ? "1" : "0";
                if (e.pid > 0 && new File("/proc/" + e.pid).exists()) {
                    long currentStart = procStartTime(e.pid);
                    int currentUid = readStatusUid(e.pid);
                    if (e.procStartTime <= 0 || currentStart <= 0 || currentUid < 0) {
                        stats.failed++;
                        out.append(tagPrefix).append("_RESTORE_FAILED reason=identity_unavailable stateRetained=true\n");
                        continue;
                    }
                    if (e.procStartTime != currentStart || e.uid != currentUid) {
                        stats.missingPath++;
                        out.append(tagPrefix).append("_RESTORE_ORIGINAL_PROCESS_GONE reason=identity_changed mutation=false\n");
                        continue;
                    }
                }
                if (!v1Entry && !f.exists()) {
                    boolean gone = e.pid > 0 ? definitelyAbsent(new File("/proc/" + e.pid))
                            : definitelyAbsent(f.getParentFile());
                    if (gone && definitelyAbsent(f)) {
                        stats.missingPath++;
                        out.append(tagPrefix).append("_RESTORE_PATH_MISSING ok=true reason=original_scope_gone\n");
                    } else {
                        stats.failed++;
                        out.append(tagPrefix).append("_RESTORE_PATH_UNAVAILABLE ok=false stateRetained=true\n");
                    }
                    continue;
                }
                // A pre-frozen v2 leaf was never ours to freeze again. Android
                // can clear its request while our UID guard still holds the task.
                // Leaving it untouched also closes the read-then-write race.
                if (!v1Entry && e.pid > 0 && "1".equals(target)
                        && (isPrimaryAppScopeOwner(session.owner) || isProcessObserverOwner(session.owner))) {
                    String live = readFileTrim(f, 64);
                    if (!"0".equals(live) && !"1".equals(live)) {
                        stats.failed++;
                        out.append(tagPrefix).append("_LIVE_REQUEST_UNKNOWN pid=").append(e.pid).append('\n');
                        continue;
                    }
                    // 0 is direct evidence of a late clear (even after the last
                    // refresh). 1 already matches the original request. Never
                    // race Android by writing a stale 1 in either case.
                    e.keptFrozen = "1".equals(live);
                    if (!e.keptFrozen) e.sawThaw = true;
                    stats.restored++;
                    out.append(tagPrefix).append("0".equals(live) ? "_KEEP_SYSTEM_THAW pid=" : "_BASELINE_CONFIRMED pid=")
                            .append(e.pid).append(" original=1 current=").append(live).append(" mutation=false\n");
                    continue;
                }
                Boolean nativeOk = tryNativeRestorePath(e, target, timeoutMs, out, tagPrefix);
                if (Boolean.TRUE.equals(nativeOk)) {
                    stats.restored++;
                    continue;
                }
                if (!(e.pid < 0 && "timeline".equals(e.owner))) {
                    stats.failed++;
                    out.append(tagPrefix).append("_RESTORE_FAIL_V1_NATIVE_REQUIRED pid=").append(e.pid)
                            .append(" path=").append(sanitize(e.path))
                            .append(" target=").append(sanitize(target))
                            .append(" nativeOk=").append(nativeOk)
                            .append('\n');
                    continue;
                }
                writeFileText(f, target + "\n");
                String rb = readFileTrim(f, 64);
                boolean eventOk = waitFrozenValue(e.path, target, timeoutMs, out, tagPrefix + "_WAIT_RESTORE");
                boolean ok = target.equals(normalizeFreezeValue(rb)) && eventOk;
                out.append(tagPrefix).append("_RESTORE pid=").append(e.pid)
                        .append(" path=").append(sanitize(e.path))
                        .append(" write=").append(target)
                        .append(" readback=").append(sanitize(rb))
                        .append(" eventOk=").append(eventOk)
                        .append(" ok=").append(ok)
                        .append('\n');
                if (ok) stats.restored++; else stats.failed++;
            } catch (Throwable t) {
                stats.failed++;
                out.append(tagPrefix).append("_RESTORE_ERROR pid=").append(e.pid)
                        .append(" path=").append(sanitize(e.path))
                        .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                        .append('\n');
            }
        }
        return stats;
    }

    private static String summaryLine(String stage, FreezeSession session, int checked, int frozen, int alreadyFrozen, int skipped, boolean stateFlag, int restored, int missingPath, int failed, boolean ok, long startMs) {
        String backend = summarizeBackends(session);
        String pids = summarizePids(session);
        StringBuilder line = new StringBuilder(256);
        line.append("CGROUP_FREEZER_SUMMARY stage=").append(stage)
                .append(" ok=").append(ok)
                .append(" token=").append(session == null ? -1 : session.token)
                .append(" user=").append(session == null ? -1 : session.userId)
                .append(" package=").append(session == null ? "-" : sanitize(session.packageName))
                .append(" backend=").append(backend)
                .append(" pids=").append(pids)
                .append(" checked=").append(checked)
                .append(" frozenCount=").append(frozen)
                .append(" alreadyFrozen=").append(alreadyFrozen)
                .append(" skipped=").append(skipped)
                .append(" restored=").append(restored)
                .append(" missingPath=").append(missingPath)
                .append(" failed=").append(failed)
                .append(" stateFlag=").append(stateFlag)
                .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                .append('\n');
        return line.toString();
    }

    private static String summarizeBackends(FreezeSession session) {
        if (session == null || session.entries.isEmpty()) return "none";
        boolean v1 = false;
        boolean v2 = false;
        boolean other = false;
        for (FreezeEntry e : session.entries) {
            if (isV1FreezerPath(e.path)) v1 = true;
            else if (e.path != null && e.path.endsWith("cgroup.freeze")) v2 = true;
            else other = true;
        }
        StringBuilder b = new StringBuilder();
        if (v2) b.append("v2");
        if (v1) { if (b.length() > 0) b.append('+'); b.append("v1"); }
        if (other) { if (b.length() > 0) b.append('+'); b.append("other"); }
        return b.length() == 0 ? "none" : b.toString();
    }

    private static String summarizePids(FreezeSession session) {
        if (session == null || session.entries.isEmpty()) return "-";
        StringBuilder b = new StringBuilder();
        int count = 0;
        for (FreezeEntry e : session.entries) {
            if (count >= 16) { b.append(",..."); break; }
            if (b.length() > 0) b.append(',');
            b.append(e.pid).append(':').append(e.uid);
            count++;
        }
        return sanitize(b.toString());
    }

    private static String doneLine(String stage, boolean ok, int token, int checked, int frozen, int skipped, String reason, long startMs) {
        boolean noAlive = !ok && frozen == 0 && "no_alive_pid".equals(reason);
        return new OperationResult("cgroup-start", ok).skipped(noAlive).token(token).counts(checked, frozen, 0, noAlive ? 0 : -1, -1).appendTo("CGROUP_FREEZE_" + stage + "_DONE ok=" + ok
                + " token=" + token
                + " checked=" + checked
                + " frozenCount=" + frozen
                + " skipped=" + skipped
                + " reason=" + sanitize(reason)
                + " outcome=" + (noAlive ? "skipped" : ok ? "ok" : "failed")
                + " elapsedMs=" + (System.currentTimeMillis() - startMs) + "\n");
    }

    private static boolean hasUnattributableProcess(android.content.pm.ComponentInfo[] components, String pkg) {
        if (components == null) return false;
        for (android.content.pm.ComponentInfo component : components) {
            if (component == null || !isPackageProcess(component.processName, pkg)) return true;
        }
        return false;
    }

    private static boolean needsUidGuard(FreezeSession session) {
        if ("backup_app_scope".equals(session.owner)) return true;
        if (!"restore_app_scope".equals(session.owner)) return false;
        // The daemon already watches leaves it froze. Pre-frozen leaves
        // belong to Android and need the independent parent guard instead.
        if (session.uidGuardRequested || session.respawnGuard) return true;
        for (FreezeEntry e : session.entries) {
            if ("1".equals(e.originalFrozen) && !isV1FreezerPath(e.path)) return true;
        }
        return false;
    }

    private static boolean beginBackupReadScope(FreezeSession session, StringBuilder out) {
        int uid = -1;
        boolean exclusive = false;
        boolean opaque = true;
        try {
            PackageManager pm = PackageManagerUtil.getPackageManager(HiddenApiHelper.getContext()).packageManager();
            PackageManagerHidden hidden = Refine.unsafeCast(pm);
            int flags = PackageManager.GET_ACTIVITIES | PackageManager.GET_RECEIVERS
                    | PackageManager.GET_PROVIDERS | PackageManager.GET_SERVICES;
            PackageInfo info = hidden.getPackageInfoAsUser(session.packageName, flags, session.userId);
            if (info != null && info.applicationInfo != null && session.packageName.equals(info.packageName)) {
                ApplicationInfo app = info.applicationInfo;
                uid = app.uid;
                if (uid < 0 || uid / 100000 != session.userId) throw new IllegalStateException("package_uid_mismatch");
                // A declared shared UID can acquire a peer during a running backup.
                // SDK sandboxes, isolated UIDs and persistent system services use the leaf policy.
                if (uid % 100000 >= 10000 && uid % 100000 <= 19999 && info.sharedUserId == null
                        && (app.flags & ApplicationInfo.FLAG_PERSISTENT) == 0) {
                    String[] owners = pm.getPackagesForUid(uid);
                    if (owners == null || !java.util.Arrays.asList(owners).contains(session.packageName))
                        throw new IllegalStateException("package_uid_owner_unavailable");
                    exclusive = owners.length == 1;
                }
                // A shared UID cannot attribute custom process names to one of its packages.
                // For an exclusive UID the native scan also checks every live process with that UID.
                opaque = !exclusive && (!isPackageProcess(app.processName, session.packageName)
                        || hasUnattributableProcess(info.activities, session.packageName)
                        || hasUnattributableProcess(info.receivers, session.packageName)
                        || hasUnattributableProcess(info.providers, session.packageName)
                        || hasUnattributableProcess(info.services, session.packageName));
                if (info.services != null) {
                    for (android.content.pm.ServiceInfo service : info.services) {
                        if ((service.flags & android.content.pm.ServiceInfo.FLAG_EXTERNAL_SERVICE) != 0
                                || ((service.flags & android.content.pm.ServiceInfo.FLAG_ISOLATED_PROCESS) != 0
                                        && !isPackageProcess(service.processName, session.packageName))) {
                            // A custom isolated or externally hosted service can have neither
                            // the package UID nor a name attributable by the native process scan.
                            opaque = true;
                            break;
                        }
                    }
                }
            }
        } catch (Exception | LinkageError unavailable) {
            exclusive = false;
            opaque = true;
            uid = -1;
            out.append("CGROUP_FREEZE_UID_LOOKUP unavailable=").append(unavailable.getClass().getSimpleName()).append('\n');
        }
        session.uidGuardRequested = true;
        String exclusivePolicy = "backup_app_scope".equals(session.owner) ? "exclusive-backup"
                : session.respawnGuard ? "exclusive-respawn" : "exclusive";
        return backupScopeCommand(session, "SCOPE_BEGIN", uid, opaque ? "opaque" : exclusive ? exclusivePolicy : "leaf", out);
    }

    private static boolean backupScopeCommand(FreezeSession session, String verb, int uid, String policy, StringBuilder out) {
        if ("SCOPE_BEGIN".equals(verb)) {
            session.nativeUidObserver = false;
            session.nativeV1Observer = false;
            session.nativeV2LeafObserver = false;
        }
        try {
            if (!ensureNativeDaemon()) throw new java.io.IOException("native_daemon_unavailable");
            String command = verb + " " + session.userId + " " + session.packageName + " " + uid + " " + session.token;
            NativeRun run = runNativeDaemonCommand(policy.isEmpty() ? command : command + " " + policy, 8000);
            out.append("CGROUP_FREEZE_SCOPE command=").append(verb).append(" uid=").append(uid)
                    .append(" token=").append(session.token).append(" policy=").append(policy).append(" reply=").append(sanitize(run.output)).append('\n');
            for (String line : run.output.split("\n")) {
                if (!line.startsWith("CGFREEZER_SCOPE ")) continue;
                String result = valueOfKey(line, "result");
                if ("SCOPE_END".equals(verb)) return "RELEASED".equals(result);
                boolean parent = "PARENT".equals(result)
                        && ("exclusive".equals(policy) || "exclusive-backup".equals(policy) || "exclusive-respawn".equals(policy));
                session.nativeUidObserver = parent || ("LEAF".equals(result) && ("exclusive-backup".equals(policy) || "exclusive-respawn".equals(policy)));
                session.observedUid = uid;
                session.nativeV1Observer = "LEAF".equals(result) && isV1BackupScope(session);
                session.nativeV2LeafObserver = "LEAF".equals(result) && session.nativeUidObserver
                        && usesLeafEvents(session) && !session.entries.isEmpty()
                        && session.entries.stream().noneMatch(entry -> isV1FreezerPath(entry.path));
                return "LEAF".equals(result) || parent;
            }
        } catch (Exception unavailable) {
            out.append("CGROUP_FREEZE_SCOPE_ERROR command=").append(verb).append(" error=")
                    .append(sanitize(unavailable.toString())).append('\n');
        }
        return false;
    }

    private static CgroupRootInfo inspectCgroupRoot() {
        long now = System.currentTimeMillis();
        CgroupRootInfo cached = rootCache;
        if (cached != null && now - rootCacheAt >= 0 && now - rootCacheAt < ROOT_CACHE_TTL_MS) {
            return cached;
        }
        CgroupRootInfo info = new CgroupRootInfo();
        File root = new File(CGROUP_ROOT);
        info.rootExists = root.exists() && root.isDirectory();
        File controllers = new File(root, "cgroup.controllers");
        info.controllersFileExists = controllers.exists();
        try {
            info.controllers = readFileTrim(controllers, 4096);
            info.controllersReadable = info.controllers.length() > 0 || controllers.length() == 0;
            String padded = " " + info.controllers + " ";
            info.hasFreezer = padded.contains(" freezer ");
        } catch (Throwable t) {
            info.controllers = t.getClass().getSimpleName();
            info.controllersReadable = false;
            info.hasFreezer = false;
        }
        rootCache = info;
        rootCacheAt = now;
        return info;
    }

    private static List<PidInfo> findPackagePids(String pkg, int userId, StringBuilder out) {
        List<PidInfo> nativeResult = tryNativeScanPackage(pkg, userId, out);
        if (nativeResult != null) return nativeResult;
        return findPackagePidsJava(pkg, userId);
    }

    private static List<PidInfo> findPackagePidsJava(String pkg, int userId) {
        List<PidInfo> result = new ArrayList<>();
        File[] entries = new File("/proc").listFiles();
        if (entries == null) throw new IllegalStateException("Process inventory unavailable");
        for (File entry : entries) {
            String name = entry.getName();
            if (!isDigits(name)) continue;
            int pid;
            try { pid = Integer.parseInt(name); } catch (Throwable ignored) { continue; }
            String cmdline = readProcCmdline(pid);
            if (pkg == null || pkg.isEmpty() || cmdline == null || !cmdline.startsWith(pkg)) continue;
            if (!isPackageProcess(cmdline, pkg) && !(pkg + "_zygote").equals(cmdline)
                    && !(pkg + "_zygote_native").equals(cmdline)) continue;
            int uid = readStatusUid(pid);
            if (!isLivePackageProcess(pid, uid, cmdline, pkg)) continue;
            PidInfo info = new PidInfo();
            info.pid = pid;
            info.cmdline = cmdline;
            info.uid = uid;
            if (info.uid < 0) {
                if (entry.exists()) throw new IllegalStateException("Process UID unavailable: " + pid);
                continue;
            }
            if (userIdFromUid(info.uid) != userId) continue;
            result.add(info);
        }
        return result;
    }
    private static PidInfo explicitPidInfo(String pkg, int userId, int pid, StringBuilder out) {
        String cmdline = readProcCmdline(pid);
        int uid = readStatusUid(pid);
        boolean userOk = uid >= 0 && userIdFromUid(uid) == userId;
        boolean pkgOk = isLivePackageProcess(pid, uid, cmdline, pkg);
        if (out != null) {
            out.append("CGROUP_FREEZE_EXPLICIT_PID_CHECK pid=").append(pid)
                    .append(" uid=").append(uid)
                    .append(" userOk=").append(userOk)
                    .append(" packageOk=").append(pkgOk)
                    .append(" cmd=").append(sanitize(cmdline))
                    .append('\n');
        }
        if (!userOk || !pkgOk) return null;
        PidInfo info = new PidInfo();
        info.pid = pid;
        info.uid = uid;
        info.cmdline = cmdline;
        return info;
    }

    private static List<PidInfo> tryNativeScanPackage(String pkg, int userId, StringBuilder out) {
        String helper = findNativeHelper();
        if (helper == null || helper.isEmpty()) return null;
        long startMs = System.currentTimeMillis();
        try {
            NativeRun run = runNativeCommand(helper, new String[] {"scan-package", pkg, String.valueOf(userId)}, "SCAN " + pkg + " " + userId, 1200);
            if (out != null) {
                out.append("CGROUP_FREEZE_NATIVE_HELPER_SCAN package=").append(sanitize(pkg))
                        .append(" helper=").append(sanitize(helper))
                        .append(" viaDaemon=").append(run.viaDaemon)
                        .append(" exit=").append(run.exitCode)
                        .append(" timedOut=").append(run.timedOut)
                        .append(" elapsedMs=").append(System.currentTimeMillis() - startMs)
                        .append(" uidPidByC=true perAppQuery=true daemonPersistent=").append(batchDaemonPinned)
                        .append(" output=").append(sanitize(run.output))
                        .append('\n');
            }
            if (run.timedOut || run.exitCode != 0 || !containsToken(run.output, "CGFREEZER_SCAN_DONE ok=true")) return null;
            String csv = valueOfKey(run.output, "pids");
            List<PidInfo> parsed = parseNativePidCsv(csv);
            int expected = parseInt(valueOfKey(run.output, "count"), -1);
            return parsed != null && expected == parsed.size() ? parsed : null;
        } catch (Throwable t) {
            if (out != null) {
                out.append("CGROUP_FREEZE_NATIVE_HELPER_SCAN_ERROR package=").append(sanitize(pkg))
                        .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage()))
                        .append('\n');
            }
            return null;
        }
    }

    private static List<PidInfo> parseNativePidCsv(String csv) {
        if (csv == null || csv.isEmpty() || "-".equals(csv)) return new ArrayList<>();
        List<PidInfo> result = new ArrayList<>();
        String[] items = csv.split(",");
        for (String item : items) {
            if (item == null || item.isEmpty()) continue;
            String[] parts = item.split(":", 3);
            if (parts.length < 3) continue;
            int pid = parseInt(parts[0], -1);
            int uid = parseInt(parts[1], -1);
            String cmd = parts[2];
            if (pid <= 0 || cmd.isEmpty()) continue;
            PidInfo info = new PidInfo();
            info.pid = pid;
            info.uid = uid;
            info.cmdline = cmd;
            result.add(info);
        }
        return result;
    }

    private static boolean isLivePackageProcess(int pid, int uid, String name, String pkg) {
        if (isPackageProcess(name, pkg)) return true;
        if (pkg == null || name == null || uid % 100000 < 10000 || uid % 100000 > 19999
                || !name.startsWith(pkg)) return false;
        String suffix = name.substring(pkg.length());
        String domain;
        if ("_zygote_native".equals(suffix)) domain = "native_app_zygote";
        else if ("_zygote".equals(suffix)) domain = "app_zygote";
        else return false;
        try {
            android.system.StructStat st = android.system.Os.lstat("/data/user_de/" + userIdFromUid(uid) + "/" + pkg);
            return android.system.OsConstants.S_ISDIR(st.st_mode) && st.st_uid == uid
                    && readFileTrim(new File("/proc/" + pid + "/attr/current"), 4096).startsWith("u:r:" + domain + ":");
        } catch (Exception unavailable) { return false; }
    }

    private static boolean isPackageProcess(String cmdline, String pkg) {
        return cmdline != null && pkg != null && !pkg.isEmpty() && (cmdline.equals(pkg) || cmdline.startsWith(pkg + ":"));
    }

    private static int userIdFromUid(int uid) {
        if (uid < 0) return -1;
        return uid >= 100000 ? uid / 100000 : 0;
    }

    private static boolean waitFrozenValue(String freezePath, String expected, int timeoutMs, StringBuilder out, String tag) {
        long start = System.currentTimeMillis();
        long deadline = start + Math.max(1, timeoutMs);
        String lastFrozen = "-";
        String lastEvents = "-";
        File events = eventsFileForFreezePath(freezePath);
        while (System.currentTimeMillis() <= deadline) {
            try {
                lastEvents = readFileTrim(events, 4096);
                lastFrozen = normalizeFreezeValue(parseEventsValue(lastEvents, "frozen"));
                if (expected.equals(lastFrozen)) {
                    out.append(tag).append(" ok=true expected=").append(sanitize(expected))
                            .append(" frozen=").append(sanitize(lastFrozen))
                            .append(" elapsedMs=").append(System.currentTimeMillis() - start)
                            .append(" events=").append(sanitize(lastEvents))
                            .append('\n');
                    return true;
                }
            } catch (Throwable t) {
                lastFrozen = t.getClass().getSimpleName();
                lastEvents = t.getMessage();
            }
            sleepQuiet(20);
        }
        out.append(tag).append(" ok=false expected=").append(sanitize(expected))
                .append(" frozen=").append(sanitize(lastFrozen))
                .append(" elapsedMs=").append(System.currentTimeMillis() - start)
                .append(" events=").append(sanitize(lastEvents))
                .append('\n');
        return false;
    }

    private static boolean writePersistentSession(FreezeSession session, StringBuilder out) {
        try {
            File state = new File(STATE_FILE);
            File parent = state.getParentFile();
            if (parent != null && !parent.isDirectory()) parent.mkdirs();
            return publishFreezeState(session,out,false);
        } catch (Throwable t) {
            out.append("CGROUP_FREEZE_STATE_WRITE_FAILED token=").append(session.token)
                    .append(" error=").append(sanitize(t.getClass().getSimpleName() + ":" + t.getMessage())).append('\n');
            return false;
        }
    }

    private static FreezeSession readPersistentSession(int token) {
        List<FreezeSession> all = readAllPersistentSessions(new StringBuilder());
        for (FreezeSession s : all) if (s.token == token) return s;
        return null;
    }

    private static List<Integer> readPersistentTokensForPackage(int userId, String pkg, boolean observerOnly, int[] skipped) {
        List<FreezeSession> sessions = readAllPersistentSessions();
        List<Integer> tokens = new ArrayList<>();
        for (FreezeSession s : sessions) {
            if (s.userId != userId || !pkg.equals(s.packageName)) continue;
            if (observerOnly && (s.entries.isEmpty()
                    || s.entries.stream().anyMatch(e -> e.owner == null || !e.owner.startsWith("processObserver-")))) continue;
            if (observerOnly && SESSIONS.containsKey(s.token)) {
                // Caller holds the observer registry lock and has ruled out
                // all matching watchers. Preserve any mixed or reused token.
                FreezeSession live = SESSIONS.get(s.token);
                if (!Thread.holdsLock(ProcessObserverUtil.class) || live == null
                        || live.userId != userId || !pkg.equals(live.packageName)
                        || live.entries.isEmpty() || live.entries.stream().anyMatch(e ->
                            e.owner == null || !e.owner.startsWith("processObserver-"))) {
                    skipped[0]++;
                    continue;
                }
            }
            tokens.add(s.token);
        }
        return tokens;
    }

    private static List<FreezeSession> readAllPersistentSessions() {
        return readAllPersistentSessions(null);
    }

    // Recovery can process independent valid rows while retaining every corrupt row.
    // Normal start/ownership queries stay strict: unknown ownership must not permit freezing.
    private static List<FreezeSession> readAllPersistentSessions(StringBuilder diagnostics) {
        Map<Integer, FreezeSession> map = new HashMap<>();
        File state = new File(STATE_FILE);
        if (!state.exists()) return new ArrayList<>();
        try {
            String raw = new String(java.nio.file.Files.readAllBytes(state.toPath()), java.nio.charset.StandardCharsets.UTF_8);
            String[] lines = raw.split("\\n");
            for (String line : lines) {
                FreezeEntry e = decodeEntry(line);
                if (line.trim().isEmpty()) continue;
                if (e == null) {
                    if (diagnostics == null) throw new java.io.IOException("Malformed freeze state");
                    diagnostics.append("CGROUP_FREEZE_STATE_INVALID stateRetained=true\n");
                    continue;
                }
                FreezeSession s = map.get(e.token);
                if (s == null) {
                    s = new FreezeSession();
                    s.token = e.token;
                    s.userId = e.userId;
                    s.packageName = e.packageName;
                    s.owner = e.owner;
                    s.startedAt = e.startedAt;
                    map.put(e.token, s);
                }
                s.entries.add(e);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Freeze recovery state unreadable; retained", e);
        }
        return new ArrayList<>(map.values());
    }

    private static boolean removePersistentToken(int token) {
        File state = new File(STATE_FILE);
        if (!state.exists()) return true;
        File tmp = new File(STATE_FILE + ".tmp." + android.os.Process.myPid() + "." + System.currentTimeMillis());
        boolean wrote = false;
        try {
            String raw = new String(java.nio.file.Files.readAllBytes(state.toPath()), java.nio.charset.StandardCharsets.UTF_8);
            try (FileOutputStream fos = new FileOutputStream(tmp, false)) {
                String[] lines = raw.split("\\n");
                for (String line : lines) {
                    FreezeEntry e = decodeEntry(line);
                    if (line.trim().isEmpty()) continue;
                    // Never discard an unidentified recovery row. It remains visible to
                    // strict readers and makes aggregate cleanup report incomplete.
                    if (e != null && e.token == token) continue;
                    fos.write(line.getBytes());
                    fos.write('\n');
                    wrote = true;
                }
                fos.flush();
                fos.getFD().sync();
            }
            if (wrote) {
                if (!tmp.renameTo(state)) {
                    throw new java.io.IOException("Atomic state replacement failed");
                }
            } else {
                if (!state.delete() && state.exists()) throw new java.io.IOException("State deletion failed");
                tmp.delete();
            }
            return true;
        } catch (Throwable ignored) {
            try { tmp.delete(); } catch (Throwable ignored2) {}
            return false;
        }
    }

    private static String encodeEntry(FreezeEntry e) {
        return e.token + "\t" + e.userId + "\t" + safeWord(e.packageName) + "\t" + e.pid + "\t" + e.uid + "\t"
                + e.startedAt + "\t" + safeWord(e.owner) + "\t" + safeWord(e.originalFreeze) + "\t"
                + safeWord(e.originalFrozen) + "\t" + encodeField(e.path) + "\t" + encodeField(e.processName) + "\t" + e.procStartTime;
    }

    private static FreezeEntry decodeEntry(String line) {
        if (line == null || line.trim().isEmpty()) return null;
        String[] p = line.split("\\t", -1);
        if (p.length < 11) return null;
        try {
            FreezeEntry e = new FreezeEntry();
            e.token = Integer.parseInt(p[0]);
            e.userId = Integer.parseInt(p[1]);
            e.packageName = p[2];
            e.pid = Integer.parseInt(p[3]);
            e.uid = Integer.parseInt(p[4]);
            e.startedAt = Long.parseLong(p[5]);
            e.owner = p[6];
            e.originalFreeze = p[7];
            e.originalFrozen = p[8];
            e.path = decodeField(p[9]);
            e.processName = decodeField(p[10]);
            e.procStartTime = p.length > 11 ? Long.parseLong(p[11]) : 0;
            return e;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String encodeField(String raw) {
        if (raw == null) return "";
        return raw.replace("%", "%25").replace("\t", "%09").replace("\n", "%0A").replace("\r", "%0D");
    }

    private static String decodeField(String raw) {
        if (raw == null) return "";
        return raw.replace("%0D", "\r").replace("%0A", "\n").replace("%09", "\t").replace("%25", "%");
    }

    private static File eventsFileForFreezePath(String freezePath) {
        File freeze = new File(freezePath == null ? "" : freezePath);
        File dir = freeze.getParentFile();
        return dir == null ? new File("/dev/null") : new File(dir, "cgroup.events");
    }

    private static String normalizeFreezeValue(String v) {
        if (v == null) return "-";
        String t = v.trim();
        if (t.startsWith("0")) return "0";
        if (t.startsWith("1")) return "1";
        return t.isEmpty() ? "-" : t;
    }

    private static int clamp(int value, int min, int max, int fallback) {
        if (value < min || value > max) return fallback;
        return value;
    }

    private static void writeFileText(File f, String value) throws Exception {
        try (FileOutputStream out = new FileOutputStream(f, false)) {
            out.write(value.getBytes());
            out.flush();
        }
    }

    private static void sleepQuiet(long ms) {
        if (ms <= 0) return;
        try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    private static String parseEventsValue(String raw, String key) {
        if (raw == null || key == null) return "-";
        String[] lines = raw.split("\\n");
        for (String line : lines) {
            String v = line == null ? "" : line.trim();
            if (v.startsWith(key + " ")) return v.substring(key.length()).trim();
        }
        return "-";
    }

    private static String readProcCmdline(int pid) {
        try {
            byte[] data = readFileBytes(new File("/proc/" + pid + "/cmdline"), 8192);
            if (data.length == 0) return "";
            int end = data.length;
            while (end > 0 && data[end - 1] == 0) end--;
            String value = new String(data, 0, end);
            int nul = value.indexOf('\0');
            if (nul >= 0) value = value.substring(0, nul);
            return value.trim();
        } catch (Exception failure) {
            if (new File("/proc/" + pid).exists()) throw new IllegalStateException("Process cmdline unavailable: " + pid, failure);
            return "";
        }
    }

    private static int readStatusUid(int pid) {
        try {
            String status = readFileTrim(new File("/proc/" + pid + "/status"), 8192);
            return realUidFromStatus(status);
        } catch (Throwable ignored) {}
        return -1;
    }

    private static String readFileTrim(File f, int maxBytes) throws Exception {
        return new String(readFileBytes(f, maxBytes)).trim();
    }

    private static byte[] readFileBytes(File f, int maxBytes) throws Exception {
        if (f == null || maxBytes <= 0) return new byte[0];
        try (FileInputStream in = new FileInputStream(f); ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(4096, maxBytes))) {
            byte[] buf = new byte[1024];
            int total = 0;
            while (total < maxBytes) {
                int want = Math.min(buf.length, maxBytes - total);
                int n = in.read(buf, 0, want);
                if (n < 0) break;
                out.write(buf, 0, n);
                total += n;
            }
            return out.toByteArray();
        }
    }

    private static boolean isDigits(String v) {
        if (v == null || v.isEmpty()) return false;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    private static String renderPids(List<PidInfo> pids) {
        if (pids == null || pids.isEmpty()) return "-";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < pids.size(); i++) {
            if (i > 0) out.append(',');
            PidInfo p = pids.get(i);
            out.append(p.pid).append(':').append(p.uid).append(':').append(p.cmdline);
        }
        return out.toString();
    }

    private static String safePackage(String packageName) {
        if (packageName == null) return "";
        String p = packageName.trim();
        if (p.length() < 3 || p.length() > 128) return "";
        if (p.indexOf('.') < 1 || p.indexOf('\n') >= 0 || p.indexOf('\r') >= 0 || p.indexOf('\0') >= 0) return "";
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_';
            if (!ok) return "";
        }
        return p;
    }

    private static String safeWord(String raw) {
        if (raw == null || raw.trim().isEmpty()) return "-";
        return raw.trim().replace('\t', '_').replace('\n', '_').replace('\r', '_').replace(' ', '_');
    }

    private static String sanitizeMultiLine(String raw) {
        return raw == null ? "-" : raw.replace('\n', '|').replace('\r', '|');
    }

    private static String sanitize(String raw) {
        if (raw == null || raw.length() == 0) return "-";
        String v = raw.replace('\n', '|').replace('\r', '|').replace('\t', '_').replace(' ', '_').replace('\0', '_');
        if (v.length() > 1500) v = v.substring(0, 1500) + "...";
        StringBuilder out = new StringBuilder(v.length());
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c >= 0x21 && c <= 0x7e) out.append(c); else out.append('_');
        }
        return out.toString();
    }

    private static final class NativeRun {
        long sentUs, socketUs;
        int exitCode;
        boolean timedOut;
        boolean viaDaemon;
        String output = "";
    }

    private static final class CgroupRootInfo {
        boolean rootExists;
        boolean controllersFileExists;
        boolean controllersReadable;
        boolean hasFreezer;
        String controllers = "";
    }

    private static final class PidInfo {
        int pid;
        int uid;
        String cmdline;
    }

    static final class FreezeSession {
        // Process-local liveness only: never serialized or inferred from recovery.
        volatile boolean activePrimary;
        boolean respawnGuard;
        int observedUid = -1;
        volatile boolean nativeUidObserver;
        volatile boolean nativeV1Observer;
        volatile boolean nativeV2LeafObserver;
        android.os.PowerManager.WakeLock backupWakeLock;
        volatile RenameWatcher renameObserver;
        boolean uidGuardRequested;
        boolean releaseChanged;
        boolean refreshComplete;
        boolean refreshSkipped;
        int refreshScanned;
        final Set<Integer> inheritedRefreshPids = new LinkedHashSet<>();
        int token;
        int userId;
        String packageName;
        String owner;
        long startedAt;
        final List<FreezeEntry> entries = new ArrayList<>();
    }

    private static final class FreezeEntry {
        int token;
        int userId;
        String packageName;
        int pid;
        int uid;
        String processName;
        String path;
        String v1ManagedProcs;
        boolean keptFrozen;
        boolean sawThaw; // Per-release evidence only, never authorizes a new PID.
        String originalFreeze;
        String originalFrozen;
        long startedAt;
        long procStartTime;
        String owner;
    }

    private static final class NativePackageFreezeResult {
        boolean noRetry;
        boolean noAlive;
        boolean accepted;
        int checked;
        int frozen;
        int failed;
        int alreadyFrozen;
    }

    private static final class StartPidResult {
        boolean ok;
        boolean originallyFrozen;
        String reason = "unknown";
    }

    private static final class StopStats {
        int restored;
        int missingPath;
        int failed;
    }
}

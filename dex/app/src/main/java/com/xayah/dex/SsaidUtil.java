package com.xayah.dex;

import android.content.pm.PackageInfo;
import android.content.pm.PackageManagerHidden;
import android.os.Build;
import android.os.HandlerThread;
import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.StructStat;

import com.android.providers.settings.SettingsState;
import com.android.providers.settings.SettingsStateApi26;
import com.android.providers.settings.SettingsStateApi31;

import java.io.File;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/** Internal SSAID storage adapter used only by the canonical AppState engine. */
final class SsaidUtil {
    private static final String SSAID_USER_KEY = "userkey";
    private static final String READBACK_SOURCE = "file-settingsstate-readback";
    private static final Pattern SSAID_16_HEX = Pattern.compile("^[0-9a-f]{16}$");

    private static final int SYSTEM_UID = 1000;
    private static final int SYSTEM_GID = 1000;
    private static final int SSAID_FILE_MODE = 0600;

    /** One SettingsState/HandlerThread per Android user for the daemon lifetime. */
    private static final Map<Integer, SsaidStateHolder> STATE_CACHE = new HashMap<>();

    static final class SsaidAccessInfo {
        final int userId;
        final String packageName;
        final int uid;
        final String keyName;
        final String filePath;
        final String readbackSource;
        final boolean providerEffectiveReadback;

        SsaidAccessInfo(int userId, String packageName, int uid, String keyName, String filePath) {
            this.userId = userId;
            this.packageName = packageName;
            this.uid = uid;
            this.keyName = keyName;
            this.filePath = filePath;
            this.readbackSource = READBACK_SOURCE;
            this.providerEffectiveReadback = false;
        }

        String compact() {
            return "userId=" + userId
                    + " uid=" + uid
                    + " uidKey=" + keyName
                    + " file=" + filePath
                    + " readbackSource=" + readbackSource
                    + " providerEffectiveReadback=" + providerEffectiveReadback;
        }
    }

    static final class FileMetadata {
        final String path;
        final boolean exists;
        final boolean statOk;
        final int uid;
        final int gid;
        final int mode;
        final long size;
        final long mtimeSec;
        final boolean contextOk;
        final String context;
        final String error;

        FileMetadata(String path, boolean exists, boolean statOk, int uid, int gid,
                     int mode, long size, long mtimeSec, boolean contextOk,
                     String context, String error) {
            this.path = path;
            this.exists = exists;
            this.statOk = statOk;
            this.uid = uid;
            this.gid = gid;
            this.mode = mode;
            this.size = size;
            this.mtimeSec = mtimeSec;
            this.contextOk = contextOk;
            this.context = context == null ? "" : context;
            this.error = error == null ? "" : error;
        }

        static FileMetadata capture(File file) {
            String path = file.getAbsolutePath();
            boolean exists = file.exists();
            String context = "";
            boolean contextOk = false;
            String contextError = "";
            try {
                context = getFileContext(path);
                contextOk = context != null && !context.isEmpty();
            } catch (Throwable e) {
                contextError = e.getClass().getSimpleName() + ":" + e.getMessage();
            }
            try {
                StructStat st = Os.stat(path);
                return new FileMetadata(path, exists, true, st.st_uid, st.st_gid,
                        st.st_mode, st.st_size, st.st_mtime, contextOk, context, contextError);
            } catch (ErrnoException e) {
                return new FileMetadata(path, exists, false, -1, -1, -1, -1L, -1L,
                        contextOk, context, e.getClass().getSimpleName() + ":" + e.getMessage());
            } catch (Throwable e) {
                return new FileMetadata(path, exists, false, -1, -1, -1, -1L, -1L,
                        contextOk, context, e.getClass().getSimpleName() + ":" + e.getMessage());
            }
        }

        int unixModeOnly() {
            return statOk ? (mode & 07777) : -1;
        }

        boolean ownerModeSame(FileMetadata other) {
            if (other == null) return false;
            if (!statOk || !other.statOk) return false;
            return uid == other.uid && gid == other.gid && unixModeOnly() == other.unixModeOnly();
        }

        boolean contextSame(FileMetadata other) {
            if (other == null) return false;
            if (!contextOk || !other.contextOk) return false;
            return Objects.equals(context, other.context);
        }

        String compact() {
            StringBuilder out = new StringBuilder();
            if (!statOk) {
                out.append("exists=").append(exists).append(" stat=fail error=").append(error);
            } else {
                out.append("exists=").append(exists)
                        .append(" uid=").append(uid)
                        .append(" gid=").append(gid)
                        .append(" mode=0").append(Integer.toOctalString(mode))
                        .append(" unixMode=0").append(Integer.toOctalString(unixModeOnly()))
                        .append(" size=").append(size)
                        .append(" mtime=").append(mtimeSec);
            }
            if (contextOk) {
                out.append(" context=").append(context);
            } else if (!error.isEmpty()) {
                // stat error already printed above; leave context unavailable implicit.
            }
            return out.toString();
        }
    }

    static final class MetadataRestoreResult {
        final boolean attempted;
        final boolean chownAttempted;
        final boolean chmodAttempted;
        final boolean contextAttempted;
        final boolean chownOk;
        final boolean chmodOk;
        final boolean contextOk;
        final int targetUid;
        final int targetGid;
        final int targetMode;
        final String targetContext;
        final String reason;
        final String error;

        MetadataRestoreResult(boolean attempted, boolean chownAttempted, boolean chmodAttempted,
                              boolean contextAttempted, boolean chownOk, boolean chmodOk,
                              boolean contextOk, int targetUid, int targetGid, int targetMode,
                              String targetContext, String reason, String error) {
            this.attempted = attempted;
            this.chownAttempted = chownAttempted;
            this.chmodAttempted = chmodAttempted;
            this.contextAttempted = contextAttempted;
            this.chownOk = chownOk;
            this.chmodOk = chmodOk;
            this.contextOk = contextOk;
            this.targetUid = targetUid;
            this.targetGid = targetGid;
            this.targetMode = targetMode;
            this.targetContext = targetContext == null ? "" : targetContext;
            this.reason = reason == null ? "" : reason;
            this.error = error == null ? "" : error;
        }

        static MetadataRestoreResult skipped(String reason) {
            return new MetadataRestoreResult(false, false, false, false, false, false, false,
                    -1, -1, -1, "", reason, "");
        }

        String compact() {
            if (!attempted) return "attempted=false reason=" + reason;
            return "attempted=true"
                    + " reason=" + reason
                    + " targetUid=" + targetUid
                    + " targetGid=" + targetGid
                    + " targetMode=0" + Integer.toOctalString(targetMode)
                    + " chown=" + (chownAttempted ? chownOk : "skip")
                    + " chmod=" + (chmodAttempted ? chmodOk : "skip")
                    + " context=" + (contextAttempted ? contextOk : "skip")
                    + (targetContext.isEmpty() ? "" : " targetContext=" + targetContext)
                    + (error.isEmpty() ? "" : " error=" + error);
        }
    }

    static final class SsaidWriteResult {
        final SsaidAccessInfo accessInfo;
        final String expected;
        final String readBack;
        final boolean changed;
        final FileMetadata beforeMeta;
        final FileMetadata afterWriteMeta;
        final MetadataRestoreResult metadataRestore;
        final FileMetadata afterMeta;

        SsaidWriteResult(SsaidAccessInfo accessInfo, String expected, String readBack,
                         FileMetadata beforeMeta, FileMetadata afterWriteMeta,
                         MetadataRestoreResult metadataRestore, FileMetadata afterMeta, boolean changed) {
            this.accessInfo = accessInfo;
            this.expected = expected;
            this.readBack = readBack;
            this.changed = changed;
            this.beforeMeta = beforeMeta;
            this.afterWriteMeta = afterWriteMeta;
            this.metadataRestore = metadataRestore;
            this.afterMeta = afterMeta;
        }

        boolean readbackMatched() {
            return expected != null && expected.equals(normalizeSsaidOrNull(readBack));
        }

        String compactDetails() {
            StringBuilder out = new StringBuilder();
            out.append(accessInfo.compact());
            out.append(" expected=").append(expected);
            out.append(" actual=").append(safe(readBack));
            out.append(" metadataOwnerModeSame=").append(beforeMeta.ownerModeSame(afterMeta));
            out.append(" metadataContextSame=").append(beforeMeta.contextSame(afterMeta));
            out.append(" metadataChangedByWrite=").append(!beforeMeta.ownerModeSame(afterWriteMeta));
            out.append(" metadataRestore={").append(metadataRestore.compact()).append('}');
            out.append(" beforeMeta={").append(beforeMeta.compact()).append('}');
            out.append(" afterWriteMeta={").append(afterWriteMeta.compact()).append('}');
            out.append(" afterMeta={").append(afterMeta.compact()).append('}');
            return out.toString();
        }
    }

    private static final class SsaidStateHolder {
        final Object lock;
        final HandlerThread thread;
        final SettingsState state;
        final File file;

        final String stamp;
        SsaidStateHolder(Object lock, HandlerThread thread, SettingsState state, File file) {
            this.lock = lock;
            this.thread = thread;
            this.state = state;
            this.file = file;
            this.stamp = diskStamp(file);
        }
    }

    static synchronized void shutdownStateCache(String reason) {
        int closed = 0;
        int forced = 0;
        for (SsaidStateHolder holder : STATE_CACHE.values()) {
            if (holder == null || holder.thread == null) continue;
            // Writes are synchronous. Never replay cached data over external changes.
            HandlerThread thread = holder.thread;
            try {
                thread.quit();
            } catch (Throwable t) {
                try { thread.quit(); forced++; } catch (Throwable ignored) {}
            }
            try {
                thread.join(1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Throwable ignored) {}
            if (thread.isAlive()) {
                try { thread.quit(); forced++; } catch (Throwable ignored) {}
                try { thread.interrupt(); } catch (Throwable ignored) {}
                try { thread.join(250L); } catch (Throwable ignored) {}
            }
            closed++;
        }
        STATE_CACHE.clear();
        if ("1".equals(System.getenv("DEX_DEBUG_SSAID_CACHE"))) {
            System.err.println("SSAID_STATE_CACHE_SHUTDOWN reason=" + safe(reason)
                    + " closed=" + closed + " forced=" + forced);
        }
    }

    private SsaidUtil() {
    }

    static String normalizeSsaidForRestore(String value) {
        String normalized = normalizeSsaidOrNull(value);
        if (normalized == null) {
            throw new IllegalArgumentException("invalid SSAID format: expected exactly 16 hex chars");
        }
        return normalized;
    }

    static String normalizeSsaidOrNull(String value) {
        if (value == null) return null;
        String normalized = value.trim().toLowerCase(Locale.US);
        return SSAID_16_HEX.matcher(normalized).matches() ? normalized : null;
    }

    private static synchronized SsaidStateHolder getSettingsStateHolder(int userId) {
        SsaidStateHolder cached = STATE_CACHE.get(userId);
        if (cached != null) {
            String stamp = diskStamp(cached.file);
            if (stamp != null && stamp.equals(cached.stamp)) return cached;
            shutdownStateCache("external-change");
        }

        Object lock = new Object();
        HandlerThread thread = new HandlerThread(
                "appstate_ssaid_u" + userId, Process.THREAD_PRIORITY_BACKGROUND);
        thread.start();
        File file = ssaidFile(userId);
        int key = SettingsState.makeKey(SettingsState.SETTINGS_TYPE_SSAID, userId);
        SettingsState settingsState;
        try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            settingsState = new SettingsStateApi31(
                    lock, file, key, SettingsState.MAX_BYTES_PER_APP_PACKAGE_UNLIMITED,
                    thread.getLooper());
        } else {
            settingsState = new SettingsStateApi26(
                    lock, file, key, SettingsState.MAX_BYTES_PER_APP_PACKAGE_UNLIMITED,
                    thread.getLooper());
        }
        SsaidStateHolder holder = new SsaidStateHolder(lock, thread, settingsState, file);
        STATE_CACHE.put(userId, holder);
        return holder;
        } catch (RuntimeException | Error failure) {
            thread.quit();
            throw failure;
        }
    }

    static SsaidAccessInfo resolveAccessInfo(int userId, String packageName,
                                             PackageManagerHidden pmHidden) throws Exception {
        PackageInfo packageInfo = pmHidden.getPackageInfoAsUser(packageName, 0, userId);
        int uid = packageInfo.applicationInfo.uid;
        String keyName = getName(packageName, uid);
        return new SsaidAccessInfo(userId, packageName, uid, keyName, ssaidFile(userId).getAbsolutePath());
    }

    private static String diskStamp(File file) {
        try {
            android.system.StructStat st = android.system.Os.stat(file.getAbsolutePath());
            return st.st_dev + "/" + st.st_ino + "/" + st.st_size + "/" + st.st_mtim.tv_sec + "/" + st.st_mtim.tv_nsec;
        } catch (android.system.ErrnoException unavailable) {
            return null;
        }
    }

    static synchronized String readSsaidValue(int userId, String packageName,
                                 PackageManagerHidden pmHidden) throws Exception {
        SsaidAccessInfo accessInfo = resolveAccessInfo(userId, packageName, pmHidden);
        SsaidStateHolder holder = getSettingsStateHolder(userId);
        synchronized (holder.lock) {
            SettingsState.Setting setting = holder.state.getSettingLocked(accessInfo.keyName);
            return setting == null ? null : setting.getValue();
        }
    }

    // SettingsProvider can flush its pre-restore in-memory map long after our
    // write. Keep a per-install undo boundary for this boot only.
    private static final Map<Integer, Watch> watches = new HashMap<>();
    private static HandlerThread watcherThread;

    private static void event(int user, String detail) {
        String msg = "SSAID_WATCH user=" + user + " pid=" + Process.myPid()
                + " elapsedMs=" + android.os.SystemClock.elapsedRealtime() + " " + detail;
        DiagnosticLog.write("ssaid_watch.log", msg);
        android.util.Log.i("SpeedBackupSSAID", msg);
    }

    private static final class Claim {
        final String pkg, before, expected;
        final long installed;
        Claim(String pkg, String before, String expected, long installed) {
            this.pkg = pkg;
            this.before = before;
            this.expected = expected;
            this.installed = installed;
        }
    }

    private static String value(SettingsState state, String key) {
        SettingsState.Setting setting = state.getSettingLocked(key);
        return setting == null ? null : setting.getValue();
    }

    private static boolean stable(File file, String stamp) {
        return stamp != null && stamp.equals(diskStamp(file))
                && !new File(file + ".bak").exists() && !new File(file + ".new").exists();
    }

    @SuppressWarnings("deprecation")
    private static final class Watch extends android.os.FileObserver implements Runnable {
        final int user;
        final File file;
        final String userKey;
        final PackageManagerHidden pm;
        final android.os.Handler handler;
        final Map<Integer, Claim> claims = new HashMap<>();
        String verified;
        int retries;
        String pausedStamp;
        // Read and written under SsaidUtil.class in run() and sendNotice().
        final java.util.TreeSet<String> affected = new java.util.TreeSet<>();
        boolean unconfirmed;
        int repaired;

        Watch(int user, File file, String userKey, PackageManagerHidden pm) {
            super(file.getParent(), CLOSE_WRITE | MOVED_TO);
            this.user = user;
            this.file = file;
            this.userKey = userKey;
            this.pm = pm;
            handler = new android.os.Handler(watcherThread.getLooper());
        }

        @Override public void onEvent(int mask, String path) {
            if ("settings_ssaid.xml".equals(path)) schedule(350);
        }

        void schedule(long delay) {
            handler.removeCallbacks(this);
            handler.postDelayed(this, delay);
        }

        @Override public void run() {
            synchronized (SsaidUtil.class) {
                if (watches.get(user) != this) return;
                String stamp = diskStamp(file);
                if (retries > 3) {
                    if (Objects.equals(stamp, pausedStamp)) return;
                    retries = 0;
                }
                if (stamp != null && stamp.equals(verified)) return;
                try {
                    repaired = 0;
                    if (reconcileLocked(stamp)) {
                        if (worker && (unconfirmed || repaired > 0)) {
                            unconfirmed = false;
                            queueNotice(repaired);
                        }
                        retries = 0;
                        return;
                    }
                } catch (Exception | LinkageError failure) {
                    event(user, "phase=error type=" + failure.getClass().getSimpleName());
                } finally {
                    shutdownStateCache("watch-release");
                }
                if (++retries <= 3) schedule(400L << retries);
                else {
                    pausedStamp = stamp;
                    unconfirmed = true;
                    if (worker) queueNotice(0);
                    event(user, "phase=unconfirmed retries=3 next=external_change");
                }
            }
        }

        boolean reconcileLocked(String stamp) throws Exception {
            if (!worker) return reconcile(stamp);
            try (java.io.RandomAccessFile f = mutex(boot, "write");
                 java.nio.channels.FileLock lock = f.getChannel().lock()) {
                org.json.JSONObject data = read(user);
                if (!userKey.equals(data.optString("key"))) {
                    retire();
                    return true;
                }
                reload(this, data);
                // Treat retirement as part of this revision. On an exception
                // or conflict, the next retry reloads the intact snapshot.
                if (!reconcile(stamp)) return false;
                if (claims.isEmpty()) {
                    Os.remove(record(user).getPath());
                } else if (claims.size() != data.length() - 1) {
                    java.util.Iterator<String> keys = data.keys();
                    while (keys.hasNext()) {
                        String key = keys.next();
                        if (!"key".equals(key) && !claims.containsKey(Integer.parseInt(key))) keys.remove();
                    }
                    publish(user, data);
                }
                return true;
            }
        }

        boolean reconcile(String stamp) throws Exception {
            affected.clear();
            if (!stable(file, stamp)) return false;
            FileMetadata meta = FileMetadata.capture(file);
            if (!meta.statOk || meta.uid != SYSTEM_UID || meta.gid != SYSTEM_GID
                    || meta.unixModeOnly() != SSAID_FILE_MODE || !meta.contextOk) {
                event(user, "phase=skip reason=metadata");
                return false;
            }
            shutdownStateCache("watch-read");
            SsaidStateHolder holder = getSettingsStateHolder(user);
            int changed = 0;
            Map<String, String> snapshot;
            synchronized (holder.lock) {
                if (!userKey.equals(keyDigest(value(holder.state, SSAID_USER_KEY)))) {
                    if (!stable(file, stamp)) return false;
                    event(user, "phase=retire reason=user_key_changed");
                    retire();
                    return true;
                }
                Map<String,Claim> patch = new HashMap<>();
                java.util.Iterator<Map.Entry<Integer, Claim>> it = claims.entrySet().iterator();
                while (it.hasNext()) {
                    Map.Entry<Integer, Claim> row = it.next();
                    int uid = row.getKey();
                    Claim claim = row.getValue();
                    String key = Integer.toString(uid);
                    String current = value(holder.state, key);
                    if (claim.expected.equals(normalizeSsaidOrNull(current))) continue;
                    // An already-matched restore has no observed previous value.
                    // Only consider the exact per-install Android default, and
                    // only pay for signature lookup on an actual conflict.
                    boolean checkDefault = current != null && claim.expected.equals(claim.before);
                    // A new value from another restore is never ours to undo.
                    if (!checkDefault && current != null && !current.equals(claim.before)) {
                        event(user, "phase=retire package=" + claim.pkg + " reason=unrelated_value");
                        it.remove();
                        continue;
                    }
                    PackageInfo info;
                    try {
                        info = pm.getPackageInfoAsUser(claim.pkg, checkDefault
                                ? android.content.pm.PackageManager.GET_SIGNATURES : 0, user);
                    } catch (Exception removed) {
                        if (!(removed instanceof android.content.pm.PackageManager.NameNotFoundException)) throw removed;
                        info = null;
                    }
                    if (!sameInstall(info, claim.pkg, uid, claim.installed)) {
                        event(user, "phase=retire package=" + claim.pkg + " reason=install_changed");
                        it.remove();
                        continue;
                    }
                    if (checkDefault && !matchesAndroidDefault(info, value(holder.state, SSAID_USER_KEY), current)) {
                        event(user, "phase=retire package=" + claim.pkg + " reason=unrelated_value");
                        it.remove();
                        continue;
                    }
                    event(user, "phase=rollback package=" + claim.pkg + " uid=" + uid
                            + " reason=" + (current == null ? "missing" : checkDefault ? "android_default" : "previous_value"));
                    affected.add(claim.pkg);
                    patch.put(key, claim);
                    changed++;
                }
                if (!stable(file, stamp)) {
                    event(user, "phase=retry reason=concurrent_change pending=" + changed);
                    return false;
                }
                if (changed == 0) {
                    verified = stamp;
                    event(user, "phase=verified tracked=" + claims.size() + " repaired=0");
                    if (claims.isEmpty()) retire();
                    return true;
                }
                holder.state.deferUntilExplicitPersistLocked();
                for (Map.Entry<String,Claim> e : patch.entrySet()) {
                    Claim c = e.getValue();
                    holder.state.insertSettingLocked(e.getKey(), c.expected, null, true, c.pkg);
                }
                // Discard the uncommitted local copy on conflict. Persisting a
                // stale map here would erase the new writer's unrelated entries.
                if (!stable(file, stamp)) {
                    event(user, "phase=retry reason=concurrent_commit pending=" + changed);
                    return false;
                }
                snapshot = holder.state.valuesLocked();
                // Never share AtomicFile's .bak/.new with SettingsProvider.
                // Serialize, sync and label before the final generation check.
                File stage = File.createTempFile(".sb-ssaid-", ".tmp", file.getParentFile());
                try {
                    Os.chmod(stage.getPath(), SSAID_FILE_MODE);
                    holder.state.stageLocked(stage);
                    restoreFileMetadata(stage, meta, FileMetadata.capture(stage));
                    FileMetadata ready = FileMetadata.capture(stage);
                    if (!meta.ownerModeSame(ready) || !meta.contextSame(ready)) return false;
                    if (!stable(file, stamp)) {
                        event(user, "phase=retry reason=concurrent_publish pending=" + changed);
                        return false;
                    }
                    Os.rename(stage.getPath(), file.getPath());
                } finally {
                    if (stage.exists() && !stage.delete()) event(user, "phase=stage_cleanup_failed");
                }
            }
            FileMetadata after = FileMetadata.capture(file);
            if (!meta.ownerModeSame(after) || !meta.contextSame(after)) return false;
            shutdownStateCache("watch-verify");
            SsaidStateHolder disk = getSettingsStateHolder(user);
            synchronized (disk.lock) {
                for (Map.Entry<Integer, Claim> row : claims.entrySet()) {
                    if (!row.getValue().expected.equals(value(disk.state, row.getKey().toString()))) return false;
                }
                if (!snapshot.equals(disk.state.valuesLocked())) {
                    event(user, "phase=retry reason=readback_changed");
                    return false;
                }
                if (!stable(file, disk.stamp)) return false;
                verified = disk.stamp;
            }
            repaired = changed;
            event(user, "phase=verified tracked=" + claims.size() + " repaired=" + changed
                    + " readback=disk ownerModeContext=ok");
            return true;
        }

        void retire() {
            watches.remove(user);
            stopWatching();
            handler.removeCallbacks(this);
            claims.clear();
        }
    }

    // SettingsProvider.generateSsaidLocked uses length-prefixed legacy
    // signatures. Never save the raw user key or the derived value.
    @SuppressWarnings("deprecation")
    private static boolean matchesAndroidDefault(PackageInfo info, String hexKey, String current) {
        if (hexKey == null || (hexKey.length() != 32 && hexKey.length() != 64)
                || info.signatures == null || info.signatures.length == 0
                || !SSAID_16_HEX.matcher(current).matches()) return false;
        byte[] key = new byte[hexKey.length() / 2];
        try {
            for (int i = 0; i < key.length; i++) {
                int hi = Character.digit(hexKey.charAt(2 * i), 16);
                int lo = Character.digit(hexKey.charAt(2 * i + 1), 16);
                if (hi < 0 || lo < 0) return false;
                key[i] = (byte) ((hi << 4) | lo);
            }
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            for (android.content.pm.Signature signature : info.signatures) {
                if (signature == null) return false;
                byte[] bytes = signature.toByteArray();
                mac.update(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array());
                mac.update(bytes);
            }
            byte[] digest = mac.doFinal();
            for (int i = 0; i < 8; i++) {
                if ((digest[i] & 255) != Integer.parseInt(current.substring(i * 2, i * 2 + 2), 16))
                    return false;
            }
            return true;
        } catch (java.security.GeneralSecurityException unavailable) {
            return false;
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }
    }

    private static boolean sameInstall(PackageInfo info, String pkg, int uid, long installed) {
        return info != null && info.applicationInfo != null && pkg.equals(info.packageName)
                && info.applicationInfo.uid == uid && info.sharedUserId == null
                && installed > 0 && info.firstInstallTime == installed;
    }

    static synchronized void stopWatches() {
        for (Watch watch : new java.util.ArrayList<>(watches.values())) {
            event(watch.user, "phase=close tracked=" + watch.claims.size());
            watch.retire();
        }
        if (watcherThread != null) watcherThread.quit();
        watcherThread = null;
    }

    // /dev is tmpfs. Never export claims (including the SettingsProvider key)
    // into the application directory, diagnostics or a persistent backup.
    private static final File BASE = new File("/dev/speedbackup-ssaid");
    private static File boot;
    private static Thread supervisor;
    private static android.os.FileObserver inbox;
    private static boolean worker;

    private static synchronized File directory() throws Exception {
        if (boot != null) return boot;
        String id;
        try (java.io.BufferedReader in = new java.io.BufferedReader(
                new java.io.FileReader("/proc/sys/kernel/random/boot_id"))) {
            id = in.readLine();
        }
        if (Process.myUid() != 0 || id == null || !java.util.UUID.fromString(id).toString().equals(id))
            throw new java.io.IOException("invalid boot");
        File dir = new File(BASE, id);
        for (File path : new File[]{BASE, dir}) {
            try { Os.mkdir(path.getPath(), 0700); }
            catch (ErrnoException e) {
                if (e.errno != android.system.OsConstants.EEXIST) throw e;
            }
            StructStat st = Os.lstat(path.getPath());
            if (!android.system.OsConstants.S_ISDIR(st.st_mode) || st.st_uid != 0
                    || (st.st_mode & 0777) != 0700) throw new SecurityException("unsafe directory");
        }
        boot = dir;
        return dir;
    }

    private static java.io.RandomAccessFile mutex(File dir, String name) throws Exception {
        return new java.io.RandomAccessFile(new File(dir, name), "rw");
    }

    private static File record(int user) { return new File(boot, user + ".json"); }

    private static org.json.JSONObject read(int user) throws Exception {
        File f = record(user);
        if (!f.exists()) return new org.json.JSONObject();
        if (f.length() > 4194304) throw new java.io.IOException("oversize");
        byte[] bytes = new byte[(int) f.length()];
        try (java.io.DataInputStream in = new java.io.DataInputStream(new java.io.FileInputStream(f))) {
            in.readFully(bytes);
        }
        return new org.json.JSONObject(new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
    }

    private static void publish(int user, org.json.JSONObject data) throws Exception {
        File f = record(user);
        File next = new File(boot, user + ".tmp");
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(next)) {
            Os.fchmod(out.getFD(), 0600);
            out.write(data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        Os.rename(next.getPath(), f.getPath());
    }

    private static String keyDigest(String key) {
        if (key == null) return null;
        try {
            return android.util.Base64.encodeToString(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(key.getBytes(java.nio.charset.StandardCharsets.UTF_8)), android.util.Base64.NO_WRAP);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static void saveClaim(SsaidAccessInfo info, String key, String before, String expected,
                                  long installed) throws Exception {
        org.json.JSONObject data = read(info.userId);
        if (!key.equals(data.optString("key"))) data = new org.json.JSONObject().put("key", key);
        String uid = Integer.toString(info.uid);
        org.json.JSONObject previous = data.optJSONObject(uid);
        if (previous != null && info.packageName.equals(previous.optString("pkg"))
                && installed == previous.optLong("installed")) {
            if (expected.equals(before) && expected.equals(previous.optString("expected"))) {
                // Preserve the real rollback value and avoid rewriting the
                // batch, restarting the worker or resetting its retry budget.
                resumeWatches();
                event(info.userId, "phase=retained uid=" + uid + " source=matched");
                return;
            }
            before = previous.has("before") ? previous.getString("before") : null;
        }
        data.put(uid, new org.json.JSONObject().put("pkg", info.packageName).put("installed", installed)
                .put("before", before).put("expected", expected));
        publish(info.userId, data);
        resumeWatches();
        event(info.userId, "phase=published uid=" + uid + " tracked=" + (data.length()-1)
                + " source=" + (expected.equals(before) ? "matched" : "changed"));
    }

    private static String[] pending(File dir) {
        String[] files = dir.list((parent, name) -> name.matches("[0-9]{1,5}\\.json"));
        return files == null ? new String[0] : files;
    }

    private static java.lang.Process launchWorker() throws Exception {
        String cp = System.getenv("CLASSPATH");
        if (cp == null || cp.contains(":")) throw new SecurityException("invalid worker classpath");
        File dex = new File(cp).getAbsoluteFile();
        if (!"classes.dex".equals(dex.getName())) throw new SecurityException("invalid worker dex");
        File dir = directory();
        // Copy from the checked descriptor into root-only boot storage. A one-shot
        // parent may exit before ART opens the dex, so /proc/<parent>/fd is unsafe.
        File temp = File.createTempFile("worker-", ".tmp", dir);
        File pinned;
        try {
            java.io.FileDescriptor fd = Os.open(dex.getPath(), android.system.OsConstants.O_RDONLY
                    | android.system.OsConstants.O_NOFOLLOW | android.system.OsConstants.O_CLOEXEC
                    | android.system.OsConstants.O_NONBLOCK, 0);
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(temp)) {
                StructStat st = Os.fstat(fd);
                if (!android.system.OsConstants.S_ISREG(st.st_mode) || st.st_uid != 0
                        || (st.st_mode & 0022) != 0 || st.st_size <= 0 || st.st_size > 16777216)
                    throw new SecurityException("unsafe worker dex");
                byte[] buf = new byte[65536];
                for (long left = st.st_size; left > 0;) {
                    int n = Os.read(fd, buf, 0, (int)Math.min(left, buf.length));
                    if (n <= 0) throw new java.io.EOFException();
                    out.write(buf, 0, n);
                    left -= n;
                }
                pinned = new File(dir, "worker-" + st.st_dev + "-" + st.st_ino + ".dex");
            } finally { Os.close(fd); }
            Os.chmod(temp.getPath(), 0400);
            Os.rename(temp.getPath(), pinned.getPath());
        } finally { if (temp.exists()) temp.delete(); }
        File devNull = new File("/dev/null");
        ProcessBuilder builder = new ProcessBuilder("/system/bin/app_process", "/system/bin",
                "--nice-name=SpeedBackupSsaidWatch", "com.xayah.dex.SsaidUtil");
        builder.environment().put("CLASSPATH", pinned.getPath());
        if (builder.environment().get("SPEEDBACKUP_FILES") == null
                && dex.getPath().endsWith("/.speedbackup/tools/classes.dex"))
            builder.environment().put("SPEEDBACKUP_FILES", dex.getParentFile().getParentFile().getParent());
        return builder.redirectInput(devNull).redirectOutput(devNull).redirectError(devNull).start();
    }

    // A new daemon can wait on the current worker's lifetime lock across
    // handoff. No periodic process probes or wakeups on an idle phone.
    static synchronized void resumeWatches() {
        if (supervisor != null || !BASE.isDirectory()) return;
        // Start the first child before a one-shot restore can exit. A handoff
        // with an existing owner only creates a sleeping standby thread.
        final java.lang.Process initial;
        try {
            File dir = directory();
            if (pending(dir).length == 0) return;
            boolean available;
            try (java.io.RandomAccessFile f = mutex(dir, "worker");
                 java.nio.channels.FileLock lease = f.getChannel().tryLock()) {
                available = lease != null;
            }
            initial = available ? launchWorker() : null;
        } catch (Exception e) {
            event(-1, "phase=launch_error type=" + e.getClass().getSimpleName());
            return;
        }
        supervisor = new Thread(() -> {
            try {
                File dir = directory();
                int failures = 0;
                java.lang.Process child = initial;
                while (child != null || pending(dir).length > 0) {
                    if (child == null) {
                        try (java.io.RandomAccessFile f = mutex(dir, "worker");
                             java.nio.channels.FileLock lease = f.getChannel().lock()) {
                            if (pending(dir).length == 0) break;
                        }
                        child = launchWorker();
                    }
                    long start = android.os.SystemClock.elapsedRealtime();
                    int code = child.waitFor();
                    child = null;
                    event(-1, "phase=worker_exit code=" + code);
                    if (android.os.SystemClock.elapsedRealtime() - start > 30000) failures = 0;
                    if (code != 0 && ++failures >= 3) {
                        event(-1, "phase=unavailable reason=worker_start");
                        return;
                    }
                    if (code != 0) Thread.sleep(500L * failures);
                }
                synchronized (SsaidUtil.class) {
                    supervisor = null;
                    if (pending(dir).length > 0) resumeWatches();
                }
            } catch (Exception | LinkageError e) {
                event(-1, "phase=supervisor_error type=" + e.getClass().getSimpleName());
            } finally {
                synchronized (SsaidUtil.class) {
                    if (supervisor == Thread.currentThread()) supervisor = null;
                }
            }
        }, "sb-ssaid-supervisor");
        supervisor.setDaemon(true);
        supervisor.start();
    }

    private static void reload(Watch watch, org.json.JSONObject data) throws Exception {
        watch.claims.clear();
        java.util.Iterator<String> keys = data.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            if ("key".equals(key)) continue;
            int uid = Integer.parseInt(key);
            org.json.JSONObject row = data.getJSONObject(key);
            String expected = row.getString("expected");
            if (uid / 100000 != watch.user || uid % 100000 < 10000 || uid % 100000 > 19999
                    || !SSAID_16_HEX.matcher(expected).matches()) throw new java.io.IOException("identity");
            watch.claims.put(uid, new Claim(row.getString("pkg"),
                    row.has("before") ? row.getString("before") : null, expected, row.getLong("installed")));
        }
    }

    // Binder runs separately from both inbox refresh and watch retries. Neither
    // the restore lock nor the SettingsState monitor is held while posting.
    private static android.os.Handler notices;
    private static File notificationSettings;

    private static boolean notificationsEnabled() {
        // The settings file is root-owned and may change after the UI exits.
        try {
            int flags = android.system.OsConstants.O_RDONLY | android.system.OsConstants.O_NOFOLLOW
                    | android.system.OsConstants.O_CLOEXEC | android.system.OsConstants.O_NONBLOCK;
            java.io.FileDescriptor fd = Os.open(notificationSettings.getPath(), flags, 0);
            try {
                StructStat stat = Os.fstat(fd);
                if (!android.system.OsConstants.S_ISREG(stat.st_mode)
                        || stat.st_uid != 0 || (stat.st_mode & 0022) != 0
                        || stat.st_size <= 0 || stat.st_size > 1048576) return false;
                byte[] bytes = new byte[(int)stat.st_size];
                for (int off = 0; off < bytes.length;) {
                    int n = Os.read(fd, bytes, off, bytes.length - off);
                    if (n <= 0) return false;
                    off += n;
                }
                return "1".equals(new org.json.JSONObject(
                        new String(bytes, java.nio.charset.StandardCharsets.UTF_8))
                        .getJSONObject("settings").optString("notification_enable", "1"));
            } finally { Os.close(fd); }
        } catch (Exception error) {
            event(-1, "phase=notification_settings_error type=" + error.getClass().getSimpleName());
            return false;
        }
    }
    private static android.os.FileObserver settingsObserver;
    private static int pendingRepairs;
    private static boolean noticeQueued;
    private static final Runnable SEND_NOTICE = () -> sendNotice(false);
    private static final Runnable RESTORE_STATUS = () -> queueNotice(0);

    private static synchronized void queueNotice(int repaired) {
        pendingRepairs += repaired;
        if (!noticeQueued) noticeQueued = notices.postDelayed(SEND_NOTICE, 500);
    }

    private static void sendNotice(boolean closing) {
        int count = 0;
        int repaired;
        boolean unconfirmed = false;
        java.util.ArrayList<String> failures = new java.util.ArrayList<>();
        synchronized (SsaidUtil.class) {
            if (!closing) for (Watch w : watches.values()) {
                count += w.claims.size();
                if (w.unconfirmed) {
                    unconfirmed = true;
                    for (String name : w.affected) {
                        if (failures.size() >= 6) break;
                        failures.add(name);
                    }
                }
            }
            noticeQueued = false;
            repaired = pendingRepairs;
            pendingRepairs = 0;
        }
        try {
            boolean enabled = count == 0 || notificationsEnabled();
            String status = NotificationUtil.updateSsaidGuard(enabled ? count : 0, repaired, unconfirmed, failures);
            if (!enabled) status = "disabled";
            notices.removeCallbacks(RESTORE_STATUS);
            if ("repaired".equals(status)) notices.postDelayed(RESTORE_STATUS, 12000);
            event(-1, "phase=notification status=" + status + " tracked=" + count
                    + " repaired=" + repaired + " unconfirmed=" + unconfirmed);
        } catch (Exception | LinkageError failure) {
            event(-1, "phase=notification_error type=" + failure.getClass().getSimpleName());
        }
    }

    private static void finishIfIdle() {
        if (pending(boot).length != 0) return;
        notices.removeCallbacks(SEND_NOTICE);
        sendNotice(true);
        if (pending(boot).length == 0) {
            event(-1, "phase=idle_exit");
            System.exit(0);
        }
    }

    // Subscribe before reading the initial snapshot. Coalesce a restore batch.
    // Only run under the cross-process writer lock. Never follow links or sweep
    // SettingsProvider's own temporary files.
    private static void pruneStages(File parent) {
        if (parent == null) return;
        File[] files = parent.listFiles((dir, name) -> name.matches("\\.sb-ssaid-[0-9]{1,20}\\.tmp"));
        if (files == null) return;
        for (File file : files) {
            try {
                android.system.StructStat st = Os.lstat(file.getPath());
                if (android.system.OsConstants.S_ISREG(st.st_mode) && st.st_nlink == 1
                        && ((st.st_uid == SYSTEM_UID && st.st_gid == SYSTEM_GID)
                            || (st.st_uid == 0 && st.st_gid == 0))
                        && (st.st_mode & 07777) == SSAID_FILE_MODE) Os.remove(file.getPath());
            } catch (android.system.ErrnoException ignored) {
                // Best effort. Retry on the next refresh.
            }
        }
    }

    private static synchronized void refresh(PackageManagerHidden pm) {
        try (java.io.RandomAccessFile f = mutex(boot, "write");
             java.nio.channels.FileLock lock = f.getChannel().lock()) {
            String[] files = pending(boot);
            if (files.length == 0) {
                notices.post(SsaidUtil::finishIfIdle);
                return;
            }
            for (String name : files) {
                int user = Integer.parseInt(name.substring(0, name.indexOf('.')));
                org.json.JSONObject data = read(user);
                String key = data.getString("key");
                Watch watch = watches.get(user);
                if (watch != null && !key.equals(watch.userKey)) {
                    watch.retire();
                    watch = null;
                }
                if (watch == null) {
                    pruneStages(ssaidFile(user).getParentFile());
                    watch = start(user, key, pm);
                }
                reload(watch, data);
                watch.verified = null;
                watch.retries = 0;
                watch.schedule(350);
                event(user, "phase=armed tracked=" + watch.claims.size());
            }
            queueNotice(0);
        } catch (Exception | LinkageError e) {
            event(-1, "phase=reload_error type=" + e.getClass().getSimpleName());
        }
    }

    @SuppressWarnings("deprecation")
    public static void main(String[] args) {
        try (java.io.RandomAccessFile f = mutex(directory(), "worker");
             java.nio.channels.FileLock lease = f.getChannel().tryLock()) {
            if (lease == null || pending(boot).length == 0) return;
            worker = true;
            try { Os.setsid(); } catch (ErrnoException ignored) {}
            DaemonHardening.protectSelf("ssaid-watch");
            PackageManagerHidden pm = dev.rikka.tools.refine.Refine.unsafeCast(
                    PackageManagerUtil.getPackageManager(HiddenApiHelper.initializeContext()).packageManager());
            android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());
            HandlerThread notificationThread = new HandlerThread("sb-ssaid-notify", Process.THREAD_PRIORITY_BACKGROUND);
            notificationThread.setDaemon(true);
            notificationThread.start();
            notices = new android.os.Handler(notificationThread.getLooper());
            Runnable task = () -> refresh(pm);
            inbox = new android.os.FileObserver(boot.getPath(), android.os.FileObserver.MOVED_TO
                    | android.os.FileObserver.DELETE) {
                @Override public void onEvent(int mask, String path) {
                    if (path != null && path.endsWith(".json")) {
                        handler.removeCallbacks(task);
                        handler.postDelayed(task, 75);
                    }
                }
            };
            try {
                String files = System.getenv("SPEEDBACKUP_FILES");
                if (files == null || files.isEmpty()) throw new IllegalStateException("missing files directory");
                notificationSettings = new File(files, "backup_settings.json");
                settingsObserver = new android.os.FileObserver(files, android.os.FileObserver.MOVED_TO
                        | android.os.FileObserver.CLOSE_WRITE | android.os.FileObserver.DELETE) {
                    @Override public void onEvent(int mask, String path) {
                        if ("backup_settings.json".equals(path)) handler.post(() -> queueNotice(0));
                    }
                };
                settingsObserver.startWatching();
            } catch (RuntimeException ignored) {
                event(-1, "phase=notification_settings_unavailable");
            }
            inbox.startWatching();
            event(-1, "phase=worker_ready");
            handler.post(task);
            android.os.Looper.loop();
        } catch (Exception | LinkageError e) {
            event(-1, "phase=worker_error type=" + e.getClass().getSimpleName());
            System.exit(1);
        }
    }

    private static Watch start(int user, String userKey, PackageManagerHidden pm) {
        Watch watch = watches.get(user);
        if (watch != null && !userKey.equals(watch.userKey)) {
            watch.retire();
            watch = null;
        }
        if (watch == null) {
            if (watcherThread == null) {
                watcherThread = new HandlerThread("sb-ssaid-watch", Process.THREAD_PRIORITY_BACKGROUND);
                watcherThread.setDaemon(true);
                watcherThread.start();
            }
            watch = new Watch(user, ssaidFile(user), userKey, pm);
            watch.startWatching();
            watches.put(user, watch);
        }
        return watch;
    }

    private static void rememberSafely(SsaidAccessInfo info, PackageManagerHidden pm, String userKey,
                                       String before, String expected, long installed, boolean shared) {
        try {
            remember(info, pm, userKey, before, expected, installed, shared);
        } catch (RuntimeException | LinkageError error) {
            event(info.userId, "phase=unavailable type=" + error.getClass().getSimpleName());
        }
    }

    private static void remember(SsaidAccessInfo info, PackageManagerHidden pm, String userKey,
                                 String before, String expected, long installed, boolean shared) {
        if (info.uid % 100000 < 10000 || info.uid % 100000 > 19999
                || info.uid / 100000 != info.userId || userKey == null || userKey.isEmpty()
                || installed <= 0) {
            event(info.userId, "phase=skip package=" + info.packageName + " reason=identity");
            return;
        }
        userKey = keyDigest(userKey);
        if (shared) {
            try {
                saveClaim(info, userKey, before, expected, installed);
                return;
            } catch (Exception e) {
                event(info.userId, "phase=local_only type=" + e.getClass().getSimpleName());
            }
        }
        Watch watch = start(info.userId, userKey, pm);
        Claim old = watch.claims.get(info.uid);
        if (old != null && old.pkg.equals(info.packageName) && old.installed == installed)
            before = old.before;
        watch.claims.put(info.uid, new Claim(info.packageName, before, expected, installed));
        watch.verified = null;
        watch.retries = 0;
        watch.schedule(350);
        event(info.userId, "phase=armed package=" + info.packageName + " uid=" + info.uid
                + " tracked=" + watch.claims.size());
    }

    static synchronized SsaidWriteResult writeSsaidValue(int userId, String packageName, String ssaid,
                                            PackageManagerHidden pmHidden) throws Exception {
        File dir;
        try {
            dir = directory();
        } catch (Exception e) {
            event(userId, "phase=local_only type=" + e.getClass().getSimpleName());
            return writeLocked(userId, packageName, ssaid, pmHidden, false);
        }
        try (java.io.RandomAccessFile f = mutex(dir, "write");
             java.nio.channels.FileLock lock = f.getChannel().lock()) {
            pruneStages(ssaidFile(userId).getParentFile());
            return writeLocked(userId, packageName, ssaid, pmHidden, true);
        }
    }

    private static SsaidWriteResult writeLocked(int userId, String packageName, String ssaid,
                                                PackageManagerHidden pmHidden, boolean shared) throws Exception {
        String normalized = normalizeSsaidForRestore(ssaid);
        shutdownStateCache("reload-before-write");
        PackageInfo info = pmHidden.getPackageInfoAsUser(packageName, 0, userId);
        int uid = info.applicationInfo.uid;
        SsaidAccessInfo accessInfo = new SsaidAccessInfo(userId, packageName, uid,
                getName(packageName, uid), ssaidFile(userId).getAbsolutePath());
        long installed = sameInstall(info, packageName, uid, info.firstInstallTime) ? info.firstInstallTime : -1;
        String userKey, original;
        SsaidStateHolder holder = getSettingsStateHolder(userId);
        FileMetadata beforeMeta = FileMetadata.capture(holder.file);
        String readBack;
        synchronized (holder.lock) {
            SettingsState.Setting previous = holder.state.getSettingLocked(accessInfo.keyName);
            String current = previous == null ? null : previous.getValue();
            original = current;
            userKey = value(holder.state, SSAID_USER_KEY);
            if (normalized.equals(normalizeSsaidOrNull(current))) {
                // No XML write. A repeated restore must still arm this boot's
                // guard, even if the daemon has never seen this installation.
                rememberSafely(accessInfo, pmHidden, userKey, normalized, normalized, installed, shared);
                return new SsaidWriteResult(accessInfo, normalized, current, beforeMeta, beforeMeta,
                        MetadataRestoreResult.skipped("already-matches"), beforeMeta, false);
            }
            try {
                holder.state.insertSettingLocked(
                        accessInfo.keyName, normalized, null, true, packageName);
                holder.state.persistSyncLocked();
            } catch (RuntimeException | Error failure) {
                // Never serve values which failed to reach disk, or retry a
                // failed restore implicitly during cache shutdown.
                STATE_CACHE.remove(userId);
                holder.thread.quit();
                throw failure;
            }
            SettingsState.Setting setting = holder.state.getSettingLocked(accessInfo.keyName);
            readBack = setting == null ? null : setting.getValue();
        }
        FileMetadata afterWriteMeta = FileMetadata.capture(holder.file);
        MetadataRestoreResult restore = restoreFileMetadata(holder.file, beforeMeta, afterWriteMeta);
        FileMetadata afterMeta = FileMetadata.capture(holder.file);
        if (normalized.equals(readBack)) {
            rememberSafely(accessInfo, pmHidden, userKey, original, normalized, installed, shared);
        }
        return new SsaidWriteResult(accessInfo, normalized, readBack, beforeMeta, afterWriteMeta, restore, afterMeta, true);
    }

    private static MetadataRestoreResult restoreFileMetadata(File file, FileMetadata before, FileMetadata afterWrite) {
        if (before == null || afterWrite == null || !afterWrite.statOk) {
            return MetadataRestoreResult.skipped("metadata unavailable");
        }
        int targetUid = before.statOk ? before.uid : SYSTEM_UID;
        int targetGid = before.statOk ? before.gid : SYSTEM_GID;
        int targetMode = before.statOk ? before.unixModeOnly() : SSAID_FILE_MODE;
        String targetContext = before.contextOk ? before.context : "";
        String reason = "preserve-before";

        // 438 exposed that root/app_process AtomicFile writes can flip settings_ssaid.xml
        // from system:system 0600 to root:root 0644.  If the previous run already left
        // that suspicious state behind, self-heal this known SettingsProvider file to the
        // normal Android data-system metadata instead of preserving the damaged metadata.
        if (looksLikeRootOwnedPublicSettingsFile(before)) {
            targetUid = SYSTEM_UID;
            targetGid = SYSTEM_GID;
            targetMode = SSAID_FILE_MODE;
            reason = "self-heal-root-owned-settings_ssaid";
        }
        if (targetMode < 0) targetMode = SSAID_FILE_MODE;

        boolean needChown = targetUid >= 0 && targetGid >= 0
                && (afterWrite.uid != targetUid || afterWrite.gid != targetGid);
        boolean needChmod = targetMode >= 0 && afterWrite.unixModeOnly() != targetMode;
        boolean needContext = !targetContext.isEmpty()
                && (!afterWrite.contextOk || !Objects.equals(afterWrite.context, targetContext));

        if (!needChown && !needChmod && !needContext) {
            return MetadataRestoreResult.skipped("already-matches");
        }

        boolean chownOk = false;
        boolean chmodOk = false;
        boolean contextOk = false;
        String error = "";
        String path = file.getAbsolutePath();
        try {
            if (needChown) {
                Os.chown(path, targetUid, targetGid);
                chownOk = true;
            }
        } catch (Throwable e) {
            error += "chown:" + e.getClass().getSimpleName() + ":" + e.getMessage() + ";";
        }
        try {
            if (needChmod) {
                Os.chmod(path, targetMode);
                chmodOk = true;
            }
        } catch (Throwable e) {
            error += "chmod:" + e.getClass().getSimpleName() + ":" + e.getMessage() + ";";
        }
        try {
            if (needContext) {
                contextOk = setFileContext(path, targetContext);
                if (!contextOk) contextOk = restorecon(path);
            }
        } catch (Throwable e) {
            error += "context:" + e.getClass().getSimpleName() + ":" + e.getMessage() + ";";
        }
        return new MetadataRestoreResult(true, needChown, needChmod, needContext,
                chownOk, chmodOk, contextOk, targetUid, targetGid, targetMode,
                targetContext, reason, error);
    }

    private static boolean looksLikeRootOwnedPublicSettingsFile(FileMetadata meta) {
        if (meta == null || !meta.statOk) return false;
        return meta.path.endsWith("/settings_ssaid.xml")
                && meta.uid == 0 && meta.gid == 0
                && (meta.unixModeOnly() == 0644 || meta.unixModeOnly() == 0666 || meta.unixModeOnly() == 0600);
    }

    private static File ssaidFile(int userId) {
        return new File("/data/system/users/" + userId + "/settings_ssaid.xml");
    }

    private static String getName(String packageName, int uid) {
        return Objects.equals(packageName, SettingsState.SYSTEM_PACKAGE_NAME)
                ? SSAID_USER_KEY : String.valueOf(uid);
    }

    private static String getFileContext(String path) throws Exception {
        try {
            Class<?> cls = Class.forName("android.os.SELinux");
            Object label = cls.getMethod("getFileContext", String.class).invoke(null, path);
            if (label instanceof String && !((String)label).isEmpty()) return (String)label;
        } catch (ReflectiveOperationException | SecurityException ignored) {}
        // Public syscall wrapper when the ROM blocks hidden SELinux methods.
        byte[] raw = Os.getxattr(path, "security.selinux");
        int length = raw.length;
        while (length > 0 && raw[length - 1] == 0) length--;
        return new String(raw, 0, length, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static boolean setFileContext(String path, String context) {
        try {
            Class<?> cls = Class.forName("android.os.SELinux");
            Method m = cls.getMethod("setFileContext", String.class, String.class);
            if (Boolean.TRUE.equals(m.invoke(null, path, context))) return true;
        } catch (ReflectiveOperationException | SecurityException ignored) {}
        try {
            Os.setxattr(path, "security.selinux",
                    (context + '\0').getBytes(java.nio.charset.StandardCharsets.UTF_8), 0);
            return context.equals(getFileContext(path));
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean restorecon(String path) {
        try {
            Class<?> cls = Class.forName("android.os.SELinux");
            try {
                Method m = cls.getMethod("restorecon", File.class);
                Object out = m.invoke(null, new File(path));
                return !(out instanceof Boolean) || (Boolean) out;
            } catch (NoSuchMethodException ignored) {
                Method m = cls.getMethod("restorecon", String.class);
                Object out = m.invoke(null, path);
                return !(out instanceof Boolean) || (Boolean) out;
            }
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String safe(String value) {
        return value == null ? "null" : value;
    }
}

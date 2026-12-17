package com.xayah.dex.compat;

import android.app.AppOpsManagerHidden;

import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Version-tolerant AppOps APIs.
 *
 * Design follows the Rikka HiddenApi style: keep Android/ROM signature drift,
 * reflection fallback and package-scoped safety rules in this compat layer, not
 * in HiddenApiUtil command routing.
 */
public final class AppOpsCompat {
    private static final ConcurrentHashMap<Integer, Integer> DEFAULT_MODES = new ConcurrentHashMap<>();
    private static boolean isBrokenFilteredUidQuery(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            String message = cause.getMessage();
            if (cause instanceof NullPointerException && message != null
                    && message.contains("android.util.SparseIntArray.indexOfKey(int)")) {
                return true;
            }
            if (cause.getCause() == cause) break;
        }
        return false;
    }

    private static final class PackageModeCapabilities {
        static final boolean HAS_UNSAFE_RAW_CHECK = hasRawCheck("unsafeCheckOpRawNoThrow");
        static final boolean HAS_RAW_CHECK = HAS_UNSAFE_RAW_CHECK || hasRawCheck("checkOpRawNoThrow");

        private static boolean hasRawCheck(String name) {
            try {
                Class<?> manager = Class.forName("android.app.AppOpsManager");
                manager.getDeclaredMethod(name, int.class, int.class, String.class);
                return true;
            } catch (NoSuchMethodException absent) {
                return false;
            } catch (ClassNotFoundException | LinkageError | SecurityException unavailable) {
                return true; // An inspection failure does not establish a legacy API.
            }
        }
    }

    /** Framework defaults are static for this process; no per-call shell query. */
    public static Integer tryGetDefaultMode(int op) {
        Integer cached = DEFAULT_MODES.get(op);
        if (cached != null) return cached == Integer.MIN_VALUE ? null : cached;
        int mode = DEFAULT_MODES.computeIfAbsent(op, code -> {
            try {
                Class<?> manager = HiddenApiReflection.classForNameCached("android.app.AppOpsManager");
                int switchOp = (Integer) HiddenApiReflection.invokeFlexible(manager, "opToSwitch", code);
                return (Integer) HiddenApiReflection.invokeFlexible(manager, "opToDefaultMode", switchOp);
            } catch (Throwable ignored) {
                return Integer.MIN_VALUE;
            }
        });
        return mode == Integer.MIN_VALUE ? null : mode;
    }

    public static boolean hasUnsafeRawCheck() {
        return PackageModeCapabilities.HAS_UNSAFE_RAW_CHECK;
    }

    private AppOpsCompat() {
    }

    public interface OpNameResolver {
        String getPublicName(int op);
    }

    /**
     * package-scoped reset signature cache.
     * 0=unknown, 1=resetAllModes(userId, packageName),
     * 2=resetAllModes(packageName, userId), -1=unsupported.
     *
     * Intentionally never falls back to whole-user resetAllModes: that can reset
     * unrelated packages on Android 16 / vendor ROMs.
     */
    private static int sPackageScopedResetSignature = 0;

    public static final class ResetResult {
        public final boolean ok;
        public final String method;
        public final String signature;
        public final boolean cached;
        public final boolean safePackageScoped;
        public final boolean cachedUnsupported;
        public final Throwable error;

        ResetResult(boolean ok, String method, String signature, boolean cached,
                    boolean safePackageScoped, boolean cachedUnsupported, Throwable error) {
            this.ok = ok;
            this.method = method;
            this.signature = signature;
            this.cached = cached;
            this.safePackageScoped = safePackageScoped;
            this.cachedUnsupported = cachedUnsupported;
            this.error = error;
        }

        public static ResetResult ok(String signature, boolean cached) {
            return new ResetResult(true, "resetAllModes", signature, cached, true, false, null);
        }

        public static ResetResult unsupported(Throwable error) {
            return new ResetResult(false, "resetAllModes", "unsupported", false, true, true, error);
        }
    }

    public static void setUidMode(AppOpsManagerHidden appOpsManager, int op, int uid, int mode,
                                  OpNameResolver resolver) throws Exception {
        try {
            HiddenApiReflection.invokeFlexible(appOpsManager, "setUidMode", op, uid, mode);
            return;
        } catch (Throwable first) {
            CompatDebug.throwable("setUidMode(int,int,int)", first);
        }
        try {
            String publicName = resolver != null ? resolver.getPublicName(op) : AppOpsManagerHidden.opToPublicName(op);
            HiddenApiReflection.invokeFlexible(appOpsManager, "setUidMode", publicName, uid, mode);
        } catch (Throwable second) {
            CompatDebug.throwable("setUidMode(String,int,int)", second);
            if (second instanceof Exception) {
                throw (Exception) second;
            }
            throw new Exception(second);
        }
    }

    /**
     * Returns the stored package-scoped mode, not the effective mode.
     *
     * unsafeCheckOpRawNoThrow/checkOpRawNoThrow can fold permission and uid state into the
     * result on Android 16/vendor ROMs. Using that value to decide whether setMode() is needed
     * caused the restore path to skip real writes after reset. getOpsForPackage is the source of
     * truth for the package entry; absence of an entry means MODE_DEFAULT.
     */
    public static Integer tryGetPackageModeRaw(AppOpsManagerHidden appOpsManager, int op, int uid, String packageName) {
        return tryGetPackageModeRaw(appOpsManager, op, uid, packageName, false, AppOpsManagerHidden.MODE_DEFAULT);
    }

    public static boolean legacyPackageModes() {
        return !PackageModeCapabilities.HAS_RAW_CHECK;
    }

    public static boolean sharesLocationSwitch() {
        if (!legacyPackageModes()) return false;
        try {
            Class<?> manager = HiddenApiReflection.classForNameCached("android.app.AppOpsManager");
            return Integer.valueOf(0).equals(HiddenApiReflection.invokeFlexible(manager, "opToSwitch", 1))
                    && Integer.valueOf(0).equals(HiddenApiReflection.invokeFlexible(manager, "opToSwitch", 0));
        } catch (Throwable unavailable) {
            return false;
        }
    }

    public static Integer tryGetAppStatePackageMode(AppOpsManagerHidden appOpsManager, int op, int uid, String packageName) {
        // An absent package row represents MODE_DEFAULT even on pre-Q devices.
        // Resolve the framework default only when comparing effective policy.
        return tryGetPackageModeRaw(appOpsManager, op, uid, packageName);
    }

    public static Integer tryGetExplicitPackageMode(AppOpsManagerHidden appOpsManager, int op, int uid,
                                                    String packageName) {
        return tryGetPackageModeRaw(appOpsManager, op, uid, packageName, false, null);
    }

    public static Integer tryGetPackageModeOrFrameworkDefault(AppOpsManagerHidden appOpsManager, int op, int uid,
                                                               String packageName) {
        return tryGetPackageModeRaw(appOpsManager, op, uid, packageName, true, null);
    }

    private static Integer tryGetPackageModeRaw(AppOpsManagerHidden appOpsManager, int op, int uid,
                                                String packageName, boolean useFrameworkDefault, Integer absentMode) {
        try {
            List<AppOpsManagerHidden.PackageOps> packages =
                    appOpsManager.getOpsForPackage(uid, packageName, new int[]{op});
            if (packages != null) {
                for (AppOpsManagerHidden.PackageOps packageOps : packages) {
                    if (packageOps == null || packageOps.getOps() == null) continue;
                    for (AppOpsManagerHidden.OpEntry entry : packageOps.getOps()) {
                        if (entry != null && entry.getOp() == op) return entry.getMode();
                    }
                }
            }
            // Frameworks without a raw check can omit their default-valued package rows.
            if (useFrameworkDefault) return tryGetDefaultMode(op);
            return absentMode;
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static Integer tryGetUidModeRaw(AppOpsManagerHidden appOpsManager, int op, int uid,
                                           OpNameResolver resolver) {
        try {
            Object value = HiddenApiReflection.invokeFlexible(appOpsManager, "getUidMode", op, uid);
            if (value instanceof Integer) {
                return (Integer) value;
            }
        } catch (Throwable ignored) {
        }
        try {
            String publicName = resolver != null ? resolver.getPublicName(op) : AppOpsManagerHidden.opToPublicName(op);
            Object value = HiddenApiReflection.invokeFlexible(appOpsManager, "getUidMode", publicName, uid);
            if (value instanceof Integer) {
                return (Integer) value;
            }
        } catch (Throwable ignored) {
        }
        // AOSP exposes the stored UID entries through IAppOpsService.getUidOps,
        // not AppOpsManager.getUidMode. Keep the vendor signatures above, then
        // use the same service query as `cmd appops get --uid`.
        try {
            Class<?> managerClass = HiddenApiReflection.classForNameCached("android.app.AppOpsManager");
            int switchOp = (Integer) HiddenApiReflection.invokeFlexible(managerClass, "opToSwitch", op);
            java.lang.reflect.Field serviceField = managerClass.getDeclaredField("mService");
            serviceField.setAccessible(true);
            Object service = serviceField.get(appOpsManager);
            Object value;
            try {
                value = HiddenApiReflection.invokeFlexible(service, "getUidOps", uid, new int[]{switchOp});
            } catch (Exception error) {
                // Legacy AppOpsService may have a UID state without any UID
                // overrides. Its filtered collectOps dereferences that null
                // map; it is equivalent to a successful empty UID query.
                if (!isBrokenFilteredUidQuery(error)) throw error;
                return tryGetDefaultMode(op);
            }
            if (value != null && !(value instanceof List<?>)) {
                throw new IllegalStateException("Unexpected getUidOps result");
            }
            if (value != null) {
                for (Object row : (List<?>) value) {
                    if (row == null) continue;
                    Object entries = HiddenApiReflection.invokeFlexible(row, "getOps");
                    if (!(entries instanceof List<?>)) throw new IllegalStateException("Missing UID op entries");
                    for (Object entry : (List<?>) entries) {
                        if (entry != null && ((Integer) HiddenApiReflection.invokeFlexible(entry, "getOp")) == switchOp) {
                            return (Integer) HiddenApiReflection.invokeFlexible(entry, "getMode");
                        }
                    }
                }
            }
            // A successful empty query means the op's framework default, which
            // is NOT necessarily MODE_DEFAULT (3). A failed query remains null.
            return tryGetDefaultMode(op);
        } catch (Throwable error) {
            CompatDebug.throwable("UID raw mode unavailable: getUidMode/getUidOps op=" + op, error);
        }
        return null;
    }

    public static int getPackageModeRaw(AppOpsManagerHidden appOpsManager, int op, int uid, String packageName,
                                        int fallbackMode) {
        Integer current = tryGetPackageModeRaw(appOpsManager, op, uid, packageName);
        return current != null ? current : fallbackMode;
    }

    public static int getUidModeRaw(AppOpsManagerHidden appOpsManager, int op, int uid, OpNameResolver resolver) {
        Integer current = tryGetUidModeRaw(appOpsManager, op, uid, resolver);
        return current != null ? current : -999;
    }

    public static void setPackageModeIfNeeded(AppOpsManagerHidden appOpsManager, int op, int uid,
                                              String packageName, int mode) {
        Integer current = tryGetPackageModeRaw(appOpsManager, op, uid, packageName);
        if (current != null && current == mode) {
            return;
        }
        appOpsManager.setMode(op, uid, packageName, mode);
    }

    public static void setUidModeIfNeeded(AppOpsManagerHidden appOpsManager, int op, int uid, int mode,
                                          OpNameResolver resolver) throws Exception {
        Integer current = tryGetUidModeRaw(appOpsManager, op, uid, resolver);
        if (current != null && current == mode) {
            return;
        }
        setUidMode(appOpsManager, op, uid, mode, resolver);
    }

    public static void setRuntimePermissionUidMode(AppOpsManagerHidden appOpsManager, int op, int uid, int mode,
                                                   int packageDefault,
                                                   String packageName, OpNameResolver resolver) throws Exception {
        // Runtime/privacy-backed ops must be authoritative at uid scope. Always clear
        // stale package mode first to avoid package+uid double state pollution.
        try {
            setPackageModeIfNeeded(appOpsManager, op, uid, packageName, packageDefault);
        } catch (Throwable throwable) {
            CompatDebug.throwable("clear package mode before runtime uid op", throwable);
            throw new IllegalStateException("failed to clear stale package mode", throwable);
        }
        setUidModeIfNeeded(appOpsManager, op, uid, mode, resolver);
    }

    public static ResetResult resetPackageModesSafe(AppOpsManagerHidden appOpsManager, int userId, String packageName) {
        if (sPackageScopedResetSignature == -1) {
            return ResetResult.unsupported(null);
        }

        int failedCachedSignature = 0;
        Throwable last = null;
        boolean signaturesMissing = true;

        if (sPackageScopedResetSignature == 1) {
            try {
                HiddenApiReflection.invokeFlexible(appOpsManager, "resetAllModes", userId, packageName);
                return ResetResult.ok("user_pkg", true);
            } catch (Throwable throwable) {
                last = throwable;
                if (!(throwable instanceof NoSuchMethodException)) signaturesMissing = false;
                failedCachedSignature = 1;
                sPackageScopedResetSignature = 0;
                CompatDebug.throwable("cached resetAllModes(userId,packageName)", throwable);
            }
        } else if (sPackageScopedResetSignature == 2) {
            try {
                HiddenApiReflection.invokeFlexible(appOpsManager, "resetAllModes", packageName, userId);
                return ResetResult.ok("pkg_user", true);
            } catch (Throwable throwable) {
                last = throwable;
                if (!(throwable instanceof NoSuchMethodException)) signaturesMissing = false;
                failedCachedSignature = 2;
                sPackageScopedResetSignature = 0;
                CompatDebug.throwable("cached resetAllModes(packageName,userId)", throwable);
            }
        }

        if (failedCachedSignature != 1) {
            try {
                HiddenApiReflection.invokeFlexible(appOpsManager, "resetAllModes", userId, packageName);
                sPackageScopedResetSignature = 1;
                return ResetResult.ok("user_pkg", false);
            } catch (Throwable throwable) {
                last = throwable;
                if (!(throwable instanceof NoSuchMethodException)) signaturesMissing = false;
                CompatDebug.throwable("resetAllModes(userId,packageName)", throwable);
            }
        }

        if (failedCachedSignature != 2) {
            try {
                HiddenApiReflection.invokeFlexible(appOpsManager, "resetAllModes", packageName, userId);
                sPackageScopedResetSignature = 2;
                return ResetResult.ok("pkg_user", false);
            } catch (Throwable throwable) {
                last = throwable;
                if (!(throwable instanceof NoSuchMethodException)) signaturesMissing = false;
                CompatDebug.throwable("resetAllModes(packageName,userId)", throwable);
            }
        }

        if (signaturesMissing) sPackageScopedResetSignature = -1;
        return signaturesMissing ? ResetResult.unsupported(last)
                : new ResetResult(false, "resetAllModes", "transient_failure", false, true, false, last);
    }

    public static int resetKnownOpsToDefault(AppOpsManagerHidden appOpsManager, int uid, String packageName,
                                             Set<Integer> ops, OpNameResolver resolver) {
        if (ops == null || ops.isEmpty()) {
            return 0;
        }
        int changed = 0;
        for (Integer opObject : ops) {
            if (opObject == null || opObject == AppOpsManagerHidden.OP_NONE) {
                continue;
            }
            int op = opObject;
            try {
                // Package-scoped fallback must stay package-scoped. Clearing uid modes here can
                // affect sibling packages sharing the uid and also erased runtime-permission state.
                setPackageModeIfNeeded(appOpsManager, op, uid, packageName, AppOpsManagerHidden.MODE_DEFAULT);
                changed++;
            } catch (Throwable throwable) {
                CompatDebug.throwable("fallback reset package op=" + op + " package=" + packageName, throwable);
            }
        }
        return changed;
    }
}

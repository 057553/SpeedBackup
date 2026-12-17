package io.github.yawasau.speedbackup.webview


import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.File

// O_PATH pins the executable inode without opening its root-only contents.
// su reopens this descriptor while the caller holds it through the handoff.
internal fun nativeHandle(files: File): ParcelFileDescriptor {
    val base = File(files,".speedbackup")
    val tools = File(base,"tools")
    for (dir in listOf(base,tools)) {
        val stat = Os.lstat(dir.absolutePath)
        check(OsConstants.S_ISDIR(stat.st_mode) && stat.st_uid == 0 && (stat.st_mode and 0x12) == 0)
    }
    val oPath = 0x200000
    val fd = Os.open(File(tools,"speednative").absolutePath,
        oPath or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC, 0)
    try {
        val stat = Os.fstat(fd)
        check(OsConstants.S_ISREG(stat.st_mode) && stat.st_uid == 0 &&
            (stat.st_mode and 0x1ff) == 0x1c0 && stat.st_nlink == 1L)
        return ParcelFileDescriptor.dup(fd)
    } finally { Os.close(fd) }
}

internal fun ParcelFileDescriptor.nativePath() = "/proc/${android.os.Process.myPid()}/fd/$fd"

// An older speednative may not understand any of the current launch commands.
// Only run launch-current on the exact verified descriptor, never on a path
// reopened after validation. Any preflight miss goes to locked APK deployment.
internal fun matchesBundledNative(code: Int, output: List<String>, path: String, digest: String): Boolean {
    if (code != 0 || output.size != 1) return false
    val row = output.single()
    return row.startsWith(digest) && row.getOrNull(digest.length) == ' ' &&
        row.substring(digest.length).trimStart() == path
}

internal fun needsBootstrap(code: Int?, output: List<String>, diagnostics: List<String>): Boolean =
    code == null || (code == 75 && output.isEmpty() && diagnostics.none { it.startsWith("LAUNCH_CURRENT ") })

private fun quote(value: String) = "'" + value.replace("'", "'\\''") + "'"

internal fun bootstrap(apk: String, user: Int): String {
    require(apk.matches(Regex("/data/app/[a-zA-Z0-9_./~=+-]+/base[.]apk")))
    return "/system/bin/env CLASSPATH=" + quote(apk) +
        " /system/bin/app_process /system/bin io.github.yawasau.speedbackup.webview.BackendBootstrap $user"
}

internal fun scheduleUpdateCommand(apk: String, release: String, user: Int): String {
    require(release.all(Char::isDigit))
    return "setsid " + bootstrap(apk,user) +
        " schedule release-$release '' '' </dev/null >/dev/null 2>&1 &"
}

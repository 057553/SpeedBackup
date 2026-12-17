package io.github.yawasau.speedbackup.webview;

import androidx.annotation.Keep;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import java.util.UUID;

/** Cold-start extractor. Only fixed entries of the installed APK are executable. */
@Keep
public final class BackendBootstrap {
    private static final String[] TOOLS = {
        "classes.dex", "tar", "zstd", "soc.json", "smbclient", "speednative"
    };

    private static void extract(ZipFile apk, File output, String name, int mode) throws Exception {
        ZipEntry entry = apk.getEntry("assets/backend/" + name);
        if (entry == null || entry.getSize() <= 0 || !output.createNewFile())
            throw new IOException("cannot stage " + name);
        CRC32 crc = new CRC32();
        try (InputStream in = apk.getInputStream(entry);
             FileOutputStream out = new FileOutputStream(output)) {
            byte[] buf = new byte[65536];
            for (int n; (n = in.read(buf)) != -1; ) {
                out.write(buf, 0, n);
                crc.update(buf, 0, n);
            }
            Os.fchmod(out.getFD(), mode);
            out.getFD().sync();
        }
        if (output.length() != entry.getSize() || crc.getValue() != entry.getCrc())
            throw new IOException("invalid bundled " + name);
    }

    public static void main(String[] args) throws Exception {
        if (Os.getuid() != 0 || args.length < 2 || !args[0].matches("[0-9]{1,6}"))
            throw new IOException("invalid bootstrap");
        boolean diag = args[1].equals("diagnose");
        if (diag ? args.length != 3 : args.length != 5) throw new IOException("arguments");
        File base = new File(diag ? "/data/local/tmp" : "/data/user/" + args[0] +
                "/io.github.yawasau.speedbackup.webview/files/.speedbackup");
        if (!diag) {
            if (!base.exists()) Os.mkdir(base.getPath(), 0711);
            StructStat st = Os.lstat(base.getPath());
            if (st.st_uid != 0 || !OsConstants.S_ISDIR(st.st_mode) || (st.st_mode & 0022) != 0)
                throw new IOException("untrusted backend directory");
            Os.chmod(base.getPath(), 0711);
        }
        File stage = new File(base,"sb-stage-" + UUID.randomUUID());
        Os.mkdir(stage.getPath(),0700);
        try {
            String apkPath = System.getenv("CLASSPATH");
            try (ZipFile apk = new ZipFile(apkPath)) {
                for (String name : TOOLS) {
                    if (diag && !name.equals("speednative")) continue;
                    extract(apk, new File(stage,name), "tools/" + name +
                            (name.equals("classes.dex") ? ".payload" : ""), 0700);
                }
                if (!diag) extract(apk, new File(stage,"backup_settings.json"), "backup_settings.json",0600);
            }
            String exe = new File(stage,"speednative").getPath();
            Os.setenv("SPEEDBACKUP_HOST_USER",args[0],true);
            Os.unsetenv("CLASSPATH");
            if (diag) {
                int result = new ProcessBuilder(exe,"speedscan","startup-diagnostics",args[2],"--stream")
                        .inheritIO().start().waitFor();
                if (!new File(exe).delete() || !stage.delete()) throw new IOException("diagnostic cleanup");
                System.exit(result);
            }
            Os.execv(exe,new String[]{exe,"speedscan","deploy",args[1],args[2],args[3],args[4],apkPath});
        } finally {
            for (String name : TOOLS) new File(stage,name).delete();
            new File(stage,"backup_settings.json").delete();
            stage.delete();
        }
    }
}

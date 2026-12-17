package com.xayah.dex;

import android.content.res.XmlResourceParser;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Paths;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.xmlpull.v1.XmlPullParser;

/** Inspect a staged APK when legacy PackageManager cannot parse APK-lite. */
public final class ApkMinimumSdk {
    private static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";
    private static final int MAX_MANIFEST_BYTES = 1024 * 1024;

    private ApkMinimumSdk() {}

    private static byte[] manifest(String path) throws Exception {
        if (!Files.isRegularFile(Paths.get(path), LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Not a regular APK");
        }
        try (ZipFile apk = new ZipFile(path)) {
            ZipEntry manifest = apk.getEntry("AndroidManifest.xml");
            if (manifest == null || manifest.getSize() <= 0 || manifest.getSize() > MAX_MANIFEST_BYTES) {
                throw new IllegalArgumentException("Invalid manifest size");
            }
            try (InputStream input = apk.getInputStream(manifest)) {
                ByteArrayOutputStream output = new ByteArrayOutputStream((int) manifest.getSize());
                byte[] buffer = new byte[8192];
                for (int count; (count = input.read(buffer)) != -1; ) {
                    if (output.size() > MAX_MANIFEST_BYTES - count) {
                        throw new IllegalArgumentException("Manifest exceeds size limit");
                    }
                    output.write(buffer, 0, count);
                }
                return output.toByteArray();
            }
        }
    }

    private static int minimumSdk(byte[] manifest) throws Exception {
        Class<?> type = Class.forName("android.content.res.XmlBlock");
        Constructor<?> constructor = type.getDeclaredConstructor(byte[].class);
        constructor.setAccessible(true);
        Method newParser = type.getDeclaredMethod("newParser");
        newParser.setAccessible(true);
        Method close = type.getDeclaredMethod("close");
        close.setAccessible(true);
        Object block = constructor.newInstance((Object) manifest);
        try (XmlResourceParser parser = (XmlResourceParser) newParser.invoke(block)) {
            boolean manifestRoot = false;
            for (int event; (event = parser.next()) != XmlPullParser.END_DOCUMENT; ) {
                if (event != XmlPullParser.START_TAG) continue;
                if (parser.getDepth() == 1) manifestRoot = "manifest".equals(parser.getName());
                if (manifestRoot && parser.getDepth() == 2 && "uses-sdk".equals(parser.getName())) {
                    return parser.getAttributeIntValue(ANDROID_NS, "minSdkVersion", -1);
                }
            }
            return -1;
        } finally {
            close.invoke(block);
        }
    }

    static int read(String file) throws Exception {
        return minimumSdk(manifest(file));
    }

    public static void main(String[] args) {
        if (args.length != 1) System.exit(1);
        try {
            int sdk = read(args[0]);
            if (sdk <= 0) System.exit(1);
            System.out.println(sdk);
        } catch (Exception | LinkageError unsupported) {
            System.err.println("APK_MIN_SDK_UNAVAILABLE " + unsupported.getClass().getSimpleName());
            System.exit(1);
        }
    }
}

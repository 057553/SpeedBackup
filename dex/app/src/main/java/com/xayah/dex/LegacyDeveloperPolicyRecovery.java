package com.xayah.dex;

import java.io.*;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Recovery only for v1231 journals. Never disables a policy or creates a lease. */
final class LegacyDeveloperPolicyRecovery {
    private static final File DIR = new File("/data/adb/speedbackup-developer-policy");
    private static String identity(int pid) { return InstallAutoRestoreGuard.processIdentity(pid); }
    private static String boot() throws IOException {
        return new String(Files.readAllBytes(Paths.get("/proc/sys/kernel/random/boot_id")), StandardCharsets.US_ASCII).trim();
    }
    private static File safe(File file) throws IOException {
        if (!file.getCanonicalFile().equals(file)) throw new IOException("symlink");
        return file;
    }
    private static void syncDirectory() throws Exception {
        java.io.FileDescriptor fd = android.system.Os.open(DIR.getPath(), android.system.OsConstants.O_RDONLY, 0);
        try { android.system.Os.fsync(fd); } finally { android.system.Os.close(fd); }
    }
    interface WorkAction { void run(String cp, File work) throws Exception; }
    private static final class Session implements AutoCloseable {
        final int user;
        final Object service;
        final File journal;
        final RandomAccessFile file;
        final FileLock lock;
        final String boot;
        Session(int user) throws Exception {
            this.user=user; boot=boot();
            service=LegacyDeveloperPolicyRestore.installer();
            safe(DIR);
            journal=safe(new File(DIR,"user-"+user+".journal"));
            File lf=safe(new File(DIR,"user-"+user+".lock"));
            file=new RandomAccessFile(lf,"rw");
            FileLock acquired=null;
            try {acquired=file.getChannel().tryLock();if(acquired==null)throw new IOException("busy");}
            catch(Exception e){file.close();throw e;}
            lock=acquired;
        }
        int read() throws Exception { return LegacyDeveloperPolicyRestore.read(service,user); }
        void write(int expected,int target) throws Exception {
            android.content.pm.ApplicationInfo provider=LegacyDeveloperPolicyRestore.provider(service,user);
            String nativePath=CgroupFreezeUtil.nativeHelperPath();
            if(nativePath==null)throw new IOException("native missing");
            String cp=System.getenv("CLASSPATH");
            if(cp==null||cp.isEmpty())throw new IOException("classpath missing");
            // Reuse uidexec's checked identity transition. No shell and no verifier data edits.
            withWorkspace(cp, provider.uid, (reader, work) ->
                    invokeWriter(provider, nativePath, reader, work, expected, target));
        }
        static void withWorkspace(String cp, int uid, WorkAction action) throws Exception {
            // The verifier cannot traverse /data/adb or our private deployment.
            // Leave the journal and lock there. Stage only a read-only DEX and
            // the verifier's empty private work directory for this invocation.
            File base=safe(new File("/data/local"));
            android.system.StructStat parent=android.system.Os.lstat(base.getPath());
            if(parent.st_uid!=0 || (parent.st_mode&0022)!=0 || (parent.st_mode&1)==0)throw new IOException("unsafe work parent");
            File container=new File(base,".sb-policy-"+UUID.randomUUID());
            android.system.Os.mkdir(container.getPath(),0700);
            File work=new File(container,"work");
            File dex=new File(container,"reader.dex");
            try {
                FileDescriptor source=android.system.Os.open(cp, android.system.OsConstants.O_RDONLY
                        | android.system.OsConstants.O_NONBLOCK | android.system.OsConstants.O_NOFOLLOW, 0);
                try {
                    android.system.StructStat st=android.system.Os.fstat(source);
                    if(st.st_uid!=0 || (st.st_mode&0022)!=0 || !android.system.OsConstants.S_ISREG(st.st_mode)
                            || st.st_size<=0 || st.st_size>64L*1024*1024)throw new IOException("unsafe classpath");
                    try(InputStream input=new FileInputStream(source)) {
                        if(Files.copy(input,dex.toPath())!=st.st_size)throw new IOException("classpath size");
                    }
                } finally { android.system.Os.close(source); }
                android.system.Os.chmod(dex.getPath(),0444);
                android.system.Os.mkdir(work.getPath(),0700);
                android.system.Os.chmod(container.getPath(),0711);
                android.system.Os.chown(work.getPath(),uid,uid);
                action.run(dex.getPath(),work);
            } finally {
                // Never recursively delete a verifier-controlled tree.
                new File(work,"tmp").delete();
                work.delete();
                dex.delete();
                if (!container.delete() && container.exists()) {
                    DiagnosticLog.write("developer_policy.log",
                            "POLICY_WORKSPACE_RETAINED path=" + container.getPath());
                }
            }
        }
        void invokeWriter(android.content.pm.ApplicationInfo provider,String nativePath,String cp,
                          File work,int expected,int target) throws Exception {
            FileDescriptor fd=android.system.Os.open(work.getPath(), android.system.OsConstants.O_RDONLY
                    | android.system.OsConstants.O_NONBLOCK | android.system.OsConstants.O_NOFOLLOW, 0);
            try {
                android.system.StructStat st=android.system.Os.fstat(fd);
                if(!android.system.OsConstants.S_ISDIR(st.st_mode) || (st.st_uid!=0&&st.st_uid!=provider.uid))throw new IOException("work owner");
                android.system.Os.fchmod(fd,0700);
                android.system.Os.fchown(fd,provider.uid,provider.uid);
            } finally { android.system.Os.close(fd); }
            File output=safe(new File(DIR,"user-"+user+".reply"));
            try(FileOutputStream out=new FileOutputStream(output)){android.system.Os.chmod(output.getPath(),0600);}
            Process child=CgroupFreezeUtil.startPinned(new ProcessBuilder(new File(new File(nativePath).getParentFile(),"speednative").getPath(),
                    "uidexec",Integer.toString(provider.uid),Integer.toString(provider.uid),work.getPath(),
                    "--classpath",cp,"--","/system/bin/app_process","/system/bin",
                    "com.xayah.dex.LegacyDeveloperPolicyRestore",Integer.toString(user),Integer.toString(expected),Integer.toString(target))
                    .redirectErrorStream(true).redirectOutput(output));
            try {
                if(!child.waitFor(3,TimeUnit.SECONDS)) { child.destroyForcibly(); child.waitFor(); throw new IOException("writer timeout"); }
                if(output.length()>2048)throw new IOException("writer receipt length");
                String receipt=new String(Files.readAllBytes(output.toPath()),StandardCharsets.UTF_8).trim();
                if(child.exitValue()!=0||!receipt.equals("POLICY_SET "+user+" "+target)||read()!=target)
                    throw new IOException("writer failed rc="+child.exitValue());
            } finally { if(child.isAlive())child.destroyForcibly(); Files.deleteIfExists(output.toPath()); }
        }
        void recover() throws Exception {
            if(!journal.exists())return;
            if(journal.length()>256)throw new IOException("journal length");
            String[] fields=new String(Files.readAllBytes(journal.toPath()),StandardCharsets.US_ASCII).trim().split(" ");
            if(fields.length!=4||!fields[0].matches("[1-3]")||!fields[1].matches("[0-9]+")
                    ||!fields[2].matches("[0-9]+")||!fields[3].matches("[a-f0-9-]{36}"))throw new IOException("journal");
            int previousOwner=Integer.parseInt(fields[1]);
            if(fields[3].equals(boot)&&fields[2].equals(identity(previousOwner)))throw new IOException("owner alive");
            int original=Integer.parseInt(fields[0]), current=read();
            // Respect an independent policy change; only undo our disabled value.
            if(current==0)write(0,original);
            Files.delete(journal.toPath()); syncDirectory();
        }
        public void close() throws Exception {try{lock.release();}finally{file.close();}}
    }
    static synchronized void recoverStale(int user) throws Exception {
        if(!new File(DIR,"user-"+user+".journal").exists())return;
        try(Session session=new Session(user)){session.recover();}
    }
}

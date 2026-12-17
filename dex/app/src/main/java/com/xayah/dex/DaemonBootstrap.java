package com.xayah.dex;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.system.Os;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared AF_UNIX daemon bootstrap for the small CLI daemons.
 *
 * Owns only socket lifecycle, owner/idle watching and accept-loop policy; each utility keeps its
 * own wire protocol and request handler.  This keeps AppState/Notification/HiddenApi daemon
 * behavior synchronized without merging their business logic.
 */
final class DaemonBootstrap {
    static final int UNIX_SOCKET_MODE = 0660;
    static final int UNIX_PATH_MAX_BYTES = 100;
    static final long MAX_DAEMON_BODY_BYTES = 64L * 1024L * 1024L;

    interface ClientHandler {
        void handle(LocalSocket client) throws Exception;
    }

    private DaemonBootstrap() {
    }

    static void requirePrivateSocketParent(File socket) throws Exception {
        File parent = socket.getAbsoluteFile().getParentFile();
        if (parent == null || !GuardLifecycle.hostIdentity(parent))
            throw new IOException("unsafe socket parent");
        android.system.StructStat st = Os.lstat(parent.getPath());
        if (!android.system.OsConstants.S_ISDIR(st.st_mode) || st.st_uid != android.os.Process.myUid()
                || (st.st_mode & 0777) != 0700)
            throw new IOException("socket parent must be daemon-owned mode 0700");
    }

    static int tokenSeed(int floor) {
        int safeFloor = Math.max(1, floor);
        long seed = (Math.abs(System.currentTimeMillis() % 100000L) * 1000L)
                + Math.abs(android.os.Process.myPid() % 1000);
        if (seed < safeFloor) seed += safeFloor;
        if (seed > Integer.MAX_VALUE - 10000L) {
            seed = safeFloor + Math.abs(android.os.Process.myPid() % 1000);
        }
        return (int) seed;
    }

    static String readUtf8Line(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(128);
        int bytes = 0;
        while (true) {
            int b = in.read();
            if (b < 0 || b == '\n') break;
            if (++bytes > 4096) throw new IOException("daemon header line too long");
            if (b != '\r') out.write(b);
        }
        return out.toString("UTF-8");
    }

    static byte[] readExactly(InputStream in, long length) throws IOException {
        if (length < 0L) throw new IOException("request body length negative: " + length);
        if (length > MAX_DAEMON_BODY_BYTES) {
            throw new IOException("request body too large: " + length + " > " + MAX_DAEMON_BODY_BYTES);
        }
        byte[] out = new byte[(int) length];
        int off = 0;
        while (off < out.length) {
            int n = in.read(out, off, out.length - off);
            if (n < 0) throw new IOException("unexpected EOF: expected=" + out.length + " actual=" + off);
            off += n;
        }
        return out;
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        long total = 0L;
        while ((n = in.read(buf)) >= 0) {
            total += n;
            if (total > MAX_DAEMON_BODY_BYTES) {
                throw new IOException("request body too large: " + total + " > " + MAX_DAEMON_BODY_BYTES);
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    static void runUnixDaemon(String componentName,
                              String socketPath,
                              long idleTimeoutMs,
                              int ownerPid,
                              String readyLine,
                              boolean concurrentClients,
                              ClientHandler handler) {
        runUnixDaemon(componentName,socketPath,idleTimeoutMs,ownerPid,readyLine,concurrentClients,handler,null);
    }
    static void runUnixDaemon(String componentName, String socketPath, long idleTimeoutMs,
                              int ownerPid, String readyLine, boolean concurrentClients,
                              ClientHandler handler, Runnable onReady) {
        if (handler == null) throw new IllegalArgumentException("handler is null");
        // Android Canary can stall before READY inside best-effort daemon hardening
        // (notably Runtime.exec/renice on the root app_process startup path).  Socket bind
        // and READY publication must be the first observable milestone; survival hardening is
        // still useful, but must never block readiness.
        if (idleTimeoutMs <= 0L) throw new IllegalArgumentException("idleTimeoutMs must be > 0");
        if (ownerPid > 1 && readProcStarttime(ownerPid) == null) {
            throw new IllegalArgumentException("ownerPid is not alive: " + ownerPid);
        }

        LocalSocket bindSocket = null;
        LocalServerSocket server = null;
        AtomicBoolean closed = new AtomicBoolean(false);
        AtomicLong lastActivity = new AtomicLong(System.currentTimeMillis());
        AtomicInteger activeRequests = new AtomicInteger(0);
        // This thread can only retire its own pre-bind process, never an active server.
        AtomicBoolean binding = new AtomicBoolean(true);
        Thread bindDeadline = new Thread(() -> {
            android.os.SystemClock.sleep(30000L);
            if (binding.compareAndSet(true, false)) {
                System.err.println("DAEMON_BIND_TIMEOUT component=" + componentName);
                android.os.Process.killProcess(android.os.Process.myPid());
            }
        }, "daemon-bind-deadline");
        bindDeadline.setDaemon(true);
        bindDeadline.start();
        File socketFile = null;
        android.system.StructStat boundIdentity = null;
        try {
            socketFile = validateSocketPath(socketPath);
            requirePrivateSocketParent(socketFile);
            removeRefusedSocket(socketFile);
            bindSocket = new LocalSocket(LocalSocket.SOCKET_STREAM);
            bindSocket.bind(new LocalSocketAddress(socketFile.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            boundIdentity = Os.lstat(socketFile.getPath());
            server = new LocalServerSocket(bindSocket.getFileDescriptor());
            Os.chmod(socketFile.getAbsolutePath(), UNIX_SOCKET_MODE);
            if (!binding.compareAndSet(true, false)) throw new IOException("bind timeout");

            final LocalSocket finalBind = bindSocket;
            final LocalServerSocket finalServer = server;
            final File finalSocketFile = socketFile;
            final android.system.StructStat socketIdentity = boundIdentity;
            final AtomicBoolean finalClosed = closed;
            Runnable closeResources = () -> closeDaemon(finalClosed, finalServer, finalBind, finalSocketFile, socketIdentity, false);
            Runtime.getRuntime().addShutdownHook(new Thread(closeResources));

            final Long ownerStart = ownerPid > 1 ? readProcStarttime(ownerPid) : null;
            final long timeoutMs = idleTimeoutMs;
            Thread watcher = new Thread(() -> {
                long missingSince=0;
                while (!finalClosed.get()) {
                    try { Thread.sleep(2000L); } catch (InterruptedException ignored) {}
                    boolean ownerGone = ownerPid > 1
                            && (ownerStart == null || !ownerStart.equals(readProcStarttime(ownerPid)));
                    boolean idle = ownerPid <= 1 && activeRequests.get() == 0
                            && System.currentTimeMillis() - lastActivity.get() > timeoutMs;
                    long now=android.os.SystemClock.elapsedRealtime();
                    if(activeRequests.get()!=0 || ownsSocket(finalSocketFile, socketIdentity)) missingSince=0;
                    else if(missingSince==0) missingSince=now;
                    if(missingSince!=0 && now-missingSince>=30000 && activeRequests.get()==0) {
                        DiagnosticLog.write("daemon_health.log","DAEMON_SOCKET_LOST component="+componentName+" idleMs="+(now-missingSince));
                        closeResources.run();
                        System.exit(1);
                    }
                    if (ownerGone || idle) {
                        closeDaemon(finalClosed, finalServer, finalBind, finalSocketFile, socketIdentity, ownerGone);
                        System.exit(0);
                    }
                }
            }, componentName.toLowerCase(java.util.Locale.ROOT) + "-daemon-watchdog");
            watcher.setDaemon(true);
            watcher.start();

            System.out.println(readyLine);
            System.out.flush();
            if ("SPEEDBACKUP_ROOT".equals(componentName)) {
                // SigningInfo unmarshalling can enter NativeCrypto before Platform.
                // UUID's SecureRandom enters them in the opposite order. Initialize
                // the provider on one thread before host-watch, prewarm or clients.
                long start = android.os.SystemClock.elapsedRealtime();
                java.security.MessageDigest.getInstance("SHA-256").digest();
                System.err.println("ROOT_CRYPTO_READY elapsedMs="
                        + (android.os.SystemClock.elapsedRealtime() - start));
            }
            if(onReady!=null){
                Thread readyTask=new Thread(()->{try{onReady.run();}catch(Throwable t){System.err.println("DAEMON_READY_TASK_FAILED "+t.getClass().getSimpleName());}},componentName+"-prewarm");
                readyTask.setDaemon(true);readyTask.start();
            }

            Thread hardening = new Thread(() -> {
                try { DaemonHardening.protectSelf(componentName); } catch (Throwable ignored) {}
            }, componentName.toLowerCase(java.util.Locale.ROOT) + "-daemon-hardening");
            hardening.setDaemon(true);
            try { hardening.start(); } catch (Throwable ignored) {}

            int acceptFailures=0;
            while (!closed.get()) {
                LocalSocket client;
                try {
                    client = server.accept();
                    acceptFailures=0;
                } catch (Throwable t) {
                    if(closed.get()) break;
                    if(++acceptFailures==1 || acceptFailures==6 || acceptFailures%60==0)
                        DiagnosticLog.write("daemon_health.log","DAEMON_ACCEPT_FAILED component="+componentName+" count="+acceptFailures+" active="+activeRequests.get()+" reason="+t.getClass().getSimpleName());
                    if(acceptFailures>5 && activeRequests.get()==0) throw t;
                    android.os.SystemClock.sleep(acceptFailures>5?1000L:200L);
                    continue;
                }
                lastActivity.set(System.currentTimeMillis());
                activeRequests.incrementAndGet();
                if (concurrentClients) {
                    final LocalSocket finalClient = client;
                    Thread worker = new Thread(() -> {
                        try {
                            handler.handle(finalClient);
                        } catch (Throwable t) {
                            System.err.println("[" + componentName.toLowerCase(java.util.Locale.ROOT)
                                    + "-daemon] " + t.getClass().getName() + ": " + sanitize(t.getMessage()));
                            try { finalClient.close(); } catch (Throwable ignored) {}
                        } finally {
                            activeRequests.decrementAndGet();
                            lastActivity.set(System.currentTimeMillis());
                        }
                    }, componentName.toLowerCase(java.util.Locale.ROOT) + "-daemon-client");
                    worker.setDaemon(true);
                    worker.start();
                } else {
                    try {
                        handler.handle(client);
                    } catch (Throwable t) {
                        System.err.println("[" + componentName.toLowerCase(java.util.Locale.ROOT)
                                + "-daemon] " + t.getClass().getName() + ": " + sanitize(t.getMessage()));
                        try { client.close(); } catch (Throwable ignored) {}
                    } finally {
                        activeRequests.decrementAndGet();
                        lastActivity.set(System.currentTimeMillis());
                    }
                }
            }
        } catch (Throwable t) {
            System.err.println(componentName + "_DAEMON_FAILED reason=" + t.getClass().getSimpleName()
                    + " message=" + sanitize(t.getMessage()));
            if (server != null) try { server.close(); } catch (Throwable ignored) {}
            if (bindSocket != null) try { bindSocket.close(); } catch (Throwable ignored) {}
            deleteOwnedSocket(socketFile, boundIdentity);
            System.exit(1);
        } finally {
            closed.set(true);
        }
    }

    private static void removeRefusedSocket(File file) throws Exception {
        android.system.StructStat original;
        try { original = Os.lstat(file.getPath()); }
        catch (android.system.ErrnoException e) {
            if (e.errno == android.system.OsConstants.ENOENT) return;
            throw e;
        }
        if (!android.system.OsConstants.S_ISSOCK(original.st_mode)) throw new IOException("not a socket");
        java.io.FileDescriptor fd = Os.socket(android.system.OsConstants.AF_UNIX,
                android.system.OsConstants.SOCK_STREAM | android.system.OsConstants.O_NONBLOCK, 0);
        try {
            Object address = Class.forName("android.system.UnixSocketAddress")
                    .getMethod("createFileSystem", String.class).invoke(null, file.getPath());
            try {
                Os.class.getMethod("connect", java.io.FileDescriptor.class, java.net.SocketAddress.class)
                        .invoke(null, fd, address);
                throw new IOException("daemon already listening");
            } catch (java.lang.reflect.InvocationTargetException failure) {
                Throwable cause = failure.getCause();
                if (!(cause instanceof android.system.ErrnoException)) throw failure;
                android.system.ErrnoException error = (android.system.ErrnoException) cause;
                if (error.errno == android.system.OsConstants.EAGAIN)
                    throw new IOException("daemon already listening (backlog full)", error);
                if (error.errno != android.system.OsConstants.ECONNREFUSED)
                    throw new IOException("daemon probe errno=" + error.errno, error);
                deleteOwnedSocket(file, original);
            }
        } finally { Os.close(fd); }
    }

    private static File validateSocketPath(String socketPath) {
        if (socketPath == null || socketPath.trim().isEmpty()) {
            throw new IllegalArgumentException("socketPath is empty");
        }
        if (socketPath.indexOf('\n') >= 0 || socketPath.indexOf('\r') >= 0 || socketPath.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("socketPath contains invalid chars");
        }
        File socketFile = new File(socketPath);
        if (!socketFile.isAbsolute()) throw new IllegalArgumentException("socketPath must be absolute");
        String canonical = socketFile.getAbsolutePath();
        if (canonical.getBytes(StandardCharsets.UTF_8).length > UNIX_PATH_MAX_BYTES) {
            throw new IllegalArgumentException("socketPath too long");
        }
        return socketFile;
    }

    private static void closeDaemon(AtomicBoolean closed, LocalServerSocket server, LocalSocket bindSocket, File socketFile, android.system.StructStat identity, boolean ownerGone) {
        if (!closed.compareAndSet(false, true)) return;
        if (ownerGone) {
        try { ProcessObserverUtil.stopOwnedSessions(); } catch (Throwable ignored) {}
        try { UidNetworkBlockUtil.stopOwnedSessions(); } catch (Throwable ignored) {}
        try { CgroupFreezeUtil.stopOwnedSessions(); } catch (Throwable ignored) {}
        }
        try { SsaidUtil.stopWatches(); SsaidUtil.shutdownStateCache("daemon-close"); } catch (Throwable ignored) {}
        try { server.close(); } catch (Throwable ignored) {}
        try { bindSocket.close(); } catch (Throwable ignored) {}
        deleteOwnedSocket(socketFile, identity);
    }

    private static boolean ownsSocket(File path, android.system.StructStat identity) {
        try {
            android.system.StructStat current=Os.lstat(path.getPath());
            return identity!=null && android.system.OsConstants.S_ISSOCK(current.st_mode)
                    && current.st_dev==identity.st_dev && current.st_ino==identity.st_ino;
        } catch(android.system.ErrnoException error) {
            // Transient I/O or access errors do not prove that this listener was replaced.
            return error.errno!=android.system.OsConstants.ENOENT;
        }
    }

    private static void deleteOwnedSocket(File path, android.system.StructStat identity) {
        if (path == null || identity == null) return;
        try {
            android.system.StructStat current = Os.lstat(path.getPath());
            if (current.st_dev == identity.st_dev && current.st_ino == identity.st_ino
                    && android.system.OsConstants.S_ISSOCK(current.st_mode)) path.delete();
        } catch (android.system.ErrnoException ignored) {}
    }

    static final class RequestHeader {
        final String command;
        final int protocol;
        final long bodyLength;
        RequestHeader(String command,int protocol,long bodyLength){this.command=command;this.protocol=protocol;this.bodyLength=bodyLength;}
        boolean valid(int expected){return protocol==expected && bodyLength>=-1L;}
        byte[] readBody(InputStream in)throws IOException{return bodyLength==-1L?readAll(in):readExactly(in,bodyLength);}
    }
    static RequestHeader readRequestHeader(InputStream in)throws IOException {
        String command=readUtf8Line(in),version=readUtf8Line(in),length=readUtf8Line(in);
        int protocol=-1;long bodyLength=-2L;
        try{int parsed=Integer.parseInt(version.trim());if(parsed>0)protocol=parsed;}catch(NumberFormatException ignored){}
        try{bodyLength=Long.parseLong(length.trim());}catch(NumberFormatException ignored){}
        return new RequestHeader(command,protocol,bodyLength);
    }
    static void writeResult(java.io.OutputStream out,int rc,String name,String body)throws IOException {
        byte[] payload=(body==null?"":body).getBytes(StandardCharsets.UTF_8);
        out.write(("RESULT "+rc+" "+name+"\n").getBytes(StandardCharsets.UTF_8));
        out.write((payload.length+"\n").getBytes(StandardCharsets.UTF_8));
        // A zero-length frame is complete after its header. Android LocalSocket can
        // report EPIPE for even a zero-byte write once the receiver closes normally.
        if(payload.length>0)out.write(payload);
        out.flush();
    }

    static Long readProcStarttime(int pid) {
        try {
            File f = new File("/proc/" + pid + "/stat");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (FileInputStream input = new FileInputStream(f)) {
                byte[] buf = new byte[512];
                int n;
                while ((n = input.read(buf)) >= 0) out.write(buf, 0, n);
            }
            String text = out.toString("UTF-8");
            String[] parts = ProcStat.fields(text);
            // A zombie retains its birth tick until reaped but cannot serve requests.
            if (parts.length > 19 && !"Z".equals(parts[0]) && !"X".equals(parts[0]))
                return Long.parseLong(parts[19]);
        } catch (Throwable ignored) {}
        return null;
    }

    private static String sanitize(String raw) {
        if (raw == null) return "";
        String value = raw.replace('\n', ' ').replace('\r', ' ').replace('\0', ' ');
        return value.length() > 180 ? value.substring(0, 180) : value;
    }
}

// The kernel encloses comm in parentheses; the name itself may contain ')'.
final class ProcStat {
    private static final java.util.regex.Pattern WHITESPACE = java.util.regex.Pattern.compile("\\s+");
    private ProcStat() {}
    static String[] fields(String stat) {
        int end = stat.lastIndexOf(") ");
        if (end < 0) throw new IllegalArgumentException("Invalid proc stat");
        return WHITESPACE.split(stat.substring(end + 2).trim());
    }
}

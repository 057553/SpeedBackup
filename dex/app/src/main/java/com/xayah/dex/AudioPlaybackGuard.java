package com.xayah.dex;

import android.content.ComponentName;
import android.content.Context;
import android.media.AudioManager;
import android.media.AudioPlaybackConfiguration;
import android.media.session.MediaController;
import android.media.session.MediaSessionManager;
import android.media.session.PlaybackState;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.system.Os;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Daemon playback callbacks. Hot decisions read a snapshot, never run shell/JVM. */
final class AudioPlaybackGuard {
    enum State { PLAYING, IDLE, UNKNOWN }
    private static final Map<Integer,Watch> watches=new HashMap<>();
    private static final java.util.regex.Pattern PACKAGE=java.util.regex.Pattern.compile("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+");
    private static String error(Throwable e) {
        while(e.getCause()!=null && e.getCause()!=e) e=e.getCause();
        return e.getClass().getSimpleName()+":"+String.valueOf(e.getMessage()).replaceAll("[\\r\\n\\t ]","_");
    }
    private static final class Snapshot {
        final boolean ready; final Set<String> playing;
        Snapshot(boolean ready,Set<String> playing) { this.ready=ready; this.playing=new HashSet<>(playing); }
    }
    private static synchronized Watch watch(int user) throws Exception {
        if(user<0) throw new IllegalArgumentException("user");
        Watch w=watches.get(user);
        if(w==null) { w=new Watch(user); watches.put(user,w); w.start(); }
        return w;
    }
    // Only the spelling of an immutable package name can be reused.
    // Never cache the user, playback state or permission to freeze.
    private static volatile String lastValidPackage;

    static State state(int user,String pkg) {
        if (pkg == null) return State.UNKNOWN;
        if (!pkg.equals(lastValidPackage)) {
            if (!PACKAGE.matcher(pkg).matches()) return State.UNKNOWN;
            lastValidPackage = pkg;
        }
        try { Snapshot s=watch(user).snapshot; return !s.ready?State.UNKNOWN:s.playing.contains(pkg)?State.PLAYING:State.IDLE; }
        catch(Throwable e) { return State.UNKNOWN; }
    }
    static boolean blocks(int user,String pkg) { return state(user,pkg)!=State.IDLE; }
    static String status(int user,String pkg) { return "AUDIO_PLAYBACK "+state(user,pkg).name().toLowerCase(Locale.ROOT)+"\n"; }
    static String start(int user,String path) {
        try {
            File f=new File(path).getAbsoluteFile(),parent=f.getParentFile();
            if(parent==null || !parent.isDirectory() || !GuardLifecycle.hostIdentity(f)) throw new IllegalArgumentException("path");
            android.system.StructStat st=Os.stat(parent.getPath());
            if(st.st_uid!=0 || (st.st_mode & 0022)!=0) throw new IllegalArgumentException("private directory required");
            Watch w=watch(user);
            synchronized(w) { w.file=f; w.lastWritten=""; w.publish(); }
            return "AUDIO_PLAYBACK_WATCH "+(w.snapshot.ready?"ready":"unknown")+" audio="+w.audioOk+" media="+w.mediaOk+" audioError="+w.audioError+" mediaError="+w.mediaError+"\n";
        } catch(Throwable e) { return "AUDIO_PLAYBACK_WATCH unknown reason="+error(e)+"\n"; }
    }
    private static final class Watch {
        final int user; final Context context; final AudioManager audio; final MediaSessionManager media;
        final HandlerThread thread=new HandlerThread("speedbackup-audio"); final Handler handler;
        final Map<MediaController,MediaController.Callback> controllers=new HashMap<>();
        final Map<MediaController,Boolean> sessionPlaying=new HashMap<>();
        Set<String> audioPlaying=new HashSet<>(); boolean audioOk,mediaOk;
        String audioError="-",mediaError="-";
        volatile Snapshot snapshot=new Snapshot(false,new HashSet<>());
        File file; String lastWritten="";
        IBinder audioBinder,mediaBinder;
        final Runnable retryPublish=this::publish;
        final Runnable reconnect=this::start;
        final IBinder.DeathRecipient audioDeath=()->{synchronized(Watch.this){audioOk=false;publish();scheduleReconnect();}};
        final IBinder.DeathRecipient mediaDeath=()->{synchronized(Watch.this){mediaOk=false;publish();scheduleReconnect();}};
        void scheduleReconnect() { handler.removeCallbacks(reconnect);handler.postDelayed(reconnect,5000); }
        final AudioManager.AudioPlaybackCallback audioListener=new AudioManager.AudioPlaybackCallback() {
            @Override public void onPlaybackConfigChanged(List<AudioPlaybackConfiguration> configs) { updateAudio(configs); }
        };
        final MediaSessionManager.OnActiveSessionsChangedListener mediaListener=this::updateSessions;
        Watch(int user) throws Exception {
            this.user=user; context=HiddenApiHelper.getContext();
            // app_process does not run Zygote's media framework initialization.
            // This initializes only the service accessor in our own process.
            try {
                Class<?> init=Class.forName("android.media.MediaFrameworkPlatformInitializer");
                if(init.getMethod("getMediaServiceManager").invoke(null)==null) {
                    Class<?> manager=Class.forName("android.media.MediaServiceManager");
                    init.getMethod("setMediaServiceManager",manager).invoke(null,manager.getDeclaredConstructor().newInstance());
                }
            } catch(ClassNotFoundException ignored) { /* pre-mainline framework */ }
            audio=(AudioManager)context.getSystemService(Context.AUDIO_SERVICE);
            media=(MediaSessionManager)context.getSystemService(Context.MEDIA_SESSION_SERVICE);
            thread.start(); handler=new Handler(thread.getLooper());
        }
        synchronized void start() {
            handler.removeCallbacks(reconnect);
            if(audioBinder!=null) { try{audioBinder.unlinkToDeath(audioDeath,0);}catch(Throwable ignored){} audioBinder=null; }
            if(mediaBinder!=null) { try{mediaBinder.unlinkToDeath(mediaDeath,0);}catch(Throwable ignored){} mediaBinder=null; }
            // Register before reading initial state; callbacks serialize on this monitor.
            try {
                try { audio.unregisterAudioPlaybackCallback(audioListener); } catch(Throwable ignored) { }
                audio.registerAudioPlaybackCallback(audioListener,handler);
                updateAudio(audio.getActivePlaybackConfigurations());
                audioBinder=binder("audio");audioBinder.linkToDeath(audioDeath,0);
            } catch(Throwable e) { audioOk=false; audioError=error(e); }
            try {
                try { media.removeOnActiveSessionsChangedListener(mediaListener); } catch(Throwable ignored) { }
                try {
                    MediaSessionManager.class.getMethod("addOnActiveSessionsChangedListener",MediaSessionManager.OnActiveSessionsChangedListener.class,ComponentName.class,int.class,Handler.class)
                            .invoke(media,mediaListener,null,user,handler);
                } catch(NoSuchMethodException newerFramework) {
                    Object handle=android.os.UserHandle.class.getMethod("of",int.class).invoke(null,user);
                    java.util.concurrent.Executor executor=task -> handler.post(task);
                    MediaSessionManager.class.getMethod("addOnActiveSessionsChangedListener",ComponentName.class,android.os.UserHandle.class,java.util.concurrent.Executor.class,MediaSessionManager.OnActiveSessionsChangedListener.class)
                            .invoke(media,null,handle,executor,mediaListener);
                }
                Object result;
                try {
                    result=MediaSessionManager.class.getMethod("getActiveSessionsForUser",ComponentName.class,int.class).invoke(media,null,user);
                } catch(NoSuchMethodException newerFramework) {
                    Object handle=android.os.UserHandle.class.getMethod("of",int.class).invoke(null,user);
                    result=MediaSessionManager.class.getMethod("getActiveSessionsForUser",ComponentName.class,android.os.UserHandle.class).invoke(media,null,handle);
                }
                List<MediaController> list=new ArrayList<>();
                for(Object controller:(List<?>)result) list.add((MediaController)controller);
                updateSessions(list);
                mediaBinder=binder("media_session");mediaBinder.linkToDeath(mediaDeath,0);
            } catch(Throwable e) { mediaOk=false; mediaError=error(e); }
            publish();
            if(!audioOk || !mediaOk)scheduleReconnect();
        }
        IBinder binder(String name) throws Exception {
            return (IBinder)Class.forName("android.os.ServiceManager").getMethod("getService",String.class).invoke(null,name);
        }
        private Map<Integer, Set<String>> fallbackPackages;
        private long fallbackAt;
        private Set<String> fallbackFor(int uid) throws Exception {
            long now=android.os.SystemClock.elapsedRealtime();
            if(fallbackPackages==null || now-fallbackAt>=2000) {
                List<android.content.pm.PackageInfo> installed=AppInventoryUtil.installedPackages(context.getPackageManager(),user,0);
                if(installed==null) throw new IllegalStateException("uid inventory unavailable");
                Map<Integer,Set<String>> owners=new HashMap<>();
                for(android.content.pm.PackageInfo info:installed) {
                    if(info==null || info.applicationInfo==null || info.packageName==null)
                        throw new IllegalStateException("partial uid inventory");
                    owners.computeIfAbsent(info.applicationInfo.uid, ignored->new HashSet<>()).add(info.packageName);
                }
                fallbackPackages=owners;
                fallbackAt=now;
            }
            return fallbackPackages.get(uid);
        }
        synchronized void updateAudio(List<AudioPlaybackConfiguration> configs) {
            try {
                Method uidMethod=AudioPlaybackConfiguration.class.getDeclaredMethod("getClientUid");
                Method stateMethod=AudioPlaybackConfiguration.class.getDeclaredMethod("getPlayerState");
                uidMethod.setAccessible(true); stateMethod.setAccessible(true);
                Set<Integer> started=new HashSet<>();
                for(AudioPlaybackConfiguration config:configs) {
                    if (((Integer)stateMethod.invoke(config)) == 2) started.add((Integer)uidMethod.invoke(config));
                }
                updateActiveUids(started);
            } catch(Throwable e) { audioOk=false; audioError=error(e); }
            publish();
        }
        private void updateActiveUids(Set<Integer> started) throws Exception {
            Set<String> next=new HashSet<>();
            boolean anonymous=false;
            int unresolved=0;
            for(int uid:started) {
                if(uid<0) { anonymous=true; continue; }
                if(uid/100000!=user || uid%100000<10000) continue;
                String[] packages=context.getPackageManager().getPackagesForUid(uid);
                if(packages!=null && packages.length!=0) Collections.addAll(next,packages);
                else {
                    Set<String> owners=fallbackFor(uid);
                    if(owners==null) unresolved++;
                    else next.addAll(owners);
                }
            }
            // Anonymous playback has no owner to target. Preserve previously
            // known players and continue merging MediaSession owners in publish().
            if(anonymous || unresolved>0) next.addAll(audioPlaying);
            audioPlaying=next; audioOk=true;
            audioError=anonymous || unresolved>0 ? "anonymous="+anonymous+",unresolved="+unresolved : "-";
        }
        synchronized void updateSessions(List<MediaController> list) {
            for(Map.Entry<MediaController,MediaController.Callback> e:controllers.entrySet()) {
                try { e.getKey().unregisterCallback(e.getValue()); } catch(Throwable ignored) { }
            }
            controllers.clear(); sessionPlaying.clear();
            try {
                if(list==null) throw new IllegalStateException("sessions unavailable");
                for(MediaController c:list) {
                    MediaController.Callback cb=new MediaController.Callback() {
                        @Override public void onPlaybackStateChanged(PlaybackState state) {
                            synchronized(Watch.this) {
                                if(!controllers.containsKey(c)) return;
                                sessionPlaying.put(c,playing(state)); publish();
                            }
                        }
                        @Override public void onSessionDestroyed() {
                            synchronized(Watch.this) { controllers.remove(c); sessionPlaying.remove(c); publish(); }
                        }
                    };
                    controllers.put(c,cb); c.registerCallback(cb,handler);
                    sessionPlaying.put(c,playing(c.getPlaybackState()));
                }
                mediaOk=true; mediaError="-";
            } catch(Throwable e) { mediaOk=false; mediaError=error(e); }
            publish();
        }
        boolean playing(PlaybackState s) { return s!=null && s.getState()==PlaybackState.STATE_PLAYING; }
        synchronized void publish() {
            Set<String> playing=new HashSet<>(audioPlaying);
            for(Map.Entry<MediaController,Boolean> e:sessionPlaying.entrySet()) if(e.getValue()) playing.add(e.getKey().getPackageName());
            snapshot=new Snapshot(audioOk && mediaOk,playing);
            if(file==null || !file.getParentFile().isDirectory()) return;
            List<String> sorted=new ArrayList<>(playing); Collections.sort(sorted);
            StringBuilder b=new StringBuilder("AUDIO_PLAYBACK_V1 ").append(android.os.Process.myPid()).append(' ').append(user).append(' ').append(snapshot.ready?"ready":"unknown").append('\n');
            for(String pkg:sorted) b.append(pkg).append('\n');
            String text=b.toString(); if(text.equals(lastWritten)) return;
            File tmp=null;
            try {
                tmp=java.nio.file.Files.createTempFile(file.getParentFile().toPath(),".audio-",".tmp",
                    java.nio.file.attribute.PosixFilePermissions.asFileAttribute(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))).toFile();
                try(FileOutputStream stream=new FileOutputStream(tmp)) { stream.write(text.getBytes(StandardCharsets.UTF_8)); }
                Os.rename(tmp.getPath(),file.getPath()); lastWritten=text;
                handler.removeCallbacks(retryPublish);
            } catch(Throwable e) {
                snapshot=new Snapshot(false,playing); lastWritten=""; file.delete();
                if(tmp!=null)tmp.delete();
                handler.removeCallbacks(retryPublish);handler.postDelayed(retryPublish,2000);
            }
        }
    }
}

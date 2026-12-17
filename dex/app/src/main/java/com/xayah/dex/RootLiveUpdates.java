package com.xayah.dex;

import android.app.*;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** One root publisher per operation. Private stdin is owned by Rust, never the UI. */
public final class RootLiveUpdates {
    private static final String PKG="io.github.yawasau.speedbackup.webview";
    private static final Uri URI=Uri.parse("content://"+PKG+".notifications");
    private static final int ID=1062;
    private final String tag="live-"+java.util.UUID.randomUUID();
    private final Context resolver, host;
    private final NotificationManager manager;
    private final Icon small;
    private PendingIntent tap;
    private boolean promoted, simplified, viaHost, posted;
    private Icon itemIcon;
    private String item="";
    private long iconRevision=-1;

    private RootLiveUpdates(int user) throws Exception {
        Context root=HiddenApiHelper.getContext();
        resolver=new FakeContext(root,true,user,true);
        Context target=NotificationUtil.notificationUser(root,user);
        host=target.createPackageContext(PKG,0);
        manager=target.getSystemService(NotificationManager.class);
        small=Icon.createWithBitmap(SpeedBackupIcons.notificationBitmap(96));
        viaHost=Build.VERSION.SDK_INT<29;
    }
    private Bundle call(String method,Notification notification) {
        Bundle b=new Bundle();
        if(notification!=null)b.putParcelable("notification",notification);
        Bundle reply=resolver.getContentResolver().call(URI,method,tag,b);
        if(reply==null)throw new IllegalStateException("no guardian");
        return reply;
    }
    private boolean open() {
        Bundle options=call("live-open",null);
        if(!options.getBoolean("enabled"))return false;
        tap=options.getParcelable("tap");
        if(tap==null||tap.getCreatorUid()!=host.getApplicationInfo().uid)throw new SecurityException("bad tap");
        promoted=Build.VERSION.SDK_INT>=36&&options.getBoolean("promoted");
        simplified=options.getBoolean("simplified");
        return true;
    }
    private static String text(JSONObject data,String field) {
        String s=data.optString(field,"").replace('\n',' ').replace('\r',' ').trim();
        return s.length()<=96?s:s.substring(0,96);
    }
    private void icon(JSONObject data) {
        String pkg=data.optString("pkg");
        long revision=data.optLong("iconRevision",0);
        String next=data.optInt("iconUser",-1)+":"+pkg;
        if(next.equals(item)&&revision==iconRevision)return;
        item=next;iconRevision=revision;itemIcon=null;
        try {
            String image=data.optString("icon");
            if(!image.isEmpty()&&image.length()<=262144) {
                byte[] bytes=Base64.decode(image,Base64.DEFAULT);
                BitmapFactory.Options opts=new BitmapFactory.Options();
                opts.inJustDecodeBounds=true;
                BitmapFactory.decodeByteArray(bytes,0,bytes.length,opts);
                if(opts.outWidth>0&&opts.outWidth<=512&&opts.outHeight>0&&opts.outHeight<=512){
                    Bitmap bmp=BitmapFactory.decodeByteArray(bytes,0,bytes.length);
                    if(bmp!=null)itemIcon=Icon.createWithBitmap(bmp);
                }
            }
            if(itemIcon==null&&!pkg.isEmpty()){
                int id=host.getPackageManager().getApplicationInfo(pkg,0).icon;
                if(id!=0)itemIcon=Icon.createWithResource(pkg,id);
            }
        } catch(Exception ignored){itemIcon=null;}
    }
    private Notification build(JSONObject frame) throws Exception {
        JSONObject d=frame.getJSONObject("data");
        int pct=Math.min(99,Math.max(0,d.optInt("pct",0)));
        boolean restore=frame.optString("mode").equals("restore");
        boolean stopping=frame.optBoolean("stopping");
        int accent=stopping?0xff64748b:(restore?0xff10b981:0xff277af7);
        String title=restore?(simplified?"恢复":"還原"):(simplified?"备份":"備份");
        if(stopping)title="正在停止";
        String app=text(d,"app"),count=text(d,"count"),speed=text(d,"speed");
        if(!app.isEmpty())title+=" · "+app;
        String body=(simplified?"正在处理":"正在處理");
        if(!count.isEmpty())body+=" "+count;
        if(!speed.isEmpty())body+=" · "+speed;
        int eta=d.optInt("etaSec",0);
        if(eta>0)body+=String.format(Locale.ROOT," · %02d:%02d",eta/60,eta%60);
        icon(d);
        Notification.Builder b=new Notification.Builder(host,"task-live-updates-v1")
            .setContentIntent(tap).setSmallIcon(small).setColor(accent)
            .setContentTitle(title).setContentText(body).setOngoing(true)
            .setOnlyAlertOnce(true).setCategory(Notification.CATEGORY_PROGRESS);
        if(itemIcon!=null)b.setLargeIcon(itemIcon);
        if(promoted) {
            try { return Modern.build(b,pct,accent); }
            catch(LinkageError|RuntimeException unsupported){promoted=false;}
        }
        return b.setProgress(100,pct,pct==0).build();
    }
    private static final class Modern {
        private static final Icon TRACKER=lightning();
        private static Icon lightning(){
            final float size=48;
            Bitmap image=Bitmap.createBitmap(48,48,Bitmap.Config.ARGB_8888);
            android.graphics.Canvas c=new android.graphics.Canvas(image);
            android.graphics.Paint paint=new android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG);
            paint.setColor(0xffc6f432);
            c.drawCircle(size/2,size/2,size*.46f,paint);
            paint.setColor(0xff0b111c);
            android.graphics.Path bolt=new android.graphics.Path();
            bolt.moveTo(size*.56f,size*.18f);
            bolt.lineTo(size*.29f,size*.54f);
            bolt.lineTo(size*.48f,size*.54f);
            bolt.lineTo(size*.41f,size*.83f);
            bolt.lineTo(size*.71f,size*.45f);
            bolt.lineTo(size*.52f,size*.45f);
            bolt.close();
            c.drawPath(bolt,paint);
            return Icon.createWithBitmap(image);
        }
        static Notification build(Notification.Builder b,int pct,int accent) {
            Notification.ProgressStyle style=new Notification.ProgressStyle().setStyledByProgress(true).setProgressTrackerIcon(TRACKER)
                    .addProgressSegment(new Notification.ProgressStyle.Segment(100).setColor(accent));
            if(pct==0)style.setProgressIndeterminate(true);else style.setProgress(pct);
            b.setShortCriticalText(pct+"%");
            b.getExtras().putBoolean("android.requestPromotedOngoing",true);
            return b.setStyle(style).build();
        }
    }
    private void send(Notification n) {
        if(!viaHost) {
            try { manager.notifyAsPackage(PKG,tag,ID,n);posted=true;return; }
            catch(RuntimeException|LinkageError e){viaHost=true;System.err.println("LIVE_UPDATE host fallback "+e.getClass().getSimpleName());}
        }
        call("live-post",n);
        posted=true;
    }
    private void close() {
        if(!posted)return;
        try {
            if(!viaHost){manager.cancelAsPackage(PKG,tag,ID);return;}
        }catch(RuntimeException|LinkageError ignored){}
        call("live-cancel",null);
    }
    public static void main(String[] args) throws Exception {
        if(android.os.Process.myUid()!=0||args.length!=1)throw new SecurityException();
        RootLiveUpdates live=new RootLiveUpdates(Integer.parseInt(args[0]));
        try(BufferedReader input=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
            boolean initialized=false,enabled=false;
            String line;
            while((line=input.readLine())!=null){
                if(!initialized) {
                    try {
                        enabled=live.open();
                        initialized=true;
                        System.err.println("LIVE_UPDATE ready enabled="+enabled+" promoted="+live.promoted+" tag="+live.tag);
                    } catch(RuntimeException|LinkageError e) {
                        System.err.println("LIVE_UPDATE initialization "+e.getClass().getSimpleName());
                        continue;
                    }
                }
                if(!enabled)continue;
                try {live.send(live.build(new JSONObject(line)));}
                catch(Exception|LinkageError e){System.err.println("LIVE_UPDATE frame "+e.getClass().getSimpleName());}
            }
        } finally { live.close(); }
    }
}

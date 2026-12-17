package io.github.yawasau.speedbackup.webview;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import java.util.ArrayList;

/** Constructs notifications with the registered host identity on ROMs that require it. */
public final class WorkNotificationProvider extends ContentProvider {
    private Icon smallIcon;
    private String lastProgressState;

    private synchronized void logProgress(int id, String tag, String state) {
        if (id != 2020 || !"speedbackup_main".equals(tag) || state.equals(lastProgressState)) return;
        lastProgressState = state;
        android.util.Log.i("SpeedBackupNative", "WORK_NOTIFICATION id=2020 " + state);
    }
    @Override public boolean onCreate() { return true; }

    private static final String SSAID_TAG = "speedbackup_ssaid_guard";
    private static final int SSAID_ID = 2031;

    private Bundle ssaidGuard(Bundle data) {
        Context app = getContext();
        NotificationManager manager = app.getSystemService(NotificationManager.class);
        int count = data.getInt("count");
        Bundle reply = new Bundle();
        if (count <= 0 || !manager.areNotificationsEnabled()) {
            manager.cancel(SSAID_TAG, SSAID_ID);
            reply.putString("status", count <= 0 ? "cancelled" : "blocked");
            return reply;
        }
        String language = app.getSharedPreferences(WorkGuardService.PREFS, Context.MODE_MULTI_PROCESS)
                .getString("uiLanguage", "zh-Hans");
        NativeCatalog catalog = NativeCatalog.Companion.get(app);
        NotificationChannel channel = new NotificationChannel(SSAID_TAG,
                catalog.text("SSAID 守護", language), NotificationManager.IMPORTANCE_LOW);
        channel.setSound(null, null);
        channel.enableVibration(false);
        channel.setShowBadge(false);
        manager.createNotificationChannel(channel);
        if (manager.getNotificationChannel(SSAID_TAG).getImportance() == NotificationManager.IMPORTANCE_NONE) {
            reply.putString("status", "blocked");
            return reply;
        }
        int repaired = data.getInt("repaired");
        boolean failed = data.getBoolean("unconfirmed");
        String title = failed ? "SSAID 自動修正未完成"
                : repaired > 0 ? "SSAID 自動修正成功" : "SSAID 守護中";
        String watching = "守護 " + count + " 個應用，直到手機重啟";
        String body = failed ? "多次重試後仍無法確認，請查看診斷日誌"
                : repaired > 0 ? "已修正 " + repaired + " 個應用，繼續守護 " + count + " 個應用" : watching;
        String details = catalog.text(body + (failed ? "\n" + watching : ""), language);
        ArrayList<String> names = data.getStringArrayList("failures");
        if (failed && names != null && !names.isEmpty())
            details += "\n" + android.text.TextUtils.join("\n", names);
        if (smallIcon == null) smallIcon = Icon.createWithBitmap(com.xayah.dex.SpeedBackupIcons.notificationBitmap(96));
        Notification notification = new Notification.Builder(app, SSAID_TAG)
                .setSmallIcon(smallIcon).setColor(0xff2f6fed)
                .setContentTitle(catalog.text(title, language)).setContentText(catalog.text(body, language))
                .setStyle(new Notification.BigTextStyle().bigText(details))
                .setOngoing(true).setOnlyAlertOnce(true).setShowWhen(false)
                .setVisibility(Notification.VISIBILITY_PRIVATE).build();
        manager.notify(SSAID_TAG, SSAID_ID, notification);
        reply.putString("status", failed ? "unconfirmed" : repaired > 0 ? "repaired" : "watching");
        return reply;
    }

    @Override public Bundle call(String method, String arg, Bundle data) {
        if (Binder.getCallingUid() != 0) throw new SecurityException("root worker required");
        if ("ssaid-guard".equals(method) && data != null) {
            long token = Binder.clearCallingIdentity();
            try { return ssaidGuard(data); }
            finally { Binder.restoreCallingIdentity(token); }
        }
        if (method.startsWith("live-")) {
            if (arg == null || !arg.matches("live-[a-f0-9-]{36}")) throw new IllegalArgumentException("tag");
            long identity = Binder.clearCallingIdentity();
            try {
                Context app = getContext();
                NotificationManager nm = app.getSystemService(NotificationManager.class);
                String channel = "task-live-updates-v1";
                int id = LiveUpdateNotifier.NOTIFICATION_ID;
                Bundle reply = new Bundle();
                switch (method) {
                    case "live-open":
                        // Main UI commits preferences; reload for each new operation in :guardian.
                        boolean enabled = app.getSharedPreferences("native_live_updates_v1",
                                Context.MODE_MULTI_PROCESS).getBoolean("enabled", true);
                        if (!enabled || !nm.areNotificationsEnabled()) return reply;
                        String uiLanguage = app.getSharedPreferences(WorkGuardService.PREFS,
                                Context.MODE_MULTI_PROCESS).getString("uiLanguage", "zh-Hans");
                        boolean simplified = "zh-Hans".equals(uiLanguage);
                        if (nm.getNotificationChannel(channel) == null) {
                            NotificationChannel ch = new NotificationChannel(channel,
                                    simplified ? "任务实时进度 (Live Updates)" : "任務即時進度 (Live Updates)",
                                    NotificationManager.IMPORTANCE_DEFAULT);
                            ch.setSound(null,null);
                            ch.enableVibration(false);
                            ch.setShowBadge(false);
                            nm.createNotificationChannel(ch);
                        }
                        if(nm.getNotificationChannel(channel).getImportance()==NotificationManager.IMPORTANCE_NONE)return reply;
                        reply.putBoolean("enabled",true);
                        reply.putBoolean("simplified",simplified);
                        reply.putBoolean("promoted", LiveUpdateNotifier.INSTANCE.canPostPromoted(app));
                        reply.putParcelable("tap",WorkGuardService.launcherWorkTap(app,id));
                        break;
                    case "live-post":
                        Notification n=data.getParcelable("notification");
                        if(n==null||!channel.equals(n.getChannelId()))throw new IllegalArgumentException("channel");
                        nm.notify(arg,id,n);
                        break;
                    case "live-cancel": nm.cancel(arg,id);break;
                    default: throw new IllegalArgumentException("method");
                }
                return reply;
            } finally { Binder.restoreCallingIdentity(identity); }
        }
        if ("schedule-result".equals(method)) {
            if (arg == null || arg.length() > 200) throw new IllegalArgumentException("invalid schedule result");
            Context context = getContext();
            String language = context.getSharedPreferences(WorkGuardService.PREFS, 0).getString("uiLanguage", "zh-Hans");
            NativeCatalog catalog = NativeCatalog.Companion.get(context);
            String title = "zh-Hans".equals(language) ? "定时备份" : "排程備份";
            data = new Bundle();
            NotificationChannel ch = new NotificationChannel("scheduled-backup-silent", title, NotificationManager.IMPORTANCE_LOW);
            ch.setSound(null, null);
            ch.enableVibration(false);
            data.putParcelable("channel", ch);
            data.putString("title", title);
            data.putString("text", catalog.text(arg, language));
            data.putString("tag", "scheduled-backup");
            data.putInt("id", 1445);
            data.putBoolean("showWhen", true);
            data.putLong("when", System.currentTimeMillis());
            data.putBoolean("autoCancel", true);
            method = "post";
        }
        if (!"post".equals(method) || data == null) throw new IllegalArgumentException("invalid request");
        long token = Binder.clearCallingIdentity();
        try {
            Context ctx = getContext();
            NotificationManager manager = ctx.getSystemService(NotificationManager.class);
            NotificationChannel channel = data.getParcelable("channel");
            Bundle result = new Bundle();
            int id = data.getInt("id");
            String tag = data.getString("tag");
            if (channel == null || !manager.areNotificationsEnabled()) {
                logProgress(id, tag, "posted=false reason=notifications_disabled_or_channel_missing");
                return result;
            }
            manager.createNotificationChannel(channel);
            if (manager.getNotificationChannel(channel.getId()).getImportance() == NotificationManager.IMPORTANCE_NONE) {
                logProgress(id, tag, "posted=false reason=channel_disabled");
                return result;
            }
            if (smallIcon == null) smallIcon = Icon.createWithBitmap(com.xayah.dex.SpeedBackupIcons.notificationBitmap(96));
            Notification.Builder b = new Notification.Builder(ctx, channel.getId())
                    .setSmallIcon(smallIcon).setColor(0xff2f6fed)
                    .setContentTitle(data.getString("title")).setContentText(data.getString("text"))
                    .setOngoing(data.getBoolean("ongoing")).setAutoCancel(data.getBoolean("autoCancel"))
                    .setOnlyAlertOnce(data.getBoolean("once")).setShowWhen(data.getBoolean("showWhen"))
                    .setWhen(data.getLong("when")).setSubText(data.getString("sub"))
                    .setGroup(data.getString("group")).setGroupSummary(data.getBoolean("summary"));
            boolean resumable = id == 2020 && "speedbackup_main".equals(tag) && data.getBoolean("ongoing");
            if (resumable) {
                b.setContentIntent(android.os.Build.VERSION.SDK_INT >= 29
                        ? WorkGuardService.launcherWorkTap(ctx, id)
                        : WorkGuardService.workTap(ctx, id));
            }
            Bitmap icon = data.getParcelable("icon");
            if (icon != null) b.setLargeIcon(icon);
            if (data.getBoolean("hasProgress")) {
                int max = Math.max(0, data.getInt("max"));
                int progress = Math.max(0, data.getInt("progress"));
                b.setProgress(max, max > 0 ? Math.min(max, progress) : progress, data.getBoolean("indeterminate"));
            }
            ArrayList<String> lines = data.getStringArrayList("lines");
            String big = data.getString("big");
            if (lines != null && !lines.isEmpty()) {
                Notification.InboxStyle style = new Notification.InboxStyle();
                if (big != null && !big.isEmpty()) style.setBigContentTitle(data.getString("title"));
                for (String line : lines) style.addLine(line);
                if (data.getString("metric") != null) style.setSummaryText(data.getString("metric"));
                b.setStyle(style);
            } else if (big != null && !big.isEmpty()) b.setStyle(new Notification.BigTextStyle().bigText(big));
            manager.notify(tag, id, b.build());
            logProgress(id, tag, "posted=true resume=" + resumable);
            result.putBoolean("posted", true);
            return result;
        } finally { Binder.restoreCallingIdentity(token); }
    }
    @Override public Cursor query(Uri u, String[] columns, String where, String[] args, String order) { throw new UnsupportedOperationException(); }
    @Override public String getType(Uri u) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri u, ContentValues v, String where, String[] args) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri u, String where, String[] args) { throw new UnsupportedOperationException(); }
}

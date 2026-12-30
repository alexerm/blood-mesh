package eu.bloodmesh;

import android.app.Activity;
import android.app.PendingIntent;
import android.app.StatusBarManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.widget.Toast;

public final class MeshTile extends TileService implements SharedPreferences.OnSharedPreferenceChangeListener {
    private SharedPreferences prefs;

    public static void offer(Activity activity) {
        if (Build.VERSION.SDK_INT >= 33) {
            StatusBarManager manager = activity.getSystemService(StatusBarManager.class);
            manager.requestAddTileService(new ComponentName(activity, MeshTile.class), "Blood Mesh",
                Icon.createWithResource(activity, R.drawable.vpn), activity.getMainExecutor(), result -> {});
        } else {
            Toast.makeText(activity, "Add Blood Mesh from Quick Settings edit", Toast.LENGTH_LONG).show();
        }
    }

    public static void refresh(Context context) {
        TileService.requestListeningState(context, new ComponentName(context, MeshTile.class));
    }

    @Override public void onStartListening() {
        super.onStartListening();
        prefs = MeshProfiles.current(this).settings(this);
        prefs.registerOnSharedPreferenceChangeListener(this);
        MeshProfiles.index(this).registerOnSharedPreferenceChangeListener(this);
        updateTile();
    }

    @Override public void onStopListening() {
        if (prefs != null) prefs.unregisterOnSharedPreferenceChangeListener(this);
        MeshProfiles.index(this).unregisterOnSharedPreferenceChangeListener(this);
        super.onStopListening();
    }

    @Override public void onSharedPreferenceChanged(SharedPreferences preferences, String key) {
        if ("selected".equals(key)) {
            prefs.unregisterOnSharedPreferenceChangeListener(this);
            prefs = MeshProfiles.current(this).settings(this);
            prefs.registerOnSharedPreferenceChangeListener(this);
        }
        updateTile();
    }

    private void updateTile() {
        Tile tile = getQsTile();
        if (tile == null) return;
        String state = prefs.getString("state", "offline");
        boolean active = MeshService.running;
        tile.setLabel(prefs.getBoolean("joined",false) ? MeshProfiles.label(prefs) : "Blood Mesh");
        tile.setState(active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        if (Build.VERSION.SDK_INT >= 29) {
            tile.setSubtitle(active ? ("connected".equals(state) ? "Connected" : "Connecting") : "Disconnected");
        }
        tile.updateTile();
    }

    // The PendingIntent overload is only available from Android 14.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @Override public void onClick() {
        super.onClick();
        SharedPreferences settings = MeshProfiles.current(this).settings(this);
        if (MeshService.running) {
            settings.edit().putBoolean("wanted", false).apply();
            startService(new Intent(this, MeshService.class).setAction("disconnect"));
        } else if (!settings.getBoolean("joined", false) || MeshProfiles.outdated(settings)
                || VpnService.prepare(this) != null) {
            Intent open = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(PendingIntent.getActivity(this, 0, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
            } else {
                startActivityAndCollapse(open);
            }
        } else {
            settings.edit().putBoolean("wanted", true).apply();
            startForegroundService(new Intent(this, MeshService.class).setAction("connect"));
        }
        updateTile();
    }
}

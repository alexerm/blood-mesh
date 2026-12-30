package eu.bloodmesh;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.util.Log;

public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        SharedPreferences prefs = MeshProfiles.current(context).settings(context);
        if (!prefs.getBoolean("boot", false) || !prefs.getBoolean("wanted", false)
                || !prefs.getBoolean("joined", false) || MeshProfiles.outdated(prefs) || VpnService.prepare(context) != null) return;
        try {
            context.startForegroundService(new Intent(context, MeshService.class).setAction("connect"));
        } catch (RuntimeException e) {
            Log.w("Mesh", "Could not reconnect after boot", e);
        }
    }
}

package eu.bloodmesh;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.File;
import java.io.IOException;
import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/** The original installation keeps its existing directory and preferences in place. */
final class MeshProfiles {
    final String id;
    final File home;
    final String preferenceName;

    MeshProfiles(File files, String id) {
        if (!id.isEmpty() && !id.matches("[0-9a-f]{12}")) throw new IllegalArgumentException();
        this.id = id;
        home = id.isEmpty() ? files : new File(files, "mesh-" + id);
        preferenceName = id.isEmpty() ? "mesh" : "mesh-" + id;
    }

    static SharedPreferences index(Context context) {
        return context.getSharedPreferences("mesh-profiles", Context.MODE_PRIVATE);
    }

    static MeshProfiles current(Context context) {
        return new MeshProfiles(context.getFilesDir(), index(context).getString("selected", ""));
    }

    SharedPreferences settings(Context context) {
        return context.getSharedPreferences(preferenceName, Context.MODE_PRIVATE);
    }

    static Set<String> ids(Context context) {
        return new TreeSet<>(index(context).getStringSet("ids", Collections.singleton("")));
    }

    static String label(SharedPreferences prefs) {
        String name = prefs.getString("network", "");
        if (!name.isEmpty()) return name;
        String server = prefs.getString("server", "");
        return server.isEmpty() ? "New mesh" : server;
    }

    /** Whether this phone joined before meshes had IPv6 addresses. Those keys and tickets no longer work. */
    static boolean outdated(SharedPreferences prefs) {
        return outdated(prefs.getBoolean("joined", false), prefs.getString("address", ""));
    }

    static boolean outdated(boolean joined, String address) { return joined && !MeshAddresses.isMesh(address); }

    static MeshProfiles create(File files) throws IOException {
        MeshProfiles next = new MeshProfiles(files, UUID.randomUUID().toString().replace("-", "").substring(0, 12));
        if (!next.home.mkdir()) throw new IOException();
        return next;
    }

    void select(Context context, boolean removeCurrent, String next) throws IOException {
        if (MeshService.running || !id.equals(current(context).id)) throw new IOException();
        Set<String> saved = ids(context);
        if (removeCurrent) {
            saved.remove(id);
            if (saved.isEmpty()) saved.add("");
            if (next == null) next = saved.iterator().next();
        } else if (next == null) {
            next = create(context.getFilesDir()).id;
            saved.add(next);
        } else if (!saved.contains(next)) throw new IOException();
        if (!index(context).edit().putStringSet("ids", saved).putString("selected", next).commit())
            throw new IOException();
        MeshTile.refresh(context);
    }
}
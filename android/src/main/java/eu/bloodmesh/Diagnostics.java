package eu.bloodmesh;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.Collections;
import java.util.Locale;

/** A read-only view of the current connection. */
public final class Diagnostics {
    private static final int INK = 0xfffff9fb, MUTED = 0xffc9bcc2, ROSE = 0xffff8598;
    private final Activity activity;
    private final SharedPreferences prefs;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Sheet sheet;
    private LinkMark mark;
    private TextView status, hint, link, path, transport, network, address, server,
            routes, exit, dns, excluded;

    private Diagnostics(Activity activity) {
        this.activity = activity;
        prefs = MeshProfiles.current(activity).settings(activity);
        sheet = new Sheet(activity, "Connection details");
    }

    public static void show(Activity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        new Diagnostics(activity).open();
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }

    private TextView text(String value, int size, int color, int weight) {
        TextView view = new TextView(activity);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setTypeface(Typeface.create(Typeface.DEFAULT, weight, false));
        view.setIncludeFontPadding(false);
        view.setLineSpacing(dp(2), 1f);
        return view;
    }

    private TextView row(LinearLayout parent, String label) {
        LinearLayout row = new LinearLayout(activity);
        row.setPadding(0, dp(9), 0, dp(9));
        row.setScreenReaderFocusable(true);
        TextView caption = text(label, 15, MUTED, 400);
        TextView value = text("", 15, INK, 550);
        value.setFontFeatureSettings("tnum");
        android.content.res.Configuration config = activity.getResources().getConfiguration();
        if (config.screenWidthDp < 320 * config.fontScale) {
            row.setOrientation(LinearLayout.VERTICAL);
            row.addView(caption);
            value.setPadding(0, dp(3), 0, 0);
            row.addView(value);
        } else {
            caption.setPaddingRelative(0, 0, dp(8), 0);
            value.setGravity(Gravity.END);
            row.addView(caption, new LinearLayout.LayoutParams(0, -2, 2));
            row.addView(value, new LinearLayout.LayoutParams(0, -2, 3));
        }
        parent.addView(row, new LinearLayout.LayoutParams(-1, -2));
        return value;
    }

    private void open() {
        LinearLayout summary = new LinearLayout(activity);
        summary.setGravity(Gravity.CENTER_VERTICAL);
        summary.setPadding(dp(16), dp(16), dp(16), dp(16));
        GradientDrawable surface = new GradientDrawable();
        surface.setColor(0xff110b0f);
        surface.setCornerRadius(dp(20));
        summary.setBackground(surface);
        LinearLayout copy = new LinearLayout(activity);
        copy.setOrientation(LinearLayout.VERTICAL);
        status = text("", 21, INK, 600);
        status.setLetterSpacing(-0.02f);
        hint = text("", 14, MUTED, 400);
        hint.setPadding(0, dp(5), 0, 0);
        copy.addView(status);
        copy.addView(hint);
        summary.addView(copy, new LinearLayout.LayoutParams(0, -2, 1));
        mark = new LinkMark(activity);
        LinearLayout.LayoutParams markSize = new LinearLayout.LayoutParams(dp(64), dp(40));
        markSize.setMarginStart(dp(10));
        summary.addView(mark, markSize);
        summary.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) ->
                mark.setVisibility(r - l >= dp(272) * v.getResources().getConfiguration().fontScale
                        ? View.VISIBLE : View.GONE));
        sheet.add(summary, 8);

        LinearLayout details = new LinearLayout(activity);
        details.setOrientation(LinearLayout.VERTICAL);
        link = row(details, "Internet");
        transport = row(details, "Transport");
        path = row(details, "Peers");
        network = row(details, "Network");
        address = row(details, "This device");
        address.setTextSize(14);
        server = row(details, "Server");
        View divider = new View(activity);
        divider.setBackgroundColor(0x20ffffff);
        LinearLayout.LayoutParams rule = new LinearLayout.LayoutParams(-1, dp(1));
        rule.topMargin = rule.bottomMargin = dp(8);
        details.addView(divider, rule);
        routes = row(details, "Routes");
        exit = row(details, "Exit node");
        dns = row(details, "Mesh DNS");
        excluded = row(details, "Outside VPN");
        sheet.add(details, 10);
        sheet.onDismiss(() -> handler.removeCallbacks(update));
        render();
        sheet.show();
        handler.postDelayed(update, 2000);
    }

    /** Two ends of the mesh link, joined only after the server reports ready. */
    private static final class LinkMark extends View {
        private final Paint ink = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path wire = new Path();
        private String state = "";

        LinkMark(Context context) {
            super(context);
            setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
            ink.setStrokeCap(Paint.Cap.ROUND);
            wire.moveTo(8, 30);
            wire.cubicTo(32, 30, 32, 10, 56, 10);
        }

        void setState(String next) {
            if (state.equals(next)) return;
            state = next;
            invalidate();
        }

        @Override protected void onDraw(Canvas canvas) {
            canvas.scale(getWidth() / 64f, getHeight() / 40f);
            boolean ready = "connected".equals(state);
            boolean starting = "connecting".equals(state);
            int color = ready || starting || "error".equals(state) ? ROSE : MUTED;
            ink.setStyle(Paint.Style.STROKE);
            ink.setStrokeWidth(2.5f);
            ink.setColor(ready ? color : 0x40c9bcc2);
            canvas.drawPath(wire, ink);
            if (starting) {
                ink.setColor(color);
                canvas.drawLine(31, 21, 33, 19, ink);
            }
            ink.setColor(color);
            ink.setStyle(Paint.Style.FILL);
            canvas.drawCircle(8, 30, 5, ink);
            ink.setColor(0xff110b0f);
            canvas.drawCircle(56, 10, 5, ink);
            ink.setColor(color);
            ink.setStyle(ready ? Paint.Style.FILL : Paint.Style.STROKE);
            canvas.drawCircle(56, 10, ready ? 5 : 4, ink);
        }
    }

    private final Runnable update = new Runnable() {
        @Override public void run() {
            if (!sheet.isShowing() || activity.isFinishing() || activity.isDestroyed()) return;
            render();
            handler.postDelayed(this, 2000);
        }
    };

    private String value(String key) {
        String result = prefs.getString(key, "");
        return result == null ? "" : result.trim();
    }

    private String present(String value) { return value.isEmpty() ? "Not available" : value; }

    private void render() {
        String state = value("state");
        boolean connected = "connected".equals(state);
        String physical = physicalLink();
        boolean blocked = connected && prefs.getBoolean("exitBlocked", false);
        mark.setState(state);
        boolean outdated = MeshProfiles.outdated(prefs);
        if (outdated) {
            status.setText("Enroll again");
            hint.setText("This network now needs a new invitation from your admin.");
        } else if (connected) {
            status.setText(blocked ? "Exit blocked" : "Connected");
            long since = prefs.getLong("connectedAt", 0);
            long now = System.currentTimeMillis();
            hint.setText(since > 0 && since <= now ? "Up for " + duration(now - since) : "Mesh active");
        } else if ("connecting".equals(state)) {
            status.setText("Connecting");
            hint.setText("No connection".equals(physical)
                    ? "Connect to Wi-Fi or mobile data to continue."
                    : "Waiting for server".equals(value("detail"))
                    ? "Waiting for the mesh server. Check its address if this continues."
                    : "Establishing a secure connection…");
        } else if ("error".equals(state)) {
            status.setText("Connection failed");
            hint.setText("Check the internet connection and server address, then try again.");
        } else {
            status.setText("Disconnected");
            hint.setText(prefs.getBoolean("joined",false) ? "Connect to reach other devices." : "Join a network to reach other devices.");
        }
        status.setTextColor(blocked || "error".equals(state) ? ROSE : INK);
        link.setText(physical);
        ((View) path.getParent()).setVisibility(connected ? View.VISIBLE : View.GONE);
        ((View) transport.getParent()).setVisibility(connected ? View.VISIBLE : View.GONE);
        if (connected) {
            path.setText(peerPaths(value("peers")));
            String mode = value("activeTransport");
            transport.setText("udp".equalsIgnoreCase(mode) ? "UDP" :
                    "tcp".equalsIgnoreCase(mode) ? "TCP · port 443" : "Not available");
        }
        for (TextView item : new TextView[]{network,address,server,routes})
            ((View)item.getParent()).setVisibility(connected || prefs.getBoolean("joined",false)
                    || item == server && !value("server").isEmpty() ? View.VISIBLE : View.GONE);
        network.setText(present(value("network")));
        // A long address wraps between its groups, never inside one.
        address.setText(outdated ? "Not available" : present(value("address")).replace(":", ":\u200b"));
        server.setText(present(value("server")));
        routes.setText(routeCount(value("routes")));
        String exitValue = value("exit");
        exit.setTextColor(blocked ? ROSE : INK);
        exit.setText(blocked ? "Blocked · check the exit node" :
                exitValue.isEmpty() || "off".equalsIgnoreCase(exitValue) ? "Off" : exitValue);
        dns.setText(prefs.getBoolean("dns", true) ? "On" : "Off");
        int count = prefs.getStringSet("excludedApps", Collections.emptySet()).size();
        excluded.setText(count == 0 ? "None" : count + (count == 1 ? " app" : " apps"));
    }

    private String physicalLink() {
        ConnectivityManager manager = (ConnectivityManager) activity.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (manager == null) return "Not available";
        try {
            Network candidate = manager.getActiveNetwork();
            if (candidate == null) return "No connection";
            NetworkCapabilities caps = manager.getNetworkCapabilities(candidate);
            if (caps == null) return "Not available";
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return "No connection";
            boolean usable = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            String type = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi" :
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "Mobile data" :
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ? "Ethernet" :
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? "VPN" : "Network";
            return type + (usable ? " · Online" : " · Unverified");
        } catch (SecurityException ignored) {
            return "Not available";
        }
    }

    private String peerPaths(String json) {
        try {
            JSONArray peers = new JSONArray(json.isEmpty() ? "[]" : json);
            int direct = 0, relay = 0, other = 0;
            for (int i = 0; i < peers.length(); i++) {
                JSONObject peer = peers.optJSONObject(i);
                if (peer == null) continue;
                String path = peer.optString("path", "").toLowerCase(Locale.ROOT);
                if (path.startsWith("direct")) direct++;
                else if (path.startsWith("relay")) relay++;
                else other++;
            }
            if (direct + relay + other == 0) return "No peers yet";
            StringBuilder result = new StringBuilder();
            if (direct > 0) result.append(direct).append(" direct");
            if (relay > 0) { if (result.length() > 0) result.append(" · "); result.append(relay).append(" via relay"); }
            if (other > 0) { if (result.length() > 0) result.append(" · "); result.append(other).append(" other"); }
            return result.toString();
        } catch (JSONException ignored) {
            return "Not available";
        }
    }

    private String routeCount(String json) {
        if (json.isEmpty()) return "Not available";
        try {
            int count = new JSONArray(json).length();
            return count == 0 ? "None" : count + (count == 1 ? " route" : " routes");
        } catch (JSONException ignored) {
            return "Not available";
        }
    }

    private String duration(long millis) {
        long minutes = millis / 60000;
        if (minutes < 1) return "less than a minute";
        long days = minutes / 1440, hours = (minutes % 1440) / 60;
        if (days > 0) return days + (days == 1 ? " day" : " days") + (hours > 0 ? " " + hours + " hr" : "");
        if (hours > 0) return hours + " hr " + (minutes % 60) + " min";
        return minutes + " min";
    }
}

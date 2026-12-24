package eu.bloodmesh;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.ColorDrawable;
import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;

import android.text.Editable;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.CheckedTextView;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class MeshSettings {
    private static final int PAPER = 0xff110b0f, INK = 0xfffffafc,
            MUTED = 0xffc9bcc2, ROSE = 0xffff8598, LINE = 0xff8e7982;
    private final Activity activity;
    private final SharedPreferences prefs;
    private final Runnable onChanged;
    private final Set<String> initialApps, apps;
    private final String initialExit, initialTransport;
    private final boolean initialDns;
    private String exit, transport;
    private boolean dns, boot;
    private Sheet settings;
    private TextView exitValue, transportValue, appsValue;

    private MeshSettings(Activity activity, Runnable onChanged) {
        this.activity = activity;
        this.onChanged = onChanged;
        prefs = activity.getSharedPreferences("mesh", Context.MODE_PRIVATE);
        initialApps = new HashSet<>(prefs.getStringSet("excludedApps", Collections.emptySet()));
        apps = new HashSet<>(initialApps);
        initialExit = prefs.getString("exit", "");
        initialTransport = prefs.getString("transport", "auto");
        initialDns = prefs.getBoolean("dns", true);
        exit = initialExit;
        transport = initialTransport;
        dns = initialDns;
        boot = prefs.getBoolean("boot", false);
    }

    public static void show(Activity a, Runnable onChanged) {
        new MeshSettings(a, onChanged).showSettings();
    }

    private int dp(int value) { return Math.round(value * activity.getResources().getDisplayMetrics().density); }

    private GradientDrawable shape(int color, int stroke, int radius) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(radius));
        if (stroke != 0) bg.setStroke(dp(1), stroke);
        return bg;
    }

    private void showSettings() {
        Sheet sheet = settings = new Sheet(activity, "Settings");
        exitValue = sheet.option("exit", "Exit gateway", exitLabel(), this::showExits);
        transportValue = sheet.option("connection", "Connection", transportLabel(), this::showTransport);
        appsValue = sheet.option("apps", "App exclusions", appsLabel(), this::showApps);
        sheet.toggle("dns","Mesh DNS", "Find devices by name", dns, value -> dns = value);
        sheet.toggle("boot","Reconnect on boot", "Resume an active VPN after restart", boot, value -> boot = value);
        sheet.actions("Save", () -> {
            boolean routingChanged = !initialApps.equals(apps) || !initialExit.equals(exit)
                    || !initialTransport.equals(transport) || initialDns != dns;
            prefs.edit().putStringSet("excludedApps", new HashSet<>(apps)).putString("exit", exit)
                    .putString("transport", transport).putBoolean("dns", dns).putBoolean("boot", boot).apply();
            if (routingChanged && onChanged != null) onChanged.run();
        });
        sheet.show();
    }

    private String exitLabel() { return exit.isEmpty() ? "Off" : exit; }
    private String transportLabel() {
        if ("udp".equals(transport)) return "UDP";
        if ("tcp".equals(transport)) return "TCP · port 443";
        return "Automatic";
    }
    private String appsLabel() {
        if (apps.isEmpty()) return "All apps use the VPN";
        return apps.size() == 1 ? "1 app bypasses the VPN" : apps.size() + " apps bypass the VPN";
    }

    private void showExits() {
        Sheet sheet = new Sheet(activity, "Exit gateway");
        sheet.choice("Off", "Use the phone’s internet connection", exit.isEmpty(), () -> {
            exit = "";
            exitValue.setText(exitLabel());
            sheet.dismiss();
        });
        Map<String, String> gateways = new LinkedHashMap<>();
        try {
            JSONArray routes = new JSONArray(prefs.getString("routes", "[]"));
            for (int i = 0; i < routes.length(); i++) {
                JSONObject route = routes.optJSONObject(i);
                if (route == null || !"exit".equals(route.optString("kind"))) continue;
                String gateway = route.optString("gateway", "");
                if (!gateway.isEmpty()) gateways.put(gateway, route.optString("state", ""));
            }
        } catch (org.json.JSONException ignored) { }
        if (!exit.isEmpty() && !gateways.containsKey(exit)) gateways.put(exit, "unavailable");
        for (Map.Entry<String, String> gateway : gateways.entrySet()) {
            String name = gateway.getKey(), state = gateway.getValue();
            String detail = "unreachable".equals(state) || "unavailable".equals(state)
                    ? "Unavailable · internet may be blocked" : "";
            sheet.choice(name, detail, name.equals(exit), () -> {
                exit = name;
                exitValue.setText(exitLabel());
                sheet.dismiss();
            });
        }
        if (gateways.isEmpty()) {
            sheet.note("Gateways appear here when a mesh administrator shares one.");
        } else {
            sheet.note("An exit routes public IPv4 and DNS (1.1.1.1) through the gateway and blocks IPv6. Excluded apps bypass the VPN.");
        }
        sheet.replace(settings);
    }

    private void showTransport() {
        Sheet sheet = new Sheet(activity, "Connection");
        String[] values = {"auto", "udp", "tcp"};
        String[] names = {"Automatic", "UDP", "TCP"};
        String[] details = {"Try UDP first, then TCP on port 443", "Use UDP only",
                "Reach the coordinator on port 443"};
        for (int i = 0; i < values.length; i++) {
            String value = values[i];
            sheet.choice(names[i], details[i], value.equals(transport), () -> {
                transport = value;
                transportValue.setText(transportLabel());
                sheet.dismiss();
            });
        }
        sheet.replace(settings);
    }

    private enum Symbol { SEARCH, CHECK }

    private final class Mark extends Drawable {
        final Symbol symbol;
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        Mark(Symbol symbol) {
            this.symbol = symbol;
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeWidth(1.8f);
        }
        @Override public int getIntrinsicHeight() { return dp(24); }
        @Override public int getIntrinsicWidth() { return dp(symbol == Symbol.CHECK ? 36 : 24); }
        @Override public boolean isStateful() { return symbol == Symbol.CHECK; }
        @Override protected boolean onStateChange(int[] state) {
            invalidateSelf();
            return true;
        }
        @Override public void draw(Canvas c) {
            c.save();
            c.translate(getBounds().right - getBounds().height(), getBounds().top);
            c.scale(getBounds().height() / 24f, getBounds().height() / 24f);
            paint.setStyle(Paint.Style.STROKE);
            paint.setColor(MUTED);
            if (symbol == Symbol.SEARCH) {
                c.drawCircle(10, 10, 6.5f, paint);
                c.drawLine(15, 15, 20, 20, paint);

            } else {
                boolean checked = false;
                for (int attr : getState()) if (attr == android.R.attr.state_checked) checked = true;
                paint.setColor(checked ? ROSE : LINE);
                paint.setStyle(checked ? Paint.Style.FILL : Paint.Style.STROKE);
                c.drawRoundRect(2, 2, 22, 22, 6, 6, paint);
                if (checked) {
                    paint.setColor(PAPER);
                    c.drawLine(7, 12, 10.5f, 15.5f, paint);
                    c.drawLine(10.5f, 15.5f, 17.5f, 8.5f, paint);
                }
            }
            c.restore();
        }
        @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
        @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); }
    }


    private CheckedTextView appRow(String name, String pkg, Set<String> draft) {
        CheckedTextView row = new CheckedTextView(activity);
        row.setText(name);
        row.setTextSize(16);
        row.setTypeface(Typeface.create(Typeface.DEFAULT, 500, false));
        row.setTextColor(INK);
        row.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        row.setPaddingRelative(dp(4), dp(10), dp(6), dp(10));
        row.setCompoundDrawablePadding(dp(14));
        Drawable slot = new ColorDrawable(0);
        slot.setBounds(0, 0, dp(38), dp(38));
        row.setCompoundDrawablesRelative(slot, null, null, null);
        row.setMinHeight(dp(64));
        row.setCheckMarkDrawable(new Mark(Symbol.CHECK));
        row.setFocusable(true);
        row.setTooltipText(pkg);
        row.setChecked(draft.contains(pkg));
        Sheet.touch(row, row.isChecked() ? 0x18ff8598 : 0, 16);
        row.setOnClickListener(v -> {
            row.toggle();
            if (row.isChecked()) draft.add(pkg); else draft.remove(pkg);
            Sheet.touch(row, row.isChecked() ? 0x18ff8598 : 0, 16);
        });
        return row;
    }

    private void showApps() {
        Sheet sheet = new Sheet(activity, "Exclude apps");
        sheet.expand();
        Set<String> draft = new HashSet<>(apps);
        LinearLayout field = new LinearLayout(activity);
        field.setGravity(Gravity.CENTER_VERTICAL);
        field.setBackground(shape(PAPER, LINE, 16));
        EditText search = new EditText(activity);
        search.setSingleLine(true);
        search.setImeOptions(EditorInfo.IME_ACTION_DONE);
        search.setTextSize(16);
        search.setTextColor(INK);
        search.setHintTextColor(MUTED);
        search.setHint("Search apps");
        search.setBackground(null);
        search.setHighlightColor(0x66ff8598);
        search.setPaddingRelative(dp(14), dp(10), 0, dp(10));
        search.setCompoundDrawablesRelativeWithIntrinsicBounds(new Mark(Symbol.SEARCH), null, null, null);
        search.setCompoundDrawablePadding(dp(10));
        search.setMinHeight(dp(50));
        search.setOnFocusChangeListener((v, focused) ->
                field.setBackground(shape(PAPER, focused ? ROSE : LINE, 16)));
        field.addView(search, new LinearLayout.LayoutParams(0, -2, 1));
        ImageButton clear = new ImageButton(activity);
        clear.setImageDrawable(new Sheet.Mark(activity, "close", MUTED, 22));
        Sheet.touch(clear, 0, 24);
        clear.setContentDescription("Clear search");
        clear.setVisibility(View.INVISIBLE);
        clear.setOnClickListener(v -> {
            search.requestFocus();
            search.getText().clear();
        });
        field.addView(clear, new LinearLayout.LayoutParams(dp(48), dp(48)));
        sheet.fixed(field, 12);
        sheet.note("Selected apps bypass the VPN and lose access to mesh devices.");
        LinearLayout list = new LinearLayout(activity);
        list.setOrientation(LinearLayout.VERTICAL);
        sheet.add(list, 8);
        TextView status = new TextView(activity);
        status.setTextColor(MUTED);
        status.setTextSize(15);
        status.setGravity(Gravity.CENTER);
        status.setPadding(dp(12), dp(24), dp(12), dp(24));
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        status.setText("Loading apps…");
        sheet.add(status, 0);
        sheet.actions("Done", () -> {
            apps.clear();
            apps.addAll(draft);
            appsValue.setText(appsLabel());
        });
        sheet.replace(settings);

        // Package discovery and icon decoding can involve hundreds of binder calls.
        Thread loader = new Thread(() -> {
            PackageManager manager = activity.getPackageManager();
            Intent launchable = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
            Map<String, ResolveInfo> unique = new LinkedHashMap<>();
            Map<String, String> labels = new LinkedHashMap<>();
            try {
                for (ResolveInfo info : manager.queryIntentActivities(launchable, 0)) {
                    if (Thread.currentThread().isInterrupted()) return;
                    if (info.activityInfo == null) continue;
                    String pkg = info.activityInfo.packageName;
                    if (pkg.equals(activity.getPackageName()) || unique.containsKey(pkg)) continue;
                    CharSequence label = info.loadLabel(manager);
                    labels.put(pkg, label == null ? pkg : label.toString());
                    unique.put(pkg, info);
                }
            } catch (RuntimeException error) {
                activity.runOnUiThread(() -> status.setText("Android couldn’t list apps. Reopen App exclusions to try again."));
                return;
            }
            ArrayList<String> packages = new ArrayList<>(unique.keySet());
            packages.sort(Comparator.comparing(pkg -> labels.get(pkg).toLowerCase(Locale.ROOT)));
            Map<String, CheckedTextView> rows = new LinkedHashMap<>();
            activity.runOnUiThread(() -> {
                if (!list.isAttachedToWindow()) return;
                if (packages.isEmpty()) {
                    field.setVisibility(View.GONE);
                    status.setText("Apps installed in this profile with a launcher icon appear here.");
                    return;
                }
                for (String pkg : packages) {
                    CheckedTextView row = appRow(labels.get(pkg), pkg, draft);
                    rows.put(pkg, row);
                    list.addView(row, new LinearLayout.LayoutParams(-1, -2));
                }
                Runnable filter = () -> {
                    String query = search.getText().toString().trim().toLowerCase(Locale.ROOT);
                    boolean found = false;
                    for (String pkg : packages) {
                        boolean match = labels.get(pkg).toLowerCase(Locale.ROOT).contains(query)
                                || pkg.toLowerCase(Locale.ROOT).contains(query);
                        rows.get(pkg).setVisibility(match ? View.VISIBLE : View.GONE);
                        found |= match;
                    }
                    status.setVisibility(found ? View.GONE : View.VISIBLE);
                    if (!found) status.setText("No matching apps. Try another name or clear the search.");
                };
                search.addTextChangedListener(new TextWatcher() {
                    public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
                    public void onTextChanged(CharSequence s, int start, int before, int count) { }
                    public void afterTextChanged(Editable s) { filter.run(); }
                });
                filter.run();
            });
            for (String pkg : packages) {
                if (Thread.currentThread().isInterrupted()) return;
                Drawable icon;
                try { icon = unique.get(pkg).loadIcon(manager); }
                catch (RuntimeException unavailable) { icon = manager.getDefaultActivityIcon(); }
                Drawable image = icon;
                activity.runOnUiThread(() -> {
                    CheckedTextView row = rows.get(pkg);
                    if (row == null || !list.isAttachedToWindow() || image == null) return;
                    image.setBounds(0, 0, dp(38), dp(38));
                    row.setCompoundDrawablesRelative(image, null, null, null);
                });
            }
        }, "mesh-app-picker");
        sheet.onDismiss(loader::interrupt);
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            public void onTextChanged(CharSequence s, int start, int before, int count) { }
            public void afterTextChanged(Editable s) {
                clear.setVisibility(s.length() == 0 ? View.INVISIBLE : View.VISIBLE);
            }
        });
        loader.start();
    }
}

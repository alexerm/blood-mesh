package eu.bloodmesh;

import android.app.*;
import android.content.*;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.*;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.nio.file.Files;
import org.json.*;

public final class MainActivity extends Activity implements SharedPreferences.OnSharedPreferenceChangeListener {
    private static final int PAPER = 0xff110b0f, INK = 0xfffff4f3, MUTED = 0xffc9bcc2,
            RED = 0xffce1436, ROSE = Sheet.ROSE, LINE = 0xff826e78, PICK = 21, VPN = 22;
    private SharedPreferences prefs;
    private MeshProfiles profile;
    private TextView meshPicker;
    private LinearLayout form, fields, peers;
    private ScrollView scroll;
    private Button scan;
    private View above, below;
    private EditText server, name;
    private TextView title, description, error;
    private static final int EXPORT_CARD = 23, IMPORT_PROFILE = 24;
    private Button ticket, action, personal;
    private Personal enrollment;
    private ImageButton more;
    private File invite;
    private boolean importing;
    private LiquidView graphic;

    private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    private String value(String key) { return prefs.getString(key, ""); }
    private boolean joined() { return prefs.getBoolean("joined", false); }
    private boolean online() { return value("state").equals("connected"); }
    private boolean active() { return online() || value("state").equals("connecting"); }

    private GradientDrawable box(int color, int stroke) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(15));
        if (stroke != 0) bg.setStroke(dp(1), stroke);
        return bg;
    }

    private void add(LinearLayout parent, View v, int gap) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(gap);
        parent.addView(v, lp);
    }

    private TextView text(LinearLayout parent, String label, int size, int color, int weight, int gap) {
        TextView t = new TextView(this);
        t.setText(label);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setTypeface(Typeface.create(Typeface.DEFAULT, weight, false));
        t.setIncludeFontPadding(false);
        t.setLineSpacing(dp(3), 1);
        add(parent, t, gap);
        return t;
    }

    private Button button(LinearLayout parent, String label, int gap, View.OnClickListener tap) {
        Button b = new Button(this);
        b.setAllCaps(false);
        b.setText(label);
        b.setLetterSpacing(0);
        b.setTextSize(16);
        b.setTypeface(Typeface.create(Typeface.DEFAULT, 600, false));
        b.setMinHeight(dp(54));
        b.setStateListAnimator(null);
        b.setOnClickListener(tap);
        style(b, Sheet.PANEL, INK, 0);
        add(parent, b, gap);
        return b;
    }

    private void style(Button b, int fill, int foreground, int stroke) {
        b.setTextColor(foreground);
        GradientDrawable surface = box(fill, stroke);
        surface.setCornerRadius(dp(20));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33ffffff), surface, null));
    }

    private LinearLayout row(LinearLayout parent, int gap) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        add(parent, row, gap);
        return row;
    }

    private void expand(View view) {
        view.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
    }

    private ImageButton icon(LinearLayout parent, String label, boolean copy) {
        ImageButton button = new ImageButton(this) {
            private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
            @Override protected void onDraw(Canvas c) {
                super.onDraw(c);
                c.scale(getWidth()/48f, getHeight()/48f);
                p.setColor(INK);
                if (copy) {
                    p.setStrokeWidth(1.7f);
                    p.setStyle(Paint.Style.STROKE);
                    c.drawRoundRect(20,20,32,33,2,2,p);
                    c.drawLine(16,28,16,16,p);
                    c.drawLine(16,16,28,16,p);
                } else {
                    for (int x=17; x<=31; x+=7) c.drawCircle(x,24,2,p);
                }
            }
        };
        button.setContentDescription(label);
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33ffffff), null, box(Color.WHITE, 0)));
        parent.addView(button, dp(48), dp(48));
        return button;
    }

    private void device(LinearLayout list, String label, String address, String route) {
        LinearLayout item = row(list, 0);
        item.setMinimumHeight(dp(78));
        ImageView symbol = new ImageView(this);
        symbol.setImageDrawable(new Sheet.Mark(this,"This phone".equals(route)?"phone":"peer",MUTED,22));
        item.addView(symbol,dp(26),dp(40));
        LinearLayout identity = new LinearLayout(this);
        identity.setOrientation(LinearLayout.VERTICAL);
        identity.setPaddingRelative(dp(12),dp(8),dp(8),dp(8));
        item.addView(identity);
        expand(identity);
        text(identity, label, 16, INK, 600, 0);
        TextView ip = text(identity, address, 14, MUTED, 400, 5);
        ip.setFontFeatureSettings("tnum");
        ip.setSingleLine(true);
        ip.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        TextView path = text(item, route, 14, MUTED, 400, 0);
        path.setLayoutParams(new LinearLayout.LayoutParams(-2,-2));
        path.setMaxWidth(dp(86));
        icon(item, "Copy address of " + label, true).setOnClickListener(v -> {
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText(label, address));
            if (android.os.Build.VERSION.SDK_INT < 33)
                Toast.makeText(this, "Address copied", Toast.LENGTH_SHORT).show();
        });
    }

    private EditText field(String label, String hint, String initial, int id) {
        TextView caption = text(fields, label, 14, MUTED, 500, 16);
        EditText input = new EditText(this);
        input.setId(id);
        caption.setLabelFor(id);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setTextColor(INK);
        input.setHintTextColor(MUTED);
        input.setTextSize(16);
        input.setTypeface(Typeface.DEFAULT);
        input.setMinHeight(dp(48));
        input.setHint(hint);
        input.setText(initial);
        StateListDrawable outline = new StateListDrawable();
        outline.addState(new int[]{android.R.attr.state_activated}, box(Sheet.PANEL,ROSE));
        outline.addState(new int[]{android.R.attr.state_focused}, box(Sheet.PANEL,INK));
        outline.addState(new int[]{},box(0xff1d161a,LINE));
        input.setBackground(outline);
        input.setPadding(dp(16),dp(14),dp(16),dp(14));
        add(fields,input,7);
        TextView problem = text(fields,"",14,ROSE,500,6);
        problem.setVisibility(View.GONE);
        input.setTag(problem);
        input.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s,int start,int count,int after) {}
            public void onTextChanged(CharSequence s,int start,int before,int count) {}
            public void afterTextChanged(android.text.Editable s) {
                problem.setVisibility(View.GONE);
                input.setActivated(false);
            }
        });
        return input;
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        profile = MeshProfiles.current(this);
        prefs = profile.settings(this);
        invite = new File(profile.home, "invite");
        // Tickets had another size before meshes had IPv6 addresses, and the engine refuses those.
        if (invite.isFile() && invite.length() != Enrollment.TICKET_BYTES) invite.delete();
        enrollment = new Personal(profile.home,getApplicationInfo().nativeLibraryDir + "/libmesh.so");
        getWindow().setStatusBarColor(PAPER);
        getWindow().setNavigationBarColor(PAPER);
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(PAPER);
        scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.setFillViewport(true);
        screen.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        screen.setOnApplyWindowInsetsListener((v, insets) -> {
            int side = Math.max(dp(24), (v.getWidth() - dp(470)) / 2);
            v.setPadding(side + insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    side + insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom() + dp(18));
            return insets;
        });
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(0, dp(8), 0, dp(12));
        scroll.addView(body);
        LinearLayout header = row(body, 0);
        header.setMinimumHeight(dp(48));
        ImageView drop = new ImageView(this);
        drop.setImageResource(R.drawable.mesh_foreground);
        drop.setScaleType(ImageView.ScaleType.CENTER_CROP);
        drop.setScaleX(1.95f);
        drop.setScaleY(1.95f);
        header.addView(drop, dp(29), dp(29));
        TextView brand = text(header, "Blood Mesh", 20, INK, 600, 0);
        brand.setPaddingRelative(dp(10), 0, 0, 0);
        brand.setLetterSpacing(-0.035f);
        expand(brand);
        meshPicker = brand;
        brand.setGravity(Gravity.CENTER_VERTICAL);
        brand.setMinHeight(dp(48));
        brand.setSingleLine(true);
        brand.setEllipsize(android.text.TextUtils.TruncateAt.END);
        brand.setCompoundDrawablePadding(dp(6));
        brand.setOnClickListener(v -> showMeshes());
        Sheet.touch(brand, 0, 14);
        more = icon(header, "More options", false);
        more.setOnClickListener(v -> {
            Sheet menu = new Sheet(this,"Blood Mesh");
            if (joined()) menu.option("tile","Add mesh","",()->{menu.dismiss(); requestSwitch(null);});
            menu.option("settings","VPN settings","",()->{
                menu.dismiss();
                MeshSettings.show(this, () -> {
                    if (active()) startService(new Intent(this, MeshService.class).setAction("reload"));
                });
            });
            menu.option("stats","Diagnostics","",()->{menu.dismiss(); Diagnostics.show(this);});
            menu.option("tile","Add Quick Settings tile","",()->{menu.dismiss(); MeshTile.offer(this);});
            if (!active() && joined() && !prefs.getBoolean("personal",false))
                menu.option("phone","Permanent access","Replace this guest invitation",()->{menu.dismiss(); personalAccess();});
            if (!active() && (joined() || invite.exists() || new File(profile.home,"pending").exists()
                    || new File(profile.home,"personal").exists()))
                menu.option("forget","Forget network","",()->{menu.dismiss(); confirmForget();});
            menu.show();
        });
        above = new Space(this);
        body.addView(above,new LinearLayout.LayoutParams(-1,0,1));
        graphic = new LiquidView(this);
        add(body, graphic, 12);
        title = text(body, "", 36, INK, 620, 12);
        title.setAccessibilityHeading(true);
        title.setGravity(Gravity.CENTER);
        title.setLetterSpacing(-0.045f);
        title.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        description = text(body, "", 16, MUTED, 400, 9);
        description.setGravity(Gravity.CENTER);
        if (android.os.Build.VERSION.SDK_INT >= 29)
            description.setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_BALANCED);
        description.setPadding(dp(12),0,dp(12),0);
        description.setTextIsSelectable(true);
        below = new Space(this);
        body.addView(below,new LinearLayout.LayoutParams(-1,0,1.3f));
        form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        add(body, form, 18);
        LinearLayout choices = new LinearLayout(this);
        choices.setOrientation(LinearLayout.VERTICAL);
        add(form,choices,0);
        scan = button(choices, "Scan QR code", 0, v -> {
            if (!importing) Enrollment.scan(this);
        });
        style(scan, ROSE, PAPER, 0);
        ticket = button(choices, "Choose ticket", 12, v -> {
            if(!invite.isFile()) { pickTicket(); return; }
            Sheet change = new Sheet(this,"Replace invitation");
            change.option("qr","Scan QR code","",()->{change.dismiss();Enrollment.scan(this);});
            change.option("ticket","Choose ticket","",()->{change.dismiss();pickTicket();});
            change.show();
        });
        personal = button(choices,"Permanent access",12,v -> personalAccess());
        personal.setCompoundDrawablesRelative(new Sheet.Mark(this,"phone",INK,22),null,null,null);
        for (Button b : new Button[]{scan,ticket,personal}) {
            b.setPaddingRelative(dp(18),dp(12),dp(18),dp(12));
            b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            b.setCompoundDrawablePadding(dp(14));
            b.setMinHeight(dp(60));
        }
        personal.setGravity(Gravity.CENTER);
        fields = new LinearLayout(this);
        fields.setOrientation(LinearLayout.VERTICAL);
        add(form,fields,0);
        server = field("Server address", "192.0.2.1:51820", value("server"), 101);
        name = field("Device name", "android", prefs.getString("name", "android"), 102);
        name.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_DONE);
        name.setOnEditorActionListener((v,id,event)->{
            if (importing) return true;
            if (id!=android.view.inputmethod.EditorInfo.IME_ACTION_DONE) return false;
            connect();
            return true;
        });
        peers = new LinearLayout(this);
        peers.setOrientation(LinearLayout.VERTICAL);
        add(body, peers, 12);
        error = text(body, "", 15, ROSE, 500, 14);
        error.setBackground(box(0xff34161f,0));
        error.setPadding(dp(16),dp(12),dp(16),dp(12));
        error.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        action = button(screen, "", 12, v -> connect());
        action.setMinimumHeight(dp(60));
        action.setTextSize(18);
        setContentView(screen);
    }

    @Override protected void onResume() {
        super.onResume();
        graphic.resume();
    }

    @Override protected void onPause() {
        graphic.pause();
        super.onPause();
    }

    @Override protected void onDestroy() {
        graphic.dispose();
        super.onDestroy();
    }

    @Override protected void onStart() {
        super.onStart();
        // Android can terminate the VPN process without calling Service.onDestroy().
        if (!profile.id.equals(MeshProfiles.current(this).id)) { recreate(); return; }
        if (!MeshService.running && active()) {
            prefs.edit().putString("state", "offline").putString("detail", "")
                    .putString("peers", "[]").apply();
        }
        prefs.registerOnSharedPreferenceChangeListener(this);
        render();
    }

    @Override protected void onStop() {
        prefs.unregisterOnSharedPreferenceChangeListener(this);
        super.onStop();
    }

    @Override public void onSharedPreferenceChanged(SharedPreferences p, String key) {
        render();
    }

    private void message(String reason) {
        if (!reason.isEmpty() && !reason.contentEquals(error.getText()))
            error.post(()->error.requestRectangleOnScreen(new Rect(0,0,error.getWidth(),error.getHeight())));
        error.setText(reason);
        error.setVisibility(reason.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private void render() {
        boolean ready = joined(), running = active();
        boolean outdated = !running && MeshProfiles.outdated(prefs);
        boolean hasMeshes = ready || running || invite.exists() || MeshProfiles.ids(this).size() > 1;
        String label = hasMeshes ? MeshProfiles.label(prefs) : "Blood Mesh";
        meshPicker.setText(label);
        meshPicker.setContentDescription("Switch or add a mesh. Selected: " + label);
        meshPicker.setEnabled(!importing && hasMeshes);
        meshPicker.setCompoundDrawablesRelative(null, null, hasMeshes ? new Sheet.Mark(this,"next",ROSE,18) : null, null);
        if (!running && afterDisconnect != null) {
            Runnable next = afterDisconnect;
            afterDisconnect = null;
            meshPicker.post(next);
        }
        graphic.setConnected(online());
        if (running) fields.clearFocus();
        form.setVisibility(ready || running ? View.GONE : View.VISIBLE);
        boolean hasTicket = invite.isFile();
        boolean first = !running && !ready && !hasTicket;
        boolean blocked = online() && prefs.getBoolean("exitBlocked",false);
        boolean retry = value("detail").startsWith("Retry") || value("detail").startsWith("Reconnect");
        title.setText(blocked ? "Exit blocked" : online() ? "Connected" : running ? (retry ? "Reconnecting…" : "Connecting…") :
                outdated ? "Enroll again" : ready ? "Disconnected" : first ? "Join a network" : "Your invitation");
        description.setVisibility(ready || running || first ? View.VISIBLE : View.GONE);
        description.setText(online() ? ownAddress() : running ? value("server") :
                outdated ? "This network now needs a new invitation. Ask your admin for a QR code or ticket." :
                ready ? value("name") + " · " + value("server") :
                "Scan an invitation from your network admin.");
        fields.setVisibility(hasTicket ? View.VISIBLE : View.GONE);
        above.setVisibility(first || ready && !online() ? View.INVISIBLE : View.GONE);
        below.setVisibility(above.getVisibility());
        scan.setVisibility(hasTicket ? View.GONE : View.VISIBLE);
        scan.setEnabled(!importing);
        scan.setCompoundDrawablesRelative(new Sheet.Mark(this,"qr",PAPER,22),null,null,null);
        ticket.setCompoundDrawablesRelative(new Sheet.Mark(this,hasTicket?"check":"ticket",hasTicket?ROSE:INK,22),
                null,hasTicket ? new Sheet.Mark(this,"next",MUTED,18) : null,null);
        ticket.setGravity((hasTicket ? Gravity.START : Gravity.CENTER_HORIZONTAL) | Gravity.CENTER_VERTICAL);
        scan.setGravity(Gravity.CENTER);
        ticket.setText(hasTicket ? "Replace invitation" : "Choose ticket");
        personal.setEnabled(!importing);
        personal.setVisibility(hasTicket ? View.GONE : View.VISIBLE);
        action.setVisibility(first ? View.GONE : View.VISIBLE);
        ticket.setEnabled(!importing);
        action.setEnabled(!importing);
        action.setText(online() ? "Disconnect" : running ? "Cancel" : outdated ? "Enroll again" : ready ? "Connect" : "Join network");
        action.setAlpha(importing ? .5f : 1f);
        style(action, running ? 0xff35181f : RED, running ? ROSE : Color.WHITE, 0);
        more.setEnabled(!importing);
        if (online() && !value("exit").isEmpty())
            description.append("\nExit · " + value("exit") +
                    (prefs.getBoolean("exitBlocked",false) ? " (blocked)" : ""));
        message(blocked ? "The exit gateway is unavailable. Change it in VPN settings."
                : value("state").equals("error") && !outdated ? value("detail") : "");
        if (running && !online() && !value("detail").isEmpty() && !"Reconnecting".equals(value("detail"))) {
            description.setText(value("detail") + "\n" + value("server"));
        }
        peers.removeAllViews();

        peers.setVisibility(online() ? View.VISIBLE : View.GONE);
        if (!online()) return;
        device(peers, value("name"), value("address"), "This phone");
        try {
            JSONArray devices = new JSONArray(prefs.getString("peers", "[]"));
            for (int i=0; i<devices.length(); i++) {
                JSONObject peer = devices.optJSONObject(i);
                if (peer == null) continue;
                String path = peer.optString("path").split(" ", 2)[0];
                if (!path.isEmpty()) path = Character.toUpperCase(path.charAt(0)) + path.substring(1);
                device(peers, peer.optString("name"), peer.optString("address6"), path);
            }
        } catch (JSONException ignored) { /* Keep this phone visible. */ }
    }

    /** The name of this phone, with its mesh address on a line of its own. */
    private CharSequence ownAddress() {
        android.text.SpannableString text = new android.text.SpannableString(value("name") + "\n" + value("address"));
        text.setSpan(new android.text.style.RelativeSizeSpan(.875f), value("name").length() + 1, text.length(),
                android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return text;
    }

    private void showMeshes() {
        Sheet sheet = new Sheet(this, "Meshes");
        for (String id : MeshProfiles.ids(this)) {
            SharedPreferences saved = new MeshProfiles(getFilesDir(), id).settings(this);
            boolean selected = profile.id.equals(id);
            String detail = saved.getString("name", "");
            String address = saved.getString("server", "");
            if (!address.isEmpty() && !saved.getString("network", "").isEmpty())
                detail = detail.isEmpty() ? address : detail + " · " + address;
            if (selected && online()) detail = "Connected · " + detail;
            sheet.choice(MeshProfiles.label(saved), detail, selected, () -> {
                sheet.dismiss();
                if (!selected) requestSwitch(id);
            });
        }
        if (joined() || invite.exists() || new File(profile.home, "pending").exists())
            sheet.option("tile", "Add mesh", "", () -> {
                sheet.dismiss();
                requestSwitch(null);
            });
        sheet.show();
    }

    private Runnable afterDisconnect;

    private void requestSwitch(String id) {
        if (importing || afterDisconnect != null) return;
        if (!active()) {
            switchMesh(id);
            return;
        }
        Sheet confirm = new Sheet(this, "Disconnect from " + MeshProfiles.label(prefs) + "?");
        confirm.note("Android uses one VPN at a time. This mesh stays saved on your phone.");
        confirm.actions("Disconnect", () -> {
            if (!active()) { switchMesh(id); return; }
            afterDisconnect = () -> switchMesh(id);
            startService(new Intent(this, MeshService.class).setAction("disconnect"));
        });
        confirm.show();
    }

    private void switchMesh(String id) {
        if (isDestroyed() || isFinishing() || importing) return;
        if (active() || MeshService.running) {
            message("Wait for the VPN to disconnect, then try again.");
            return;
        }
        try {
            if (!joined() && invite.exists()) saveFields();
            boolean empty = !joined() && !invite.exists()
                    && !new File(profile.home, "pending").exists()
                    && !new File(profile.home, "personal").exists()
                    && !new File(profile.home, "device").exists();
            profile.select(this, empty, id);
            recreate();
        } catch (IOException e) {
            message("Couldn’t open this mesh. Try again.");
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putString("meshId", profile.id);
        super.onSaveInstanceState(state);
    }

    @Override protected void onRestoreInstanceState(Bundle state) {
        if (profile.id.equals(state.getString("meshId", ""))) super.onRestoreInstanceState(state);
    }

    private void pickTicket() {
        saveFields();
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), PICK);
    }

    private void invalid(EditText field,String reason) {
        TextView problem=(TextView)field.getTag();
        problem.setText(reason);
        problem.setVisibility(View.VISIBLE);
        problem.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        field.setActivated(true);
        field.requestFocus();
        problem.post(()->problem.requestRectangleOnScreen(new Rect(0,0,problem.getWidth(),problem.getHeight())));
    }

    private void saveFields() {
        prefs.edit().putString("server", server.getText().toString().trim())
                .putString("name", name.getText().toString().trim()).apply();
    }

    private boolean validServer(String s) {
        int pos = s.indexOf(':');
        if (pos < 1 || !android.util.Patterns.IP_ADDRESS.matcher(s.substring(0,pos)).matches()
                || s.substring(0,pos).indexOf('.') < 0) return false;
        try {
            int port = Integer.parseInt(s.substring(pos+1));
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException e) { return false; }
    }

    private void connect() {
        if (active()) {
            startService(new Intent(this, MeshService.class).setAction("disconnect"));
            return;
        }
        if (MeshProfiles.outdated(prefs)) { confirmEnrollAgain(); return; }
        if (!joined()) {
            saveFields();
            if (!validServer(value("server"))) {
                invalid(server,"Enter an IPv4 address and port, such as 192.0.2.1:51820.");
                return;
            }
            if (!value("name").matches("[a-zA-Z0-9-]{1,63}")) {
                invalid(name,"Use 1 to 63 letters, digits or hyphens.");
                return;
            }
            if (!invite.isFile()) { message("Choose a .ticket file to join this network."); return; }
        }
        getSystemService(android.view.inputmethod.InputMethodManager.class)
                .hideSoftInputFromWindow(action.getWindowToken(),0);
        scroll.scrollTo(0,0);
        Intent request = VpnService.prepare(this);
        if (request != null) startActivityForResult(request, VPN);
        else startMesh();
    }

    private void startMesh() {
        if (active()) return;
        try {
            startForegroundService(new Intent(this, MeshService.class).setAction("connect"));
        } catch (RuntimeException e) { message("Couldn’t start the VPN. Try connecting again."); }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == EXPORT_CARD || request == IMPORT_PROFILE) {
            if (result == RESULT_OK && data != null && data.getData()!=null)
                handlePersonal(request,data.getData());
        } else if (Enrollment.handles(request)) {
            try {
                Enrollment qr = Enrollment.result(request, result, data);
                if (qr == null || !canEnroll() || importing) return;
                if (qr.policy!=null) {
                    if (android.os.Build.VERSION.SDK_INT < 29) {
                        message("This invitation needs Android 10 or later. Ask your admin for a device profile.");
                        return;
                    }
                    Sheet consent = new Sheet(this,"Join this network?");
                    consent.note(qr.policy.host());
                    consent.note("This service will register this phone using its public keys. Only join an invitation from a trusted admin.");
                    if (joined()) consent.note("Joining replaces your current guest connection.");
                    consent.actions("Join",()->claim(qr.policy));
                    consent.show();
                    return;
                }
                if (joined()) {
                    message("Choose a device invitation to replace guest access.");
                    return;
                }
                File tmp = new File(profile.home, "invite.tmp");
                try {
                    Files.write(tmp.toPath(), qr.ticket);
                    if (!tmp.renameTo(invite)) throw new IOException();
                } finally { tmp.delete(); }
                server.setText(qr.server);
                if ("android".contentEquals(name.getText()))
                    name.setText("android-" + java.util.UUID.randomUUID().toString().substring(0, 6));
                saveFields();
                render();
                message("");
            } catch (IllegalArgumentException | IOException e) {
                message("Choose a valid Blood Mesh invitation QR code.");
            }
        } else if (request == VPN) {
            if (result == RESULT_OK) startMesh();
            else message("Allow the VPN connection to use Blood Mesh.");
        } else if (request == PICK && result == RESULT_OK && data != null && data.getData() != null) {
            importTicket(data.getData());
        }
    }

    private void personalAccess() {
        if (!canEnroll()) { message("Disconnect before requesting permanent access."); return; }
        try {
            enrollment.resumePending();
        } catch (IOException e) {
            message("Couldn’t recover the pending profile. Forget this network and request a new device card.");
            return;
        }
        Sheet sheet = new Sheet(this,"Permanent access");
        if (joined()) sheet.option("qr","Scan invitation","Register this phone",()->{
            sheet.dismiss();
            Enrollment.scan(this);
        });
        sheet.note("For manual approval, send your device card to the admin. They’ll return a profile for this phone.");
        sheet.option("phone","Save device card","",()->{
            sheet.dismiss();
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE,"phone.card"),EXPORT_CARD);
        });
        if (new File(profile.home,"pending/device.key").isFile())
            sheet.option("check","Import approved profile","Choose a .bloodmesh file",()->{
                sheet.dismiss();
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),IMPORT_PROFILE);
            });
        sheet.show();
    }

    private boolean canEnroll() {
        return !active() && !MeshService.running && !prefs.getBoolean("personal",false)
                && !isDestroyed() && !isFinishing();
    }

    private void handlePersonal(int request, Uri uri) {
        if (!canEnroll() || importing || !"content".equals(uri.getScheme())) return;
        importing = true;
        render();
        new Thread(()->{
            Runnable done;
            try {
                if (request==EXPORT_CARD) {
                    byte[] card = enrollment.card();
                    try (OutputStream out = getContentResolver().openOutputStream(uri,"wt")) {
                        if (out==null) throw new IOException();
                        out.write(card);
                    }
                    done = ()->{
                        Sheet saved = new Sheet(this,"Device card saved");
                        saved.note("Send the file to your admin. Compare this code with them over a separate channel before approval.");
                        saved.note(Personal.fingerprint(card));
                        saved.show();
                    };
                } else {
                    byte[] raw;
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        raw = Personal.read(in,Personal.LIMIT);
                    }
                    Personal.Approval approval = enrollment.verify(raw);
                    done = ()->confirmProfile(approval);
                }
            } catch (Exception e) {
                done = ()->message(request==EXPORT_CARD ? "Couldn’t save the card. Choose another location."
                        : "Couldn’t verify this profile. Ask your admin for the file approved for this phone.");
            }
            Runnable result = done;
            runOnUiThread(()->{
                importing = false;
                if (isDestroyed() || isFinishing()) return;
                render();
                if (canEnroll()) result.run();
            });
        },"personal-enrollment").start();
    }

    private void claim(Policy policy) {
        if (!canEnroll() || importing) return;
        importing = true;
        render();
        description.setText(getString(R.string.registering_device,policy.host()));
        new Thread(()->{
            Runnable done;
            try {
                enrollment.resumePending();
                String card=new String(enrollment.card(),java.nio.charset.StandardCharsets.US_ASCII).trim();
                byte[] profile=policy.post(card);
                Personal.Approval approval;
                try {
                    approval=enrollment.verify(profile);
                } catch (Exception e) {
                    throw new java.security.GeneralSecurityException();
                }
                done=()->activate(approval);
            } catch (Policy.Refusal e) {
                done=e.retry ? ()->retryClaim(policy)
                        : ()->message("This invitation is invalid, expired or already used. Ask your admin for a new one.");
            } catch (javax.net.ssl.SSLException | java.security.GeneralSecurityException e) {
                done=()->message("Couldn’t verify the enrollment service or profile. Check the invitation with your admin.");
            } catch (Exception e) {
                done=()->retryClaim(policy);
            }
            Runnable result=done;
            runOnUiThread(()->{
                importing=false;
                if (isDestroyed() || isFinishing()) return;
                render();
                if (canEnroll()) result.run();
            });
        },"device-enrollment").start();
    }

    private void retryClaim(Policy policy) {
        Sheet retry=new Sheet(this,"Registration interrupted");
        retry.note("Check your connection to " + policy.host() + ". Retrying uses the same device keys.");
        retry.actions("Try again",()->claim(policy));
        retry.show();
    }

    private void confirmProfile(Personal.Approval approval) {
        Sheet confirm = new Sheet(this,"Join as " + approval.name + "?");
        confirm.note("Server " + approval.server + "\nDevice address " + approval.ip);
        confirm.note("Confirm this code with your admin over a separate channel before joining.");
        confirm.note(approval.code);
        if (joined()) confirm.note("Permanent access replaces your current guest connection.");
        confirm.actions("Join",()->activate(approval));
        confirm.show();
    }

    private void activate(Personal.Approval approval) {
        if (!canEnroll()) return;
        try {
            enrollment.accept(approval);
            if (!prefs.edit().remove("exit").remove("network").remove("exitBlocked")
                    .remove("peers").remove("detail").remove("state").putBoolean("wanted",false)
                    .putBoolean("joined",true).putBoolean("personal",true)
                    .putString("name",approval.name).putString("address",approval.ip)
                    .putString("server",approval.server).commit()) throw new IOException();
        } catch (IOException e) {
            message("Couldn’t save this profile. Open the invitation again.");
            return;
        }
        try {
            delete(invite);
            delete(new File(profile.home,"device"));
        } catch (IOException e) {
            message("Profile saved. Forget this network to remove old guest files.");
            return;
        }
        render();
        connect();
    }

    private void importTicket(Uri uri) {
        importing = true;
        render();
        new Thread(() -> {
            boolean ok = false;
            File temp = new File(profile.home, "invite.tmp");
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null || !"content".equals(uri.getScheme())) throw new IOException();
                Files.write(temp.toPath(), Enrollment.readTicket(in));
                ok = temp.renameTo(invite);
            } catch (IOException | RuntimeException ignored) {
                ok = false;
            } finally { temp.delete(); }
            boolean success = ok;
            runOnUiThread(() -> {
                importing = false;
                render();
                message(success ? "" : "Couldn’t import this ticket. Choose a Blood Mesh .ticket file.");
            });
        }, "ticket-import").start();
    }

    /** Keeps the server, the device name and the VPN settings of this mesh. */
    private void confirmEnrollAgain() {
        Sheet confirm = new Sheet(this,"Enroll again?");
        confirm.note("This deletes the old keys on this phone. You need a new invitation to join.");
        confirm.actions("Enroll again", () -> {
            if (active() || importing || MeshService.running) return;
            try {
                delete(new File(profile.home, "device"));
                delete(invite);
                if (!prefs.edit().remove("joined").remove("address").remove("network").remove("routes").remove("exit")
                        .remove("state").remove("detail").commit()) throw new IOException();
                recreate();
            } catch (IOException e) { message("Couldn’t remove the old keys. Try again."); }
        });
        confirm.show();
    }

    private void confirmForget() {
        Sheet confirm = new Sheet(this,"Forget network?");
        confirm.note("This deletes the keys and ticket on this phone. Joining again requires a new invitation.");
        confirm.actions("Forget", () -> {
            if (active() || importing || MeshService.running) return;
            try {
                delete(new File(profile.home, "device"));
                delete(new File(profile.home, "pending"));
                delete(new File(profile.home, "personal"));
                delete(invite);
                if (!prefs.edit().clear().commit()) throw new IOException();
                profile.select(this, true, null);
                recreate();
            } catch (IOException e) { message("Couldn’t remove the saved keys. Try again."); }
        });
        confirm.show();
    }

    private void delete(File file) throws IOException {
        if (file.isDirectory() && !Files.isSymbolicLink(file.toPath())) {
            File[] files = file.listFiles();
            if (files == null) throw new IOException();
            for (File child : files) delete(child);
        }
        Files.deleteIfExists(file.toPath());
    }
}

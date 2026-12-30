package eu.bloodmesh;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import java.io.*;
import java.util.UUID;
import org.json.JSONObject;

public final class MeshService extends VpnService {
    static volatile boolean running;
    @Override public void onCreate() {
        super.onCreate();
        running = true;
    }
    private SharedPreferences prefs;
    private volatile Process engine;
    private volatile LocalServerSocket listener;
    private volatile ParcelFileDescriptor vpn;
    private volatile boolean stopping;
    private Thread worker;
    private File dir, home;

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (prefs == null) {
            MeshProfiles profile = MeshProfiles.current(this);
            prefs = profile.settings(this);
            home = profile.home;
        }
        String action = intent == null ? "restore" : intent.getAction();
        if ("disconnect".equals(action) || ("restore".equals(action) &&
                !(prefs.getBoolean("joined",false) && prefs.getBoolean("wanted",false)))) {
            prefs.edit().putBoolean("wanted",false).apply();
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if ("reload".equals(action)) revision.incrementAndGet();
        if (worker != null || stopping) return START_STICKY;
        if (!"connect".equals(action) && !"restore".equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        prefs.edit().putBoolean("wanted",true).apply();
        dir = new File(home, prefs.getBoolean("personal",false) ? "personal" : "device");
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel("vpn", "VPN connection", NotificationManager.IMPORTANCE_LOW));
        notifyState("Connecting");
        state("connecting", "Starting secure connection");
        connectivity = getSystemService(ConnectivityManager.class);
        underlying = connectivity.getActiveNetwork();
        connectivity.registerDefaultNetworkCallback(callback);
        worker = new Thread(this::connect, "mesh");
        worker.start();
        return START_STICKY;
    }

    private ConnectivityManager connectivity;
    private volatile Network underlying;
    private final java.util.concurrent.atomic.AtomicLong revision = new java.util.concurrent.atomic.AtomicLong();
    private volatile MeshDns resolver;
    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) { changed(network); }
        @Override public void onLost(Network network) {
            if (network.equals(underlying)) changed(null);
        }
        private void changed(Network network) {
            if (stopping || java.util.Objects.equals(underlying,network)) return;
            underlying = network;
            MeshDns dns = resolver;
            if (dns != null) dns.setNetwork(network);
            revision.incrementAndGet();
        }
    };

    private void notifyState(String text) {
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class),
            PendingIntent.FLAG_IMMUTABLE);
        startForeground(1, new Notification.Builder(this,"vpn")
            .setSmallIcon(R.drawable.vpn).setContentTitle("Blood Mesh")
            .setContentText(text).setContentIntent(open).setOngoing(true).build());
    }

    private synchronized void state(String value, String detail) {
        if (stopping) return;
        prefs.edit().putString("state", value).putString("detail", detail)
            .putString("peers","[]").remove("connectedAt").apply();
        MeshTile.refresh(this);
    }

    private synchronized Process launch(String... args) throws Exception {
        if (stopping) throw new InterruptedException();
        java.util.List<String> cmd = new java.util.ArrayList<>();
        cmd.add(getApplicationInfo().nativeLibraryDir + "/libmesh.so");
        java.util.Collections.addAll(cmd,args);
        ProcessBuilder pb = new ProcessBuilder(cmd).directory(home);
        pb.redirectError(new File("/dev/null"));
        return engine = pb.start();
    }

    private String join(String server) throws Exception {
        if (prefs.getBoolean("joined",false)) return prefs.getString("address","");
        File ticket = new File(home,"invite");
        Process p = launch("join",dir.getPath(),server,ticket.getPath(),prefs.getString("name",""));
        String line;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            line = in.readLine();
        }
        String ip = MeshAddresses.joined(p.waitFor()==0 ? line : null);
        if (!prefs.edit().putString("address",ip).putBoolean("joined",true).commit())
            throw new IOException("Could not save the device");
        ticket.delete();
        return ip;
    }

    /** Asks the engine which addresses the next `mesh up` will use. The VPN needs them before that starts. */
    private MeshAddresses addresses() throws Exception {
        Process p = launch("addresses",dir.getPath());
        String line;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            line = in.readLine();
        }
        return MeshAddresses.parse(p.waitFor()==0 ? line : null);
    }

    private JSONObject readStatus() throws Exception {
        try (LocalSocket sock = new LocalSocket()) {
            sock.connect(new LocalSocketAddress(new File(dir,"control").getPath(),
                LocalSocketAddress.Namespace.FILESYSTEM));
            sock.setSoTimeout(2000);
            sock.getOutputStream().write("json\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            return new JSONObject(new BufferedReader(new InputStreamReader(sock.getInputStream())).readLine());
        }
    }

    private void connect() {
        int delay = 1;
        try {
            if (MeshProfiles.outdated(prefs)) {
                prefs.edit().putBoolean("wanted",false).apply();
                state("error","Enroll again with a new invitation.");
                return;
            }
            while (!stopping) {
                long generation = revision.get();
                String mode = prefs.getString("transport","auto");
                String server = prefs.getString("server","");
                try (TcpFallback proxy = "udp".equals(mode) ? null :
                        TcpFallback.start(this,server,"tcp".equals(mode))) {
                    String endpoint = proxy == null ? server : proxy.endpoint();
                    String ip = join(endpoint);
                    startTunnel(addresses(),endpoint);
                    monitor(ip,generation,proxy);
                    delay = 1;
                } catch (Exception e) {
                    if (stopping) return;
                    if (!prefs.getBoolean("joined",false) || VpnService.prepare(this)!=null) {
                        prefs.edit().putBoolean("wanted",false).apply();
                        state("error",e instanceof IOException ? e.getMessage() : "Could not start VPN");
                        return;
                    }
                    state("connecting","Retrying in " + delay + " s");
                    notifyState("Reconnecting");
                    for (int i=0; i<delay && !stopping && revision.get()==generation; i++) Thread.sleep(1000);
                    delay = Math.min(30,delay*2);
                } finally {
                    closeSession();
                }
                state("connecting","Reconnecting");
            }
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        } finally {
            if (!stopping) {
                shutdown();
                stopSelf();
            }
        }
    }

    private void startTunnel(MeshAddresses own,String endpoint) throws Exception {
        String channel = UUID.randomUUID().toString();
        String exit = prefs.getString("exit","");
        boolean full = !exit.isEmpty(), dns = prefs.getBoolean("dns",true);
        Builder builder = new Builder().setSession("Blood Mesh").setMtu(1280)
                .addAddress(own.mesh,128).addRoute(own.meshNet,48)
                .addAddress(own.standIn,32).addRoute(own.standInNet,16)
                .addDisallowedApplication(getPackageName());
        // An exit carries IPv4 only. The engine drops other IPv6 traffic, so none of it goes around the exit.
        if (full) builder.addRoute("0.0.0.0",0).addRoute("::",0);
        if (dns || full) builder.addDnsServer(full ? "1.1.1.1" : own.resolver());
        for (String app : prefs.getStringSet("excludedApps",java.util.Collections.emptySet())) {
            try { builder.addDisallowedApplication(app); }
            catch (android.content.pm.PackageManager.NameNotFoundException ignored) {}
        }
        java.nio.file.Files.write(new File(dir,"exit").toPath(),
                exit.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        synchronized (this) {
            if (stopping) throw new InterruptedException();
            // Keep the previous TUN and its routes until Android replaces it.
            ParcelFileDescriptor next = builder.establish();
            if (next==null) throw new IOException("VPN permission required");
            ParcelFileDescriptor old = vpn;
            vpn = next;
            if (old!=null) old.close();
            listener = new LocalServerSocket(channel);
            launch("up",dir.getPath(),endpoint,"fd:vpn:"+channel);
        }
        android.system.StructPollfd poll = new android.system.StructPollfd();
        poll.fd = listener.getFileDescriptor();
        poll.events = (short) android.system.OsConstants.POLLIN;
        if (Os.poll(new android.system.StructPollfd[]{poll},5000)<1)
            throw new IOException("Tunnel engine did not start");
        LocalSocket handoff = listener.accept();
        try {
            if (handoff.getPeerCredentials().getUid()!=android.os.Process.myUid())
                throw new IOException("Invalid tunnel owner");
            handoff.setFileDescriptorsForSend(new FileDescriptor[]{vpn.getFileDescriptor()});
            handoff.getOutputStream().write(!dns ? 1 : full ? 3 : 2);
            if (dns && !full) {
                resolver = new MeshDns(underlying,handoff,vpn);
                handoff = null;
            }
        } finally {
            if (handoff!=null) handoff.close();
            listener.close();
        }
    }

    private void monitor(String ip,long generation,TcpFallback proxy) throws Exception {
        int failures = 0;
        boolean online = false;
        long waiting = android.os.SystemClock.elapsedRealtime();
        while (!stopping && generation==revision.get() && engine.isAlive() && (proxy==null || proxy.isAlive())) {
            JSONObject status;
            try { status = readStatus(); failures=0; }
            catch (Exception e) {
                if (++failures>12) throw new IOException("Tunnel status unavailable");
                Thread.sleep(250);
                continue;
            }
            boolean ready = status.getBoolean("server_connected");
            boolean blocked = status.optBoolean("exit_blocked");
            long now = android.os.SystemClock.elapsedRealtime();
            if (ready) waiting=now;
            else if (now-waiting>45000) throw new IOException("Server unreachable");
            synchronized (this) {
                if (stopping) return;
                SharedPreferences.Editor edit = prefs.edit();
                if (online != ready || prefs.getBoolean("exitBlocked",false)!=blocked) {
                    notifyState(!ready ? "Reconnecting" : blocked ? "Exit blocked" : "Connected · " + status.getString("network") + " · " + ip);
                    if (ready && !online) edit.putLong("connectedAt",System.currentTimeMillis());
                    if (!ready) edit.remove("connectedAt");
                }
                boolean changed = online!=ready;
                online = ready;
                edit.putString("state",ready?"connected":"connecting")
                    .putString("detail",ready?(blocked?"Exit blocked":"Connected"):"Waiting for server")
                    .putString("network",status.getString("network"))
                    .putString("routes",status.getJSONArray("routes").toString())
                    .putBoolean("exitBlocked",blocked)
                    .putString("activeTransport",proxy==null?"udp":proxy.transport())
                    .putString("peers",status.getJSONArray("peers").toString()).apply();
                if (changed) MeshTile.refresh(this);
            }
            Thread.sleep(1000);
        }
        if (!stopping && generation==revision.get()) throw new IOException("Tunnel stopped");
    }

    private void closeSession() {
        if (resolver!=null) { resolver.close(); resolver=null; }
        try { if (listener!=null) listener.close(); } catch(IOException ignored) {}
        if (engine!=null) {
            engine.destroyForcibly();
            try { engine.waitFor(2,java.util.concurrent.TimeUnit.SECONDS); }
            catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        }
    }

    // Android holds a binding until the VPN descriptor closes.
    private synchronized void shutdown() {
        if (stopping) return;
        stopping=true;
        running=false;
        if (connectivity!=null) connectivity.unregisterNetworkCallback(callback);
        MeshTile.refresh(this);
        if (engine!=null) engine.destroyForcibly();
        if (worker!=null) worker.interrupt();
        try { if (listener!=null) listener.close(); } catch(IOException ignored) {}
        try { if (vpn!=null) vpn.close(); } catch(IOException ignored) {}
        if (prefs!=null && !"error".equals(prefs.getString("state","")))
            prefs.edit().putString("state","offline").putString("detail","").putString("peers","[]")
                    .remove("connectedAt").remove("activeTransport").remove("exitBlocked").apply();
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    @Override public void onRevoke() {
        if (prefs!=null) prefs.edit().putBoolean("wanted",false).apply();
        shutdown();
        stopSelf();
    }

    @Override public void onDestroy() {
        shutdown();
        super.onDestroy();
    }
}

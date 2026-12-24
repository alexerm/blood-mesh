package eu.bloodmesh;

import android.net.DnsResolver;
import android.net.LocalSocket;
import android.net.Network;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Forwards public DNS requests received from the native engine to Android's resolver. */
final class MeshDns implements AutoCloseable {
    private static final int MAX_PACKET = 65535;
    private static final int MAX_REPLY = 1252; // IPv4 and UDP headers within the VPN MTU.
    private volatile Network network;
    private final LocalSocket handoff;
    private final ParcelFileDescriptor vpn;
    private final ThreadPoolExecutor workers = new ThreadPoolExecutor(4, 4, 0, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(128));
    private final Set<CancellationSignal> pending = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private volatile boolean closed;

    MeshDns(Network network, LocalSocket handoff, ParcelFileDescriptor vpn) throws IOException {
        this.network = network;
        this.handoff = handoff;
        this.vpn = vpn;
        DataInputStream input = new DataInputStream(handoff.getInputStream());
        Thread reader = new Thread(() -> read(input), "mesh-dns-reader");
        reader.setDaemon(true);
        reader.start();
    }

    private void read(DataInputStream input) {
        try {
            while (!closed) {
                int size = input.readUnsignedShort();
                if (size < 40 || size > MAX_PACKET) break;
                byte[] packet = new byte[size];
                input.readFully(packet);
                try { workers.execute(() -> handle(packet)); }
                catch (RejectedExecutionException e) { handleFailure(packet); }
            }
        } catch (EOFException ignored) {
        } catch (IOException e) {
            if (!closed) android.util.Log.w("MeshDns", "DNS bridge closed", e);
        } finally { close(); }
    }

    private void handle(byte[] packet) {
        Question q = Question.parse(packet);
        if (q == null) return;
        byte[] response = null;
        Network current = network;
        if (!q.mesh && current != null) {
            if (Build.VERSION.SDK_INT >= 29) response = rawQuery(current, q.message);
            else response = legacyQuery(current, q);
        }
        if (response == null) response = error(q, q.mesh ? 5 : 2);
        if (response.length > MAX_REPLY) response = truncated(q);
        write(packet, q, response);
    }

    private void handleFailure(byte[] packet) {
        Question q = Question.parse(packet);
        if (q != null) write(packet, q, error(q, q.mesh ? 5 : 2));
    }

    @android.annotation.TargetApi(29)
    private byte[] rawQuery(Network network, byte[] message) {
        CancellationSignal cancel = new CancellationSignal();
        pending.add(cancel);
        if (closed) { pending.remove(cancel); return null; }
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<byte[]> answer = new AtomicReference<>();
        try {
            DnsResolver.getInstance().rawQuery(network, message, DnsResolver.FLAG_EMPTY, Runnable::run, cancel,
                new DnsResolver.Callback<byte[]>() {
                    @Override public void onAnswer(byte[] result, int rcode) {
                        if (result != null && result.length >= 12) answer.set(result);
                        done.countDown();
                    }
                    @Override public void onError(DnsResolver.DnsException e) { done.countDown(); }
                });
            if (!done.await(5, TimeUnit.SECONDS)) cancel.cancel();
        } catch (RuntimeException e) {
            android.util.Log.w("MeshDns", "Resolver query failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cancel.cancel();
        } finally { pending.remove(cancel); }
        byte[] result = answer.get();
        if (result != null) { result[0] = message[0]; result[1] = message[1]; }
        return result;
    }

    private byte[] legacyQuery(Network network, Question q) {
        if (q.type != 1 && q.type != 28) return error(q, 4);
        try {
            InetAddress[] addresses = network.getAllByName(q.name + ".");
            ByteArrayOutputStream out = header(q, 0);
            int count = 0;
            for (InetAddress address : addresses) {
                byte[] ip = address.getAddress();
                if (ip.length != (q.type == 1 ? 4 : 16)) continue;
                if (out.size() + 12 + ip.length > MAX_REPLY) return truncated(q);
                out.write(0xc0); out.write(0x0c);
                put16(out, q.type); put16(out, 1);
                out.write(0); out.write(0); out.write(0); out.write(5);
                put16(out, ip.length); out.write(ip, 0, ip.length);
                count++;
            }
            byte[] result = out.toByteArray();
            result[6] = (byte)(count >> 8); result[7] = (byte)count;
            return result;
        } catch (IOException | RuntimeException e) { return null; }
    }

    private static ByteArrayOutputStream header(Question q, int rcode) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] m = q.message;
        out.write(m[0]); out.write(m[1]);
        out.write(0x80 | (m[2] & 1)); out.write(0x80 | rcode);
        put16(out, 1); put16(out, 0); put16(out, 0); put16(out, 0);
        out.write(m, 12, q.end - 12);
        return out;
    }

    private static byte[] error(Question q, int code) { return header(q, code).toByteArray(); }
    private static byte[] truncated(Question q) {
        byte[] m = header(q, 0).toByteArray();
        m[2] |= 2;
        return m;
    }
    private static void put16(ByteArrayOutputStream out, int n) { out.write(n >> 8); out.write(n); }
    private static int u16(byte[] b, int i) { return (b[i] & 255) << 8 | (b[i + 1] & 255); }

    private void write(byte[] request, Question q, byte[] response) {
        if (closed) return;
        int length = 28 + response.length;
        byte[] packet = new byte[length];
        packet[0] = 0x45; packet[2] = (byte)(length >> 8); packet[3] = (byte)length;
        packet[8] = 64; packet[9] = 17;
        System.arraycopy(request, 16, packet, 12, 4);
        System.arraycopy(request, 12, packet, 16, 4);
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += u16(packet, i);
        while ((sum >> 16) != 0) sum = (sum & 65535) + (sum >> 16);
        sum = ~sum & 65535; packet[10] = (byte)(sum >> 8); packet[11] = (byte)sum;
        packet[20] = 0; packet[21] = 53;
        packet[22] = request[q.ipHeader]; packet[23] = request[q.ipHeader + 1];
        int udpSize = length - 20; packet[24] = (byte)(udpSize >> 8); packet[25] = (byte)udpSize;
        System.arraycopy(response, 0, packet, 28, response.length);
        synchronized (vpn) {
            if (closed) return;
            try { Os.write(vpn.getFileDescriptor(), packet, 0, packet.length); }
            catch (Exception e) { if (!closed) android.util.Log.w("MeshDns", "DNS reply failed", e); }
        }
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        try { handoff.close(); } catch (IOException ignored) {}
        for (CancellationSignal signal : pending) signal.cancel();
        workers.shutdownNow();
    }

    void setNetwork(Network network) { this.network = network; }

    static final class Question {
        final byte[] message;
        final int ipHeader, end, type;
        final String name;
        final boolean mesh;
        private Question(byte[] message, int ipHeader, int end, int type, String name, boolean mesh) {
            this.message = message; this.ipHeader = ipHeader; this.end = end;
            this.type = type; this.name = name; this.mesh = mesh;
        }
        static Question parse(byte[] packet) {
            if (packet.length < 40 || (packet[0] & 255) != 0x45 || packet[9] != 17 ||
                u16(packet, 2) != packet.length || (u16(packet, 6) & 0x3fff) != 0) return null;
            int ip = 20;
            if (u16(packet, ip + 2) != 53 || u16(packet, ip + 4) != packet.length - ip) return null;
            byte[] m = Arrays.copyOfRange(packet, ip + 8, packet.length);
            if (m.length < 17 || (m[2] & 0xf8) != 0 || u16(m, 4) != 1 ||
                u16(m, 6) != 0 || u16(m, 8) != 0) return null;
            int pos = 12;
            StringBuilder name = new StringBuilder();
            boolean mesh = false;
            while (true) {
                if (pos >= m.length) return null;
                int n = m[pos++] & 255;
                if (n == 0) break;
                if (n > 63 || pos + n > m.length || pos + n - 12 > 254) return null;
                for (int i = pos; i < pos + n; i++) {
                    int c = m[i] & 255;
                    if (c <= 32 || c >= 127 || c == '.' || c == '\\') return null;
                }
                if (name.length() != 0) name.append('.');
                String label = new String(m, pos, n, StandardCharsets.US_ASCII);
                name.append(label);
                mesh = label.equalsIgnoreCase("mesh");
                pos += n;
            }
            if (name.length() == 0 || pos + 4 > m.length || u16(m, pos + 2) != 1) return null;
            int end = pos + 4;
            int additional = u16(m, 10);
            if (additional > 1) return null;
            if (additional == 0 && end != m.length) return null;
            if (additional == 1 && (end + 11 > m.length || m[end] != 0 ||
                u16(m, end + 1) != 41 || end + 11 + u16(m, end + 9) != m.length)) return null;
            return new Question(m, ip, end, u16(m, pos), name.toString(), mesh);
        }
    }
}

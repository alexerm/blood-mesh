package eu.bloodmesh;

import android.content.Context;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Owns the native fallback process and its loopback endpoint. */
public final class TcpFallback implements AutoCloseable {
    private final Process process;
    private final String endpoint;
    private final java.util.concurrent.atomic.AtomicReference<String> transport;

    private TcpFallback(Process process, int port, java.util.concurrent.atomic.AtomicReference<String> transport) {
        this.process = process;
        this.endpoint = "127.0.0.1:" + port;
        this.transport = transport;
    }

    public static TcpFallback start(Context context, String server) throws IOException {
        return start(context, server, false);
    }

    public static TcpFallback start(Context context, String server, boolean forceTcp) throws IOException {
        if (server == null) throw new IOException("Invalid server address");
        int colon = server.indexOf(':');
        if (colon < 1 || colon != server.lastIndexOf(':')) throw new IOException("Invalid server address");
        String host = server.substring(0, colon);
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) throw new IOException("Expected an IPv4 server address");
        for (String part : parts) parseNumber(part, 255, true);
        int udpPort = parseNumber(server.substring(colon + 1), 65535, false);

        IOException failure = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            int port;
            try (DatagramSocket socket = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
                port = socket.getLocalPort();
            }
            ProcessBuilder builder = new ProcessBuilder(
                context.getApplicationInfo().nativeLibraryDir + "/libmesh.so", "fallback", "client",
                host, "443", Integer.toString(udpPort), Integer.toString(port))
                .directory(context.getFilesDir()).redirectErrorStream(true);
            builder.environment().put("BM_FALLBACK_FORCE_TCP", forceTcp ? "1" : "0");
            builder.environment().put("BM_ANDROID_PARENT", "1");
            Process process = builder.start();
            CountDownLatch ready = new CountDownLatch(1);
            AtomicBoolean listening = new AtomicBoolean();
            java.util.concurrent.atomic.AtomicReference<String> transport =
                new java.util.concurrent.atomic.AtomicReference<>("tcp");
            String expected = "fallback client listening on 127.0.0.1:" + port;
            Thread output = new Thread(() -> {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        if (expected.equals(line)) {
                            listening.set(true);
                            ready.countDown();
                        }
                        if ("fallback: TCP".equals(line)) transport.set("tcp");
                        if ("fallback: UDP".equals(line)) transport.set("udp");
                    }
                } catch (IOException ignored) {
                } finally {
                    ready.countDown();
                }
            }, "mesh-fallback-output");
            output.setDaemon(true);
            output.start();
            try {
                if (ready.await(5, TimeUnit.SECONDS) && listening.get() && process.isAlive())
                    return new TcpFallback(process, port, transport);
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted while starting fallback", e);
            }
            process.destroyForcibly();
            failure = new IOException("Fallback failed to start");
        }
        throw failure;
    }

    private static int parseNumber(String value, int max, boolean allowZero) throws IOException {
        if (value.isEmpty() || (value.length() > 1 && value.charAt(0) == '0'))
            throw new IOException("Invalid server address");
        int result = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9' || result > (max - (c - '0')) / 10)
                throw new IOException("Invalid server address");
            result = result * 10 + c - '0';
        }
        if (!allowZero && result == 0) throw new IOException("Invalid server address");
        return result;
    }

    public String endpoint() { return endpoint; }
    public String transport() { return transport.get(); }
    public boolean isAlive() { return process.isAlive(); }
    @Override public void close() { process.destroyForcibly(); }
}

package eu.bloodmesh;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.concurrent.TimeUnit;

/** The native engine owns key derivation, signature validation and signed device lookup. */
final class Personal {
    static final int LIMIT = 1024 * 1024;
    private final File home, pending;
    private final String mesh;
    private static Approval verified;

    Personal(File home, String mesh) {
        this.home = home;
        this.mesh = mesh;
        pending = new File(home,"pending");
    }

    static String run(String mesh, File home, String... args) throws Exception {
        ArrayList<String> cmd = new ArrayList<>();
        cmd.add(mesh);
        Collections.addAll(cmd,args);
        Process p = new ProcessBuilder(cmd).directory(home).redirectError(new File("/dev/null")).start();
        try (InputStream out = p.getInputStream()) {
            if (!p.waitFor(15,TimeUnit.SECONDS) || p.exitValue() != 0) throw new IOException();
            return new String(read(out,1024),StandardCharsets.US_ASCII).trim();
        } finally { p.destroy(); }
    }

    static byte[] read(InputStream src,int limit) throws IOException {
        if (src == null) throw new IOException();
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int n;
        while ((n = src.read(chunk)) != -1) {
            if (n <= 0 || data.size() + n > limit) throw new IOException();
            data.write(chunk,0,n);
        }
        return data.toByteArray();
    }

    static String fingerprint(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder hex = new StringBuilder();
            for (int i=0;i<8;i++) hex.append(String.format(java.util.Locale.ROOT,"%02x",digest[i]));
            return hex.toString();
        } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }

    byte[] card() throws Exception {
        synchronized (Personal.class) {
            String cmd = new File(pending,"device.key").exists() ? "card" : "keygen";
            String card = run(mesh,home,cmd,pending.getPath());
            if (!card.matches("[a-fA-F0-9]{128}")) throw new IOException();
            return (card+"\n").getBytes(StandardCharsets.US_ASCII);
        }
    }

    static final class Approval {
        final String ip,name,server,code;
        private Approval(String ip, String name, String server, String code) {
            this.ip=ip;
            this.name=name;
            this.server=server;
            this.code=code;
        }
    }

    Approval verify(byte[] raw) throws Exception {
        if (raw.length > LIMIT) throw new IOException();
        // This envelope is flat. Reject recursive input before passing it to Android's JSON parser.
        String text = new String(raw,StandardCharsets.UTF_8).trim();
        if (!text.startsWith("{") || !text.endsWith("}") || text.indexOf('{',1)!=-1
                || text.indexOf('[')!=-1 || text.indexOf('}')!=text.length()-1) throw new IOException();
        try {
            JSONObject profile = new JSONObject(text);
            if (profile.length()!=4 || !Integer.valueOf(1).equals(profile.get("version"))) throw new IOException();
            String server = profile.getString("server");
            String[] parts = server.split(":",-1);
            if (parts.length!=2 || !validIp(parts[0]) || !parts[1].matches("[1-9][0-9]{0,4}")
                    || Integer.parseInt(parts[1])>65535) throw new IOException();
            byte[] admin = Base64.getDecoder().decode(profile.getString("admin"));
            byte[] map = Base64.getDecoder().decode(profile.getString("map"));
            if (admin.length!=2624 || map.length==0) throw new IOException();
            synchronized (Personal.class) {
                verified = null;
                if (!new File(pending,"device.key").isFile()) throw new IOException();
                Files.write(new File(pending,"admin.pub").toPath(),admin);
                Files.write(new File(pending,"network.map").toPath(),map);
                String[] identity = run(mesh,home,"identity",pending.getPath()).split(" ",-1);
                if (identity.length!=2 || !MeshAddresses.isMesh(identity[0]) || !identity[1].matches("[a-zA-Z0-9-]{1,63}"))
                    throw new IOException();
                return verified = new Approval(identity[0],identity[1],server,fingerprint(raw));
            }
        } catch (JSONException | IllegalArgumentException e) { throw new IOException(e); }
    }

    // A crash between moving the directory and saving preferences leaves an unselected profile.
    void resumePending() throws IOException {
        synchronized (Personal.class) {
            File personal = new File(home,"personal");
            if (personal.exists()) Files.move(personal.toPath(),pending.toPath());
        }
    }

    // Only the exact profile the user reviewed can replace the pending state.
    void accept(Approval approval) throws IOException {
        synchronized (Personal.class) {
            if (approval == null || approval != verified) throw new IOException();
            Files.move(pending.toPath(),new File(home,"personal").toPath());
            verified = null;
        }
    }

    private static boolean validIp(String ip) {
        String[] parts = ip.split("\\.",-1);
        if (parts.length!=4) return false;
        for (String part : parts)
            if (!part.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(part)>255) return false;
        return true;
    }
}

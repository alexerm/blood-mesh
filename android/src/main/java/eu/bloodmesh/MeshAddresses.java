package eu.bloodmesh;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.net.InetAddress;

/**
 * The addresses of this phone. The mesh address is IPv6 and the same everywhere. The stand-in is an IPv4 address
 * for apps that only speak IPv4. It comes from a /16 that this phone picks and means nothing to other devices.
 */
final class MeshAddresses {
    final String mesh, meshNet, standIn, standInNet;

    private MeshAddresses(String mesh, String meshNet, String standIn, String standInNet) {
        this.mesh = mesh;
        this.meshNet = meshNet;
        this.standIn = standIn;
        this.standInNet = standInNet;
    }

    /** Whether this is an IPv6 address in fd00::/8. A name never reaches the resolver from here. */
    static boolean isMesh(String s) {
        if (s == null || !s.matches("fd[0-9a-f]{2}:[0-9a-f:]{1,36}")) return false;
        try { return InetAddress.getByName(s).getAddress().length == 16; }
        catch (IOException e) { return false; }
    }

    /** Reads `NAME is ADDRESS`, the output of `mesh join`. */
    static String joined(String line) throws IOException {
        int at = line == null ? -1 : line.lastIndexOf(" is ");
        if (at < 1) throw new IOException("Join failed. Check the server, device name and ticket.");
        String address = line.substring(at + 4);
        if (!isMesh(address)) throw new IOException("Invalid mesh address");
        return address;
    }

    /** Reads the output of `mesh status DIR json`. */
    static MeshAddresses parse(String json) throws IOException {
        try {
            if (json == null) throw new IOException("Mesh addresses unavailable");
            JSONObject status = new JSONObject(json);
            String mesh = status.getString("address6"), meshRange = status.getString("mesh_range");
            String standIn = status.getString("address"), range = status.getString("range");
            String meshNet = before(meshRange, "/48"), standInNet = before(range, "/16");
            if (!isMesh(mesh) || !isMesh(meshNet) || !isIpv4(standIn) || !isIpv4(standInNet) || !standInNet.endsWith(".0.0")
                    || !standIn.startsWith(before(standInNet, "0.0"))) throw new IOException("Invalid mesh address");
            return new MeshAddresses(mesh, meshNet, standIn, standInNet);
        } catch (JSONException e) { throw new IOException("Invalid mesh status", e); }
    }

    /** The resolver for mesh names on this phone. */
    String resolver() { return standInNet.substring(0, standInNet.length() - 3) + "255.253"; }

    private static String before(String s, String end) throws IOException {
        if (!s.endsWith(end)) throw new IOException("Invalid mesh address");
        return s.substring(0, s.length() - end.length());
    }

    private static boolean isIpv4(String s) {
        String octet = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
        return s.matches(octet + "(\\." + octet + "){3}");
    }
}

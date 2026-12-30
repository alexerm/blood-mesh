package eu.bloodmesh;

import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.*;
import java.util.Base64;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

public final class PersonalTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();

    @Test public void fileLimitAndFingerprint() throws Exception {
        assertEquals("ba7816bf8f01cfea", Personal.fingerprint("abc".getBytes(StandardCharsets.US_ASCII)));
        assertThrows(IOException.class, () -> Personal.read(new ByteArrayInputStream(new byte[1025]), 1024));
        assertEquals(1024, Personal.read(new ByteArrayInputStream(new byte[1024]),1024).length);
    }

    @Test public void signedApprovalRequiresThisPhone() throws Exception {
        String mesh = System.getenv("MESH_BIN");
        assumeTrue(mesh != null);
        File home = temp.newFolder();
        Personal phone = new Personal(home,mesh);
        byte[] card = phone.card();
        assertArrayEquals(card,phone.card());
        assertEquals(129, card.length);
        String server = Personal.run(mesh, home, "keygen","server");
        Personal.run(mesh,home,"init","admin","home",server);
        Personal.run(mesh,home,"add","admin","phone",new String(card,StandardCharsets.US_ASCII).trim());
        JSONObject profile = new JSONObject().put("version",1).put("server","127.0.0.1:51820")
                .put("admin",encode(home,"admin/admin.pub")).put("map",encode(home,"admin/network.map"));
        Personal other = new Personal(temp.newFolder(),mesh);
        other.card();
        assertThrows(IOException.class, () -> other.verify(bytes(profile)));
        Personal.Approval approved = phone.verify(bytes(profile));
        assertTrue(MeshAddresses.isMesh(approved.ip));
        assertEquals("phone",approved.name);
        profile.put("server","256.1.1.1:51820");
        assertThrows(IOException.class, () -> phone.verify(bytes(profile)));
        profile.put("server","127.0.0.1:51820");
        byte[] map = Base64.getDecoder().decode(profile.getString("map"));
        map[map.length-1] ^= 1;
        profile.put("map",Base64.getEncoder().encodeToString(map));
        assertThrows(IOException.class, () -> phone.verify(bytes(profile)));
        assertArrayEquals(card,phone.card());
        assertThrows(IOException.class, () -> phone.accept(approved));
        map[map.length-1] ^= 1;
        profile.put("map",Base64.getEncoder().encodeToString(map));
        Personal.Approval current = phone.verify(bytes(profile));
        phone.accept(current);
        assertThrows(IOException.class, () -> phone.accept(current));
        assertEquals(approved.ip + " phone",Personal.run(mesh,home,"identity","personal"));
        assertFalse(new File(home,"personal/member").exists());
        Personal restarted = new Personal(home,mesh);
        restarted.resumePending();
        assertArrayEquals(card,restarted.card());
        restarted.accept(restarted.verify(bytes(profile)));
        Personal.run(mesh,home,"revoke","admin","phone");
        Files.write(new File(home,"personal/network.map").toPath(),
                Files.readAllBytes(new File(home,"admin/network.map").toPath()));
        assertThrows(IOException.class, () -> Personal.run(mesh,home,"identity","personal"));
    }

    @Test public void installedCliAcceptsPhoneCardAndReturnsUsableProfile() throws Exception {
        String cli = System.getenv("MESH_CLI");
        String mesh = System.getenv("MESH_BIN");
        assumeTrue(cli!=null && mesh!=null);
        File home = temp.newFolder();
        Personal phone = new Personal(temp.newFolder(),mesh);
        byte[] card = phone.card();
        Files.write(new File(home,"phone.card").toPath(),card);
        String port;
        try (java.net.DatagramSocket socket = new java.net.DatagramSocket(0)) {
            port = Integer.toString(socket.getLocalPort());
        }
        ProcessBuilder owner = new ProcessBuilder(cli,"setup","--foreground","--port",port)
                .directory(home).redirectError(ProcessBuilder.Redirect.INHERIT);
        owner.environment().put("MESH_HOME",home.getAbsolutePath());
        Process coordinator = owner.start();
        try {
            long deadline = System.nanoTime()+java.util.concurrent.TimeUnit.SECONDS.toNanos(10);
            while (!new File(home,"endpoint").isFile() && coordinator.isAlive() && System.nanoTime()<deadline)
                Thread.sleep(25);
            assertTrue(new File(home,"endpoint").isFile());
            Personal.run(mesh,home,"sparse","admin");
            Process invite = owner.command(cli,"invite","phone","--card","phone.card","--verify",
                    Personal.fingerprint(card)).start();
            try {
                assertTrue(invite.waitFor(10,java.util.concurrent.TimeUnit.SECONDS));
                assertEquals(0,invite.exitValue());
                byte[] raw = Files.readAllBytes(new File(home,"phone.bloodmesh").toPath());
                Personal.Approval approval = phone.verify(raw);
                String printed = new String(Personal.read(invite.getInputStream(),4096),StandardCharsets.UTF_8);
                assertTrue(printed.contains(approval.code));
                assertEquals("127.0.0.1:"+port,approval.server);
                assertEquals("phone",approval.name);
                phone.accept(approval);
            } finally { invite.destroyForcibly(); }
        } finally { coordinator.destroyForcibly(); }
    }

    private static String encode(File home,String path) throws IOException {
        return Base64.getEncoder().encodeToString(Files.readAllBytes(new File(home,path).toPath()));
    }

    private static byte[] bytes(JSONObject profile) {
        return profile.toString().getBytes(StandardCharsets.UTF_8);
    }
}

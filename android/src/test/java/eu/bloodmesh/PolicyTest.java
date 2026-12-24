package eu.bloodmesh;


import org.json.JSONObject;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

import javax.net.ssl.*;
import java.io.*;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.*;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;

public final class PolicyTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private static final String TOKEN = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
    private static final String CARD = "12".repeat(64);

    private String qr(String url, String pin) throws Exception {
        byte[] raw = new JSONObject().put("url",url).put("pin",pin).put("token",TOKEN)
                .toString().getBytes(StandardCharsets.UTF_8);
        return "bloodmesh:enroll:v1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    @Test public void restrictDestinationAndFields() throws Exception {
        String pin = "f".repeat(64);
        String url = "https://example.test:9443/v1/enroll";
        assertEquals("example.test:9443",Policy.parse(qr(url,pin)).host());
        for (String invalid : new String[]{"http://example.test/v1/enroll", "https://example.test/other",
                "https://one@two/v1/enroll","https://example.test:65536/v1/enroll",
                url+"?redirect=1",url+"#fragment",url+"/", "https://example.test/%76%31/enroll"}) {
            assertThrows(IllegalArgumentException.class, () -> Policy.parse(qr(invalid,pin)));
        }
        assertThrows(IllegalArgumentException.class, () -> Policy.parse(qr(url,"abc")));
        assertThrows(IllegalArgumentException.class, () -> Policy.parse(qr(url,pin)+"="));
        assertThrows(IllegalArgumentException.class, () -> Policy.parse("bloodmesh:enroll:v1:%bad"));
    }

    @Test public void ownerServiceAcceptsOnePhoneAndRejectsAnother() throws Exception {
        String path=System.getenv("MESH_POLICY_INVITE");
        Assume.assumeTrue(path!=null);
        String mesh=System.getenv("MESH_BIN");
        String text=new String(Files.readAllBytes(new File(path).toPath()),StandardCharsets.UTF_8).trim();
        Policy invitation=Enrollment.parse(text).policy;
        assertTrue(invitation.host().startsWith("127.0.0.1:"));
        File home=temp.newFolder();
        Personal phone=new Personal(home,mesh);
        String card=new String(phone.card(),StandardCharsets.US_ASCII).trim();
        byte[] raw=invitation.post(card);
        assertArrayEquals(raw,invitation.post(card));
        Personal.Approval approval=phone.verify(raw);
        assertEquals("phone",approval.name);
        phone.accept(approval);
        assertEquals(approval.ip+" phone",Personal.run(mesh,home,"identity","personal"));
        String second=new String(new Personal(temp.newFolder(),mesh).card(),StandardCharsets.US_ASCII).trim();
        assertFalse(assertThrows(Policy.Refusal.class,()->invitation.post(second)).retry);
    }

    @Test public void pinBeforePostAndRejectRedirect() throws Exception {
        File keys = new File(temp.getRoot(),"test.p12");
        String keytool = System.getProperty("java.home")+"/bin/keytool";
        Process gen = new ProcessBuilder(keytool,"-genkeypair","-alias","test","-dname","CN=localhost",
                "-keyalg","EC","-groupname","secp384r1","-keystore",keys.getPath(),"-storetype","PKCS12",
                "-storepass","temporary","-validity","1").inheritIO().start();
        assertEquals(0,gen.waitFor());
        KeyStore store=KeyStore.getInstance("PKCS12");
        try (InputStream input=Files.newInputStream(keys.toPath())) {
            store.load(input,"temporary".toCharArray());
        }
        KeyManagerFactory managers=KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(store,"temporary".toCharArray());
        SSLContext ssl=SSLContext.getInstance("TLS");
        ssl.init(managers.getKeyManagers(),null,null);
        String pin=java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(store.getCertificate("test").getEncoded()));
        SSLServerSocket server=(SSLServerSocket)ssl.getServerSocketFactory()
                .createServerSocket(0,8,InetAddress.getByName("127.0.0.1"));
        AtomicInteger hits = new AtomicInteger(), status = new AtomicInteger(200);
        AtomicReference<String> sent = new AtomicReference<>();
        String url="https://127.0.0.1:"+server.getLocalPort()+"/v1/enroll";
        Thread listener=new Thread(() -> {
            while (!server.isClosed()) {
                try (SSLSocket peer=(SSLSocket)server.accept()) {
                    peer.setSoTimeout(4000);
                    BufferedReader in=new BufferedReader(new InputStreamReader(peer.getInputStream(),StandardCharsets.US_ASCII));
                    if (!"POST /v1/enroll HTTP/1.1".equals(in.readLine())) continue;
                    hits.incrementAndGet();
                    int size=0;
                    for (String line; !(line=in.readLine()).isEmpty();) {
                        if (line.regionMatches(true,0,"Content-Length: ",0,16))
                            size=Integer.parseInt(line.substring(16));
                    }
                    char[] buf=new char[size];
                    for (int i=0;i<size;) {
                        int n=in.read(buf,i,size-i);
                        if (n<0) throw new EOFException();
                        i+=n;
                    }
                    sent.set(new String(buf));
                    int code=status.get();
                    String headers="HTTP/1.1 "+code+" Test\r\nConnection: close\r\nContent-Length: 2\r\n"
                            +(code==307 ? "Location: "+url+"\r\n":"")+"\r\n{}";
                    peer.getOutputStream().write(headers.getBytes(StandardCharsets.US_ASCII));
                } catch (IOException ignored) { /* Wrong pin or listener shutdown. */ }
            }
        });
        listener.start();
        try {
            Policy good=Policy.parse(qr(url,pin));
            assertArrayEquals(new byte[]{123,125},good.post(CARD));
            JSONObject body=new JSONObject(sent.get());
            assertEquals(2,body.length());
            assertEquals(TOKEN,body.getString("token"));
            assertEquals(CARD,body.getString("card"));
            Policy wrong=Policy.parse(qr(url,"a".repeat(64)));
            assertThrows(SSLException.class, () -> wrong.post(CARD));
            assertEquals(1,hits.get());
            for (int code : new int[]{307,403,429,503}) {
                status.set(code);
                Policy.Refusal denied=assertThrows(Policy.Refusal.class, () -> good.post(CARD));
                assertEquals(code==429 || code==503,denied.retry);
            }
            assertEquals(5,hits.get());
        } finally { server.close(); listener.join(5000); }
    }
}

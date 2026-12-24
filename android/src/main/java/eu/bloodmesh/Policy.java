package eu.bloodmesh;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import javax.net.ssl.*;

/** A trusted invitation binds the enrollment origin to exactly one certificate. */
final class Policy {
    static final String PREFIX = "bloodmesh:enroll:v1:";
    private final URI endpoint;
    private final byte[] pin;
    private final String token;

    private Policy(URI endpoint,byte[] pin,String token) {
        this.endpoint=endpoint;
        this.pin=pin;
        this.token=token;
    }

    String host() { return endpoint.getRawAuthority(); }

    static Policy parse(String text) {
        if (!text.startsWith(PREFIX) || text.length()>2048) throw new IllegalArgumentException();
        try {
            String encoded=text.substring(PREFIX.length());
            byte[] raw=Base64.getUrlDecoder().decode(encoded);
            if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(encoded))
                throw new IllegalArgumentException();
            String json=new String(raw,StandardCharsets.UTF_8).trim();
            if (!json.startsWith("{") || json.indexOf('{',1)!=-1 || json.indexOf('[')!=json.lastIndexOf('[')
                    || json.indexOf('}')!=json.length()-1) throw new IllegalArgumentException();
            JSONObject fields=new JSONObject(json);
            if (fields.length()!=3 || !(fields.get("url") instanceof String)
                    || !(fields.get("pin") instanceof String) || !(fields.get("token") instanceof String))
                throw new IllegalArgumentException();
            URI uri=URI.create(fields.getString("url"));
            String hash=fields.getString("pin"), token=fields.getString("token");
            if (!"https".equals(uri.getScheme()) || uri.getHost()==null || uri.getUserInfo()!=null
                    || uri.getRawAuthority().endsWith(":") || uri.getPort()==0 || uri.getPort()>65535
                    || !"/v1/enroll".equals(uri.getRawPath()) || uri.getRawQuery()!=null || uri.getRawFragment()!=null
                    || !hash.matches("[0-9a-f]{64}") || !token.matches("[A-Za-z0-9_-]{43}"))
                throw new IllegalArgumentException();
            byte[] digest=new byte[32];
            for (int i=0;i<32;i++) digest[i]=(byte)Integer.parseInt(hash.substring(i*2,i*2+2),16);
            return new Policy(uri,digest,token);
        } catch (JSONException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid enrollment invitation");
        }
    }

    static final class Refusal extends IOException {
        final boolean retry;
        Refusal(int status) {
            retry=status==429 || status>=500;
        }
    }

    private boolean pinned(X509Certificate leaf) throws GeneralSecurityException {
        leaf.checkValidity();
        return MessageDigest.isEqual(pin,MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded()));
    }

    byte[] post(String card) throws IOException,GeneralSecurityException {
        if (!card.matches("[a-fA-F0-9]{128}")) throw new IllegalArgumentException();
        // Pin inside the TLS handshake, before the HTTP client can send a credential.
        X509TrustManager trust=new X509TrustManager() {
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            @Override public void checkClientTrusted(X509Certificate[] chain,String auth) throws CertificateException {
                throw new CertificateException();
            }
            @Override public void checkServerTrusted(X509Certificate[] chain,String auth) throws CertificateException {
                try {
                    if (chain!=null && chain.length>0 && pinned(chain[0])) return;
                } catch (GeneralSecurityException e) { throw new CertificateException(e); }
                throw new CertificateException("Certificate mismatch");
            }
        };
        SSLContext context=SSLContext.getInstance("TLSv1.3");
        context.init(null,new TrustManager[]{trust},null);
        HttpsURLConnection conn=(HttpsURLConnection)endpoint.toURL().openConnection();
        try {
            conn.setSSLSocketFactory(context.getSocketFactory());
            conn.setHostnameVerifier((host,session)->{
                try {
                    return endpoint.getHost().equalsIgnoreCase(host)
                            && pinned((X509Certificate)session.getPeerCertificates()[0]);
                } catch (GeneralSecurityException | SSLException e) { return false; }
            });
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(45000);
            conn.setUseCaches(false);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type","application/json");
            conn.setRequestProperty("Cache-Control","no-store");
            byte[] body=("{\"card\":\""+card+"\",\"token\":\""+token+"\"}").getBytes(StandardCharsets.US_ASCII);
            conn.setFixedLengthStreamingMode(body.length);
            try (OutputStream out=conn.getOutputStream()) { out.write(body); }
            int status=conn.getResponseCode();
            if (status!=200) throw new Refusal(status);
            try (InputStream input=conn.getInputStream()) { return Personal.read(input,Personal.LIMIT); }
        } finally { conn.disconnect(); }
    }
}

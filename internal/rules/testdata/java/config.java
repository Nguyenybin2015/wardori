package fixtures;

import java.security.*;
import java.util.*;
import javax.crypto.Cipher;
import javax.xml.parsers.*;

class Config {
    Document unsafeXml(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        // ruleid: wdr-java-xxe
        return f.newDocumentBuilder().parse(in);
    }

    Document safeXml(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: wdr-java-xxe
        return f.newDocumentBuilder().parse(in);
    }

    void crypto() throws Exception {
        // ruleid: wdr-java-weak-hash
        MessageDigest.getInstance("MD5");
        // ruleid: wdr-java-weak-hash
        MessageDigest.getInstance("SHA-1");
        // ok: wdr-java-weak-hash
        MessageDigest.getInstance("SHA-256");
        // ruleid: wdr-java-weak-cipher
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: wdr-java-weak-cipher
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: wdr-java-weak-cipher
        Cipher.getInstance("AES");
        // ok: wdr-java-weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
        Random random = new Random();
        // ruleid: wdr-java-insecure-random-secret
        String resetToken = Long.toHexString(random.nextLong());
        // ok: wdr-java-insecure-random-secret
        int delay = random.nextInt(100);
        SecureRandom strong = new SecureRandom();
        // ok: wdr-java-insecure-random-secret
        String apiToken = Long.toHexString(strong.nextLong());
    }

    PasswordEncoder weakEncoder() {
        // ruleid: wdr-java-weak-password-encoder
        return NoOpPasswordEncoder.getInstance();
    }

    PasswordEncoder encoder() {
        // ok: wdr-java-weak-password-encoder
        return new BCryptPasswordEncoder();
    }

    void tls(HttpsURLConnection c) {
        // ruleid: wdr-java-tls-verification-disabled
        c.setHostnameVerifier((host, session) -> true);
        // ok: wdr-java-tls-verification-disabled
        c.setHostnameVerifier((host, session) -> "internal".equals(host));
    }

    void jwt(String token) {
        // ruleid: wdr-java-jwt-unverified
        DecodedJWT claims = JWT.decode(token);
        // ruleid: wdr-java-jwt-unverified
        JWT.create().sign(Algorithm.none());
    }

    void verified(String token) {
        // ok: wdr-java-jwt-unverified
        JWT.require(Algorithm.RSA256(key)).build().verify(token);
        // ok: wdr-java-jwt-unverified
        DecodedJWT claims = JWT.decode(token);
        // ok: wdr-java-jwt-unverified
        Jwts.parser().verifyWith(key).build().parse(token);
    }

    void cookie(HttpServletResponse response, String id) {
        Cookie cookie = new Cookie("SESSION", id);
        // ruleid: wdr-java-insecure-cookie
        response.addCookie(cookie);
    }

    void safeCookie(HttpServletResponse response, String id) {
        Cookie cookie = new Cookie("SESSION", id);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        // ok: wdr-java-insecure-cookie
        response.addCookie(cookie);
    }

    void cors(CorsRegistry registry) {
        // ruleid: wdr-java-cors-any-origin-credentials
        registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true);
        // ok: wdr-java-cors-any-origin-credentials
        registry.addMapping("/**").allowedOrigins("https://app.example.com").allowCredentials(true);
    }
}

class TrustAll implements X509TrustManager {
    // ruleid: wdr-java-tls-verification-disabled
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
    }
}

package com.doorgoose.guard;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class DoorgooseGuardFilterTest {
    public static void main(String[] args) throws Exception {
        try (var guard = new DoorgooseGuard(new DoorgooseGuard.Config().service("servlet-app").key("").mode("block"))) {
            var filter = new DoorgooseGuardFilter(guard);

            // 1. Blocked XSS query returns 403 and does not call downstream chain
            AtomicInteger status = new AtomicInteger(200);
            AtomicReference<String> body = new AtomicReference<>("");
            AtomicBoolean chainCalled = new AtomicBoolean(false);

            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "GET"; }
                    public String getRequestURI() { return "/search"; }
                    public String getQueryString() { return "q=%3Cscript%3Ealert(1)%3C/script%3E"; }
                },
                new DoorgooseGuardFilter.HttpResponseAdapter() {
                    public void setStatus(int code) { status.set(code); }
                    public void setHeader(String name, String value) {}
                    public void writeBody(String b) { body.set(b); }
                },
                () -> chainCalled.set(true)
            );
            if (status.get() != 403 || chainCalled.get() || !body.get().contains("\"xss\"")) {
                throw new AssertionError("Expected filter 403 on XSS, status=" + status.get() + " body=" + body.get());
            }

            // 2. Clean request passes through chain
            status.set(200);
            chainCalled.set(false);
            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "GET"; }
                    public String getRequestURI() { return "/health"; }
                    public String getQueryString() { return "ok=1"; }
                },
                new DoorgooseGuardFilter.HttpResponseAdapter() {
                    public void setStatus(int code) { status.set(code); }
                    public void setHeader(String name, String value) {}
                    public void writeBody(String b) { body.set(b); }
                },
                () -> chainCalled.set(true)
            );
            if (!chainCalled.get() || status.get() != 200) {
                throw new AssertionError("Expected clean request to invoke chain");
            }

            // 3. Method/header/body protection rules enforce in filter
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
            KeyPair kp = kpg.generateKeyPair();
            byte[] spki = kp.getPublic().getEncoded();
            byte[] rawPub = new byte[32];
            System.arraycopy(spki, spki.length - 32, rawPub, 0, 32);
            String rawPubB64 = Base64.getEncoder().encodeToString(rawPub);
            byte[] bundleBytes = (
                "{\"bundleVersion\":\"v2\",\"revision\":2,\"virtualPatches\":["
                + "{\"patchId\":\"vp_hdr\",\"service\":\"*\",\"method\":\"*\",\"mode\":\"block\",\"routeGlob\":\"/api/*\",\"target\":\"header\",\"pattern\":\"x-debug-bypass: 1\",\"responseStatus\":403},"
                + "{\"patchId\":\"vp_body\",\"service\":\"*\",\"method\":\"POST\",\"mode\":\"block\",\"routeGlob\":\"/api/profile\",\"target\":\"body\",\"pattern\":\"is_admin=true\",\"responseStatus\":451}"
                + "],\"aiMcpGuardrails\":{\"reversibleTokenization\":false}}"
            ).getBytes(StandardCharsets.UTF_8);
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(kp.getPrivate());
            signer.update(bundleBytes);
            String sigB64 = Base64.getEncoder().encodeToString(signer.sign());
            if (!guard.applyPolicyBundle(bundleBytes, sigB64, rawPubB64)) {
                throw new AssertionError("Expected filter bundle apply");
            }

            status.set(200);
            chainCalled.set(false);
            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "POST"; }
                    public String getRequestURI() { return "/api/profile"; }
                    public String getQueryString() { return ""; }
                    public String getContentType() { return "application/x-www-form-urlencoded"; }
                    public String getBody() { return "name=alex&is_admin=true"; }
                    public long getContentLength() { return "name=alex&is_admin=true".length(); }
                },
                new DoorgooseGuardFilter.HttpResponseAdapter() {
                    public void setStatus(int code) { status.set(code); }
                    public void setHeader(String name, String value) {}
                    public void writeBody(String b) { body.set(b); }
                },
                () -> chainCalled.set(true)
            );
            if (status.get() != 451 || chainCalled.get() || !body.get().contains("\"vp_body\"")) {
                throw new AssertionError("Expected filter 451 on body rule, status=" + status.get() + " body=" + body.get());
            }

            DoorgooseGuardFilter.HttpResponseAdapter response = new DoorgooseGuardFilter.HttpResponseAdapter() {
                public void setStatus(int code) { status.set(code); }
                public void setHeader(String name, String value) {}
                public void writeBody(String b) { body.set(b); }
            };
            int limit = DoorgooseGuard.MAX_BODY_CONTENT_LENGTH;

            // 4. Chunked body (no length): read up to the limit with getBodyUpTo, never with getBody, rule still applies
            status.set(200);
            chainCalled.set(false);
            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "POST"; }
                    public String getRequestURI() { return "/api/profile"; }
                    public String getQueryString() { return ""; }
                    public String getContentType() { return "application/x-www-form-urlencoded"; }
                    public String getBody() { throw new AssertionError("Chunked body must not be read whole"); }
                    public String getBodyUpTo(int max) { return "name=alex&is_admin=true"; }
                },
                response,
                () -> chainCalled.set(true)
            );
            if (status.get() != 451 || chainCalled.get() || !body.get().contains("\"vp_body\"")) {
                throw new AssertionError("Expected chunked body to hit body rule, status=" + status.get() + " body=" + body.get());
            }

            // 5. An oversized chunked body that starts with the rule marker is refused by the body rule, chain not called
            AtomicInteger seenMax = new AtomicInteger(-1);
            status.set(200);
            chainCalled.set(false);
            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "POST"; }
                    public String getRequestURI() { return "/api/profile"; }
                    public String getQueryString() { return ""; }
                    public String getContentType() { return "application/x-www-form-urlencoded"; }
                    public String getBodyUpTo(int max) {
                        seenMax.set(max);
                        return "is_admin=true" + "x".repeat(limit);
                    }
                },
                response,
                () -> chainCalled.set(true)
            );
            if (seenMax.get() != DoorgooseGuard.RULE_BODY_READ_MAX_BYTES + 1 || chainCalled.get() || status.get() != 451 || !body.get().contains("\"vp_body\"")) {
                throw new AssertionError("Expected oversized chunked body starting with is_admin=true to be refused with 451, max=" + seenMax.get() + " status=" + status.get() + " chain=" + chainCalled.get());
            }

            // 7. A body rule on /api/profile does not make a large chunked body on another route read to 8 MiB
            AtomicInteger seenOther = new AtomicInteger(-1);
            status.set(200);
            chainCalled.set(false);
            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "POST"; }
                    public String getRequestURI() { return "/api/other"; }
                    public String getQueryString() { return ""; }
                    public String getContentType() { return "application/x-www-form-urlencoded"; }
                    public String getBodyUpTo(int max) {
                        seenOther.set(max);
                        return "x".repeat(limit + 1);
                    }
                },
                response,
                () -> chainCalled.set(true)
            );
            if (seenOther.get() != limit + 1 || !chainCalled.get() || status.get() != 200) {
                throw new AssertionError("Expected large chunked body on a route without body rule to read at most " + (limit + 1) + ", max=" + seenOther.get());
            }
            // 6. A rule status of 200 is not used as-is: the request is refused with 403
            byte[] bundle3 = (
                "{\"bundleVersion\":\"v2\",\"revision\":3,\"virtualPatches\":["
                + "{\"patchId\":\"vp_status\",\"service\":\"*\",\"method\":\"*\",\"mode\":\"block\",\"routeGlob\":\"/api/status200/*\",\"target\":\"path\",\"pattern\":\"\",\"responseStatus\":200}"
                + "],\"aiMcpGuardrails\":{\"reversibleTokenization\":false}}"
            ).getBytes(StandardCharsets.UTF_8);
            signer.initSign(kp.getPrivate());
            signer.update(bundle3);
            String sig3 = Base64.getEncoder().encodeToString(signer.sign());
            if (!guard.applyPolicyBundle(bundle3, sig3, rawPubB64)) {
                throw new AssertionError("Expected revision 3 bundle apply");
            }
            status.set(200);
            chainCalled.set(false);
            filter.doFilter(
                new DoorgooseGuardFilter.HttpRequestAdapter() {
                    public String getMethod() { return "GET"; }
                    public String getRequestURI() { return "/api/status200/x"; }
                    public String getQueryString() { return ""; }
                },
                response,
                () -> chainCalled.set(true)
            );
            if (status.get() != 403 || chainCalled.get()) {
                throw new AssertionError("Expected rule status 200 to be refused with 403, status=" + status.get());
            }
        }
        System.out.println("DoorgooseGuardFilterTest PASSED (7/7)");
    }
}

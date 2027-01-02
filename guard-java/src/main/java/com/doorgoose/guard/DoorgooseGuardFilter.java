package com.doorgoose.guard;

import java.util.Locale;

/**
 * Zero-dependency HTTP/Servlet middleware adapter for Doorgoose Mother Goose Guard (Java 17+).
 * Plugs cleanly into Jakarta Servlet Filter, Javax Servlet Filter, Spring Boot OncePerRequestFilter,
 * Jetty, or Undertow handlers with strict fail-open guarantees.
 */
public final class DoorgooseGuardFilter {
    public interface HttpRequestAdapter {
        String getMethod();
        String getRequestURI();
        String getQueryString();
        default String getHeadersText() { return ""; }
        default String getContentType() { return ""; }
        default long getContentLength() { return -1L; }
        default String getBody() { return ""; }
        /**
         * Returns up to limit characters of a body whose length is not known in advance (chunked).
         * Read the body in pieces and stop at limit. The app must still receive the whole body, unchanged.
         * Return null when the adapter cannot read the body in pieces, and the body is then not inspected.
         */
        default String getBodyUpTo(int limit) { return null; }
    }

    public interface HttpResponseAdapter {
        void setStatus(int statusCode);
        void setHeader(String name, String value);
        void writeBody(String body) throws Exception;
    }

    @FunctionalInterface
    public interface FilterChainAdapter {
        void doFilter() throws Exception;
    }

    private final DoorgooseGuard guard;

    public DoorgooseGuardFilter(DoorgooseGuard guard) {
        this.guard = guard;
    }

    private static boolean isInspectableBodyContentType(String ct) {
        if (ct == null) return false;
        String lower = ct.toLowerCase(Locale.ROOT);
        return lower.contains("application/json")
            || lower.contains("application/x-www-form-urlencoded")
            || lower.contains("text/plain");
    }

    private String readBodyForInspection(HttpRequestAdapter req, String method, String uri) {
        boolean ruleBody = guard.hasBodyRuleFor(method, uri);
        int limit = ruleBody ? DoorgooseGuard.RULE_BODY_READ_MAX_BYTES : DoorgooseGuard.MAX_BODY_CONTENT_LENGTH;
        long length = req.getContentLength();
        if (length >= 0 && length <= limit) {
            return req.getBody();
        }
        if (length >= 0 && !ruleBody) {
            return null;
        }
        String body = req.getBodyUpTo(limit + 1);
        if (body == null) {
            return null;
        }
        if (!ruleBody) {
            return body.length() <= limit ? body : null;
        }
        return body.length() > limit ? body.substring(0, limit) : body;
    }

    public void doFilter(HttpRequestAdapter req, HttpResponseAdapter res, FilterChainAdapter chain) throws Exception {
        boolean blocked = false;
        int status = 403;
        String category = "";
        String ruleId = "";
        try {
            String method = req.getMethod() == null ? "GET" : req.getMethod().trim().toUpperCase(Locale.ROOT);
            String uri = req.getRequestURI() == null ? "/" : req.getRequestURI();
            String qs = req.getQueryString() == null ? "" : req.getQueryString();
            String headersText = req.getHeadersText() == null ? "" : req.getHeadersText();
            String rawTarget = qs.isEmpty() ? uri : (uri + "?" + qs);
            String decoded = DoorgooseGuard.lenientPercentDecode(rawTarget);
            DoorgooseGuard.RequestContext urlCtx = new DoorgooseGuard.RequestContext(method, uri, qs, headersText, "");
            DoorgooseGuard.Decision dec = guard.inspectRequestInternal(method, uri, rawTarget + " " + decoded, urlCtx, false);
            if (!dec.blocked()
                && ("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method))
                && isInspectableBodyContentType(req.getContentType())) {
                String rawBody = readBodyForInspection(req, method, uri);
                if (rawBody != null && !rawBody.isEmpty()) {
                    int cap = guard.getMaxInspectBytes();
                    // Large bodies are for signed rules only.
                    String bodySnippet = rawBody.length() > DoorgooseGuard.MAX_BODY_CONTENT_LENGTH ? ""
                        : rawBody.length() > cap ? rawBody.substring(0, cap) : rawBody;
                    DoorgooseGuard.RequestContext bodyCtx = new DoorgooseGuard.RequestContext(method, uri, qs, headersText, rawBody);
                    dec = guard.inspectRequestInternal(
                        method,
                        uri,
                        bodySnippet + " " + DoorgooseGuard.lenientPercentDecode(bodySnippet),
                        bodyCtx,
                        true
                    );
                }
            }
            if (dec.blocked()) {
                blocked = true;
                category = dec.category();
                ruleId = dec.ruleId() == null ? "" : dec.ruleId();
                status = DoorgooseGuard.toRuleStatus(dec.responseStatus());
                if ("vpatch".equals(category) && status == 403) {
                    status = guard.resolveVirtualPatchStatus(uri);
                }
            }
        } catch (Throwable ignored) {
            // Strict fail-open invariant: middleware errors never disrupt customer traffic.
        }

        if (blocked) {
            res.setStatus(status);
            res.setHeader("Content-Type", "application/json");
            res.writeBody("{\"error\":\"blocked_by_doorgoose_guard\",\"category\":\"" + category + "\",\"ruleId\":\"" + ruleId + "\",\"service\":\"" + guard.getService() + "\"}");
            return;
        }
        chain.doFilter();
    }
}

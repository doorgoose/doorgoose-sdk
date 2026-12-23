package com.doorgoose.guard;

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

    public void doFilter(HttpRequestAdapter req, HttpResponseAdapter res, FilterChainAdapter chain) throws Exception {
        boolean blocked = false;
        int status = 403;
        String category = "";
        try {
            String method = req.getMethod() == null ? "GET" : req.getMethod();
            String uri = req.getRequestURI() == null ? "/" : req.getRequestURI();
            String qs = req.getQueryString();
            String rawTarget = (qs == null || qs.isEmpty()) ? uri : (uri + "?" + qs);
            String decoded = DoorgooseGuard.lenientPercentDecode(rawTarget);
            DoorgooseGuard.Decision dec = guard.inspectRequest(method, uri, rawTarget + " " + decoded);
            if (dec.blocked()) {
                blocked = true;
                category = dec.category();
                if ("vpatch".equals(category)) {
                    status = guard.resolveVirtualPatchStatus(uri);
                }
            }
        } catch (Throwable ignored) {
            // Strict fail-open invariant: middleware errors never disrupt customer traffic.
        }

        if (blocked) {
            res.setStatus(status);
            res.setHeader("Content-Type", "application/json");
            res.writeBody("{\"error\":\"blocked_by_doorgoose_guard\",\"category\":\"" + category + "\",\"service\":\"" + guard.getService() + "\"}");
            return;
        }
        chain.doFilter();
    }
}

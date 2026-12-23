package com.doorgoose.guard;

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
        }
        System.out.println("DoorgooseGuardFilterTest PASSED (2/2)");
    }
}

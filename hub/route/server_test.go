package route

import (
	"io"
	"net/http/httptest"
	"testing"

	"github.com/metacubex/http"
)

func doRouteRequest(t *testing.T, handler http.Handler, method, path, authHeader string) int {
	t.Helper()
	rec := httptest.NewRecorder()
	// httptest.ResponseRecorder implements stdlib net/http.ResponseWriter; wrap
	// into metacubex/http.ResponseWriter via a minimal adapter.
	w := &compatResponseWriter{rec: rec}
	req, err := http.NewRequest(method, "http://127.0.0.1"+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	handler.ServeHTTP(w, req)
	return rec.Code
}

type compatResponseWriter struct {
	rec *httptest.ResponseRecorder
	hdr http.Header
}

func (w *compatResponseWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *compatResponseWriter) Write(b []byte) (int, error) {
	return w.rec.Write(b)
}

func (w *compatResponseWriter) WriteHeader(statusCode int) {
	w.rec.WriteHeader(statusCode)
}

var _ io.Writer = (*compatResponseWriter)(nil)

func TestRouterAuthGatesDebugAndDoH(t *testing.T) {
	prevEmbed := embedMode
	t.Cleanup(func() { SetEmbedMode(prevEmbed) })

	SetEmbedMode(false)
	h := router(true, "top-secret", "/dns-query", Cors{})

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/debug/pprof/heap"},
		{http.MethodPut, "/debug/gc"},
		{http.MethodGet, "/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"},
	} {
		if code := doRouteRequest(t, h, tc.method, tc.path, ""); code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s %s = %d, want 401", tc.method, tc.path, code)
		}
		if code := doRouteRequest(t, h, tc.method, tc.path, "Bearer wrong-secret"); code != http.StatusUnauthorized {
			t.Errorf("wrong-token %s %s = %d, want 401", tc.method, tc.path, code)
		}
	}

	if code := doRouteRequest(t, h, http.MethodPut, "/debug/gc", "Bearer top-secret"); code != http.StatusOK {
		t.Errorf("authenticated PUT /debug/gc = %d, want 200", code)
	}
	if code := doRouteRequest(t, h, http.MethodGet, "/debug/pprof/", "Bearer top-secret"); code != http.StatusOK {
		t.Errorf("authenticated GET /debug/pprof/ = %d, want 200", code)
	}
	// Authenticated /dns-query passes auth middleware and reaches dohHandler (500 when resolver is nil, NOT 401/404).
	if code := doRouteRequest(t, h, http.MethodGet, "/dns-query?dns=AA", "Bearer top-secret"); code == http.StatusUnauthorized || code == http.StatusNotFound {
		t.Errorf("authenticated GET /dns-query = %d, expected handler response (not 401/404)", code)
	}
}

func TestRouterEmbedModeDisablesDebugEvenWhenAuthenticated(t *testing.T) {
	prevEmbed := embedMode
	t.Cleanup(func() { SetEmbedMode(prevEmbed) })

	SetEmbedMode(true)
	h := router(true, "top-secret", "/dns-query", Cors{})

	if code := doRouteRequest(t, h, http.MethodGet, "/debug/pprof/heap", "Bearer top-secret"); code != http.StatusNotFound {
		t.Errorf("embedMode GET /debug/pprof/heap = %d, want 404", code)
	}
	if code := doRouteRequest(t, h, http.MethodPut, "/debug/gc", "Bearer top-secret"); code != http.StatusNotFound {
		t.Errorf("embedMode PUT /debug/gc = %d, want 404", code)
	}
	if code := doRouteRequest(t, h, http.MethodGet, "/dns-query", ""); code != http.StatusUnauthorized {
		t.Errorf("embedMode unauthenticated GET /dns-query = %d, want 401", code)
	}
}

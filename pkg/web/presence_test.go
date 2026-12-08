package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIndex_UnknownPath_404(t *testing.T) {
	s := newMuxOnlyServer()
	for _, p := range []string{"/no-such-page", "/devices-typo", "/a/b/c"} {
		rec := httptest.NewRecorder()
		s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
}

func TestIndex_Root_RedirectsDevices(t *testing.T) {
	s := newMuxOnlyServer()
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/devices" {
		t.Errorf("GET / = %d %q, want 302 /devices", rec.Code, rec.Header().Get("Location"))
	}
}

func TestRobots_DisallowAll(t *testing.T) {
	s := newMuxOnlyServer()
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "User-agent: *") || !strings.Contains(body, "Disallow: /\n") {
		t.Errorf("robots body = %q, want Disallow: /", body)
	}
}

func TestLoginPage_NoindexAndContextLine(t *testing.T) {
	s := &Server{mux: http.NewServeMux()}
	s.parseTemplates()
	rec := httptest.NewRecorder()
	s.render(rec, httptest.NewRequest(http.MethodGet, "/login", nil), "login.html", nil)
	body := rec.Body.String()
	if !strings.Contains(body, `<meta name="robots" content="noindex">`) {
		t.Error("login page missing noindex meta")
	}
	if !strings.Contains(body, `href="https://thesada.io"`) {
		t.Error("login page missing link to https://thesada.io")
	}
}

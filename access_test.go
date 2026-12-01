package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListenerBoundary(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	addr, _, err := apiListener("", 4321, "", next)
	if err != nil || addr != "127.0.0.1:4321" {
		t.Fatalf("default listener = %q, err = %v", addr, err)
	}
	for _, host := range []string{"0.0.0.0", "::", "example.invalid"} {
		if _, _, err := apiListener(host, 4321, "", next); err == nil {
			t.Errorf("accepted unauthenticated listener %q", host)
		}
	}
	file := filepath.Join(t.TempDir(), "token")
	if _, _, err := apiListener("::", 4321, file, next); err == nil {
		t.Fatal("accepted missing token file")
	}
	for _, invalid := range []string{"", "short", strings.Repeat("x ", 32)} {
		if err := os.WriteFile(file, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := apiListener("::", 4321, file, next); err == nil {
			t.Fatal("accepted invalid token")
		}
	}
	token := strings.Repeat("a", 48)
	if err := os.WriteFile(file, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	addr, handler, err := apiListener("::", 4321, file, next)
	if err != nil || addr != "[::]:4321" {
		t.Fatalf("token listener = %q, err = %v", addr, err)
	}
	s := httptest.NewServer(handler)
	defer s.Close()
	untrusted := &http.Client{Transport: &http.Transport{}}
	trusted := &http.Client{Transport: &http.Transport{}}
	defer untrusted.CloseIdleConnections()
	defer trusted.CloseIdleConnections()
	for _, path := range []string{"/api/summary", "/metrics", "/healthz"} {
		for _, tc := range []struct {
			client *http.Client
			header string
			want   int
		}{{untrusted, "", 401}, {untrusted, "Bearer wrong", 401}, {trusted, "Bearer " + token, 204}} {
			req, err := http.NewRequest(http.MethodGet, s.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", tc.header)
			resp, err := tc.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("%s got %d, want %d", path, resp.StatusCode, tc.want)
			}
		}
	}
}

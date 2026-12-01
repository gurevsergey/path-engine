package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// A listener shared with other hosts or containers always authenticates requests.
func apiListener(host string, port int, tokenFile string, next http.Handler) (string, http.Handler, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", nil, fmt.Errorf("LISTEN_HOST must be an IP address")
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	if tokenFile == "" {
		if !ip.IsLoopback() {
			return "", nil, fmt.Errorf("API_TOKEN_FILE is required for a non-loopback listener")
		}
		return addr, next, nil
	}
	data, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", nil, fmt.Errorf("read API_TOKEN_FILE: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 32 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return "", nil, fmt.Errorf("API_TOKEN_FILE must contain a single token of at least 32 printable ASCII characters without spaces")
	}
	want := sha256.Sum256([]byte(token))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, credential, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		got := sha256.Sum256([]byte(credential))
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
	return addr, handler, nil
}

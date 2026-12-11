package proxy

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/naming"
)

func FuzzHTTPProxyAdmission(f *testing.F) {
	for _, path := range []string{"/", "/api", "/api/one", "/api%2fone", "/apiary", "/api/%2e%2e/x", "https://other.test/"} {
		f.Add("preview.example", "preview.example", path, "GET", "spoofed", uint8(1))
	}
	f.Add("other.example", "preview.example", "/", "CONNECT", "", uint8(2))
	f.Fuzz(func(t *testing.T, host, sni, rawPath, method, spoof string, proto uint8) {
		if len(host)+len(sni)+len(rawPath)+len(method)+len(spoof) > 16<<10 {
			t.Skip()
		}
		location, err := url.ParseRequestURI(rawPath)
		if err != nil {
			return
		}
		request := &http.Request{Method: method, Host: host, URL: location, RequestURI: rawPath,
			Header: make(http.Header), ProtoMajor: int(proto%2) + 1, ProtoMinor: 1,
			TLS: &tls.ConnectionState{ServerName: sni}, RemoteAddr: "192.0.2.50:1234"}
		for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Other", "X-Real-IP"} {
			request.Header.Add(name, spoof)
		}
		calls := 0
		handler, err := New(Config{Hostname: "preview.example", Target: "http://127.0.0.1:3000",
			Mounts: []Mount{{Prefix: "/api", Target: "http://127.0.0.1:4000", StripPrefix: true}},
			Transport: func(target *url.URL, _ TargetOptions, base bool) (Transport, error) {
				return &ownedProxyTransport{roundTrip: func(out *http.Request) (*http.Response, error) {
					calls++
					authority, authorityErr := naming.CanonicalizeAuthority(host)
					server, serverErr := naming.CanonicalizeHostname(sni)
					if authorityErr != nil || serverErr != nil || authority != "preview.example" || server != authority ||
						method == "CONNECT" || location.IsAbs() || location.Host != "" {
						t.Fatal("unbound or invalid request reached a target")
					}
					mounted := strings.SplitN(location.EscapedPath(), "/", 3)
					wantMount := len(mounted) >= 2 && mounted[0] == "" && mounted[1] == "api"
					if base == wantMount || out.URL.Host != target.Host {
						t.Fatal("escaped mount boundary selected the wrong target")
					}
					if out.Header.Get("Forwarded") != "" || out.Header.Get("X-Real-IP") != "" ||
						out.Header.Get("X-Forwarded-Other") != "" || out.Header.Get("X-Forwarded-For") != "192.0.2.50" ||
						out.Header.Get("X-Forwarded-Host") != host || out.Header.Get("X-Forwarded-Proto") != "https" {
						t.Fatal("client forwarding identity survived trusted rewriting")
					}
					if wantMount && out.URL.EscapedPath() != strings.TrimPrefix(location.EscapedPath(), "/api") &&
						!(location.EscapedPath() == "/api" && out.URL.EscapedPath() == "/") {
						t.Fatal("prefix stripping changed the remaining escaped path")
					}
					return proxyTransportResponse(out), nil
				}}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		handler.ServeHTTP(httptest.NewRecorder(), request)
		if err := handler.Close(); err != nil {
			t.Fatal(err)
		}
		if code := ValidateRequest(request, "preview.example"); code != "" && calls != 0 {
			t.Fatal("rejected request reached a target")
		}
		if calls > 1 {
			t.Fatal("request was forwarded more than once")
		}
	})
}

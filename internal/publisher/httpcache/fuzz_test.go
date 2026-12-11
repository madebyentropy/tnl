package httpcache

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func FuzzHTTPCachePolicy(f *testing.F) {
	f.Add("public, max-age=60", "10", "Accept-Language", "en", "fr", int64(0))
	f.Add(`max-age="60", max-age=20`, "9223372036854775807", "*", "", "", int64(1))
	f.Add("private, max-age=60", "0", "Cookie", "a:b", "a\x00b", int64(-1))
	f.Fuzz(func(t *testing.T, control, rawAge, rawVary, left, right string, delay int64) {
		if len(control)+len(rawAge)+len(rawVary)+len(left)+len(right) > 16<<10 {
			t.Skip()
		}
		now := time.Unix(1_800_000_000, 0)
		headers := http.Header{"Cache-Control": {control}, "Age": {rawAge}, "Vary": {rawVary}}
		response := &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(""))}
		lifetime, age, vary, ok := responsePolicy(response, now.Add(-time.Duration(delay)), now)
		if ok {
			if lifetime <= 0 || age < 0 || age >= lifetime || !slices.IsSorted(vary) || slices.Contains(vary, "*") {
				t.Fatal("accepted response violated freshness or variant bounds")
			}
			for _, directive := range []string{"private", "no-store", "no-cache"} {
				copy := *response
				copy.Header = headers.Clone()
				copy.Header.Add("Cache-Control", directive)
				if _, _, _, accepted := responsePolicy(&copy, now, now); accepted {
					t.Fatal("restrictive directive allowed shared caching")
				}
			}
			for _, name := range []string{"Set-Cookie", "Content-Range", "Upgrade", "Trailer"} {
				copy := *response
				copy.Header = headers.Clone()
				copy.Header[name] = []string{""}
				if _, _, _, accepted := responsePolicy(&copy, now, now); accepted {
					t.Fatal("unsafe response header allowed shared caching", name)
				}
			}
		}
		request := &http.Request{Method: "GET", URL: &url.URL{Path: "/"}, Header: headers.Clone()}
		for _, name := range []string{"Cookie", "Authorization", "Range", "If-None-Match", "Upgrade"} {
			request.Header[name] = []string{""}
			if cacheableRequest(request) {
				t.Fatal("credentialed or conditional request allowed shared caching")
			}
			delete(request.Header, name)
		}
		separate := http.Header{"X-Variant": {left, right}}
		joined := http.Header{"X-Variant": {left + "\x00" + right}}
		if headerValue(separate, "X-Variant") == headerValue(joined, "X-Variant") ||
			headerValue(http.Header{}, "X-Variant") == headerValue(http.Header{"X-Variant": {""}}, "X-Variant") {
			t.Fatal("different request header variants share a cache key")
		}
		e := &entry{vary: []string{"X-Variant"}, values: []string{headerValue(separate, "X-Variant")}}
		if !matches(e, &http.Request{Header: separate}) || matches(e, &http.Request{Header: joined}) {
			t.Fatal("cache variant matching crossed request values")
		}
	})
}

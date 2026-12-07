package naming

import "testing"

func TestInfrastructureOriginPreservesTLSIdentityAndPort(t *testing.T) {
	for _, value := range []string{"https://ingress.example.test", "https://relay.example.test:443", "https://relay.example.test:8443"} {
		u, err := ParseInfrastructureOrigin(value)
		if err != nil || u.String() != value {
			t.Fatalf("origin %q: %v", value, err)
		}
	}
	for _, value := range []string{
		"", "http://example.test", "https://user:secret@example.test",
		"https://EXAMPLE.test", "https://example.test.", "https://127.0.0.1",
		"https://example.test/", "https://example.test/path", "https://example.test?",
		"https://example.test?x=1", "https://example.test#fragment", "https://example.test#",
		"https://example.test:", "https://example.test:0", "https://example.test:0443",
		"https://example.test:65536", "https://[::1]:443",
	} {
		if _, err := ParseInfrastructureOrigin(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

package awsdiscovery

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelectAccount(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	const profile = "office"
	expected := Account{ID: "123456789012", Region: "us-west-2"}
	if value, err := Select(t.Context(), "", expected); err != nil || value != expected {
		t.Fatal("offline registration", value, err)
	}
	if _, err := Select(t.Context(), "", Account{ID: expected.ID, Region: "not-a-region"}); !errors.Is(err, ErrRegion) {
		t.Fatal("invalid region", err)
	}
	if _, err := Select(t.Context(), profile, Account{}); !errors.Is(err, ErrProfile) {
		t.Fatal("unknown profile", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.Contains(header, "Credential=EXAMPLE/") || !strings.Contains(header, "/us-west-2/sts/") || r.FormValue("Action") != "GetCallerIdentity" {
			t.Error("did not use the selected profile and region to check identity")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte("[profile office]\nregion = us-west-2\naws_access_key_id = EXAMPLE\naws_secret_access_key = fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if value, err := Select(t.Context(), profile, Account{}); err != nil || value != expected {
		t.Fatal("profile discovery", value, err)
	}
	if _, err := Select(t.Context(), profile, Account{ID: "987654321098"}); !errors.Is(err, ErrAccount) {
		t.Fatal("different account", err)
	}
}

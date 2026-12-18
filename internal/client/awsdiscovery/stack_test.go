package awsdiscovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestInspectOnlyApprovedStack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte("[profile shop]\nregion=eu-west-1\naws_access_key_id=EXAMPLE\naws_secret_access_key=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	account := Account{ID: "123456789012", Region: "us-west-2"}
	const stack = "arn:aws:cloudformation:us-west-2:123456789012:stack/original/01234567-1234-5678-9012-012345678901"
	const resource = "arn:aws:rds:us-west-2:123456789012:db:orders"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "/us-west-2/") {
			t.Error("request left the deployment region")
		}
		switch r.FormValue("Action") {
		case "GetCallerIdentity":
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "DescribeStacks":
			if r.FormValue("StackName") != stack {
				t.Error("looked up a different stack")
			}
			id, status := stack, "UPDATE_COMPLETE"
			switch calls.Add(1) {
			case 2:
				status = "UPDATE_IN_PROGRESS"
			case 3:
				id += "0"
			case 4:
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprintf(w, `<DescribeStacksResponse><DescribeStacksResult><Stacks><member>
<StackId>%s</StackId><StackStatus>%s</StackStatus><Parameters>
<member><ParameterKey>RdsInstances</ParameterKey><ParameterValue>%s-copy, %s</ParameterValue></member>
<member><ParameterKey>RdsClusters</ParameterKey><ParameterValue></ParameterValue></member>
<member><ParameterKey>MinTasks</ParameterKey><ParameterValue>0</ParameterValue></member>
<member><ParameterKey>MaxTasks</ParameterKey><ParameterValue>8</ParameterValue></member>
<member><ParameterKey>PublicEgress</ParameterKey><ParameterValue>ServiceManaged</ParameterValue></member>
</Parameters></member></Stacks></DescribeStacksResult></DescribeStacksResponse>`, id, status, resource, resource)
		default:
			t.Error("unexpected AWS operation", r.FormValue("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_ENDPOINT_URL_CLOUDFORMATION", server.URL)
	for _, invalid := range []string{"original", strings.Replace(stack, account.ID, "999999999999", 1), strings.Replace(stack, account.Region, "us-east-2", 1)} {
		if _, _, err := Inspect(t.Context(), "shop", account, invalid); err == nil || calls.Load() != 0 {
			t.Fatal("queried a stack outside the approved account or region", err)
		}
	}
	_, s, err := Inspect(t.Context(), "shop", account, stack)
	if err != nil || s.Lookup("RdsInstances", resource) != "configured" ||
		s.Lookup("RdsInstances", resource+"-other") != "missing" || s.Lookup("RdsClusters", resource) != "missing" ||
		s.Lookup("EksClusters", resource) != "unknown" {
		t.Fatal("did not distinguish exact, missing and unreported grants", s, err)
	}
	if minTasks, maxTasks, public, known := s.Capacity(); minTasks != 0 || maxTasks != 8 || !public || !known {
		t.Fatal("lost stack bounds or address setting")
	}
	for _, why := range []string{"updating", "different stack", "no permission"} {
		_, s, err := Inspect(t.Context(), "shop", account, stack)
		if _, _, _, known := s.Capacity(); err != nil || known || s.Lookup("RdsInstances", resource) != "unknown" {
			t.Fatal(why, "mistaken for a known configuration", err)
		}
	}
}

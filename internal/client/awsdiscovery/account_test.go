package awsdiscovery

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func TestResourceSelectionChecksAccountBeforeListing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_ACCESS_KEY_ID", "EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_REGION", "us-east-2")
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "/us-west-2/") {
			t.Error("request left the integration region")
		}
		if r.URL.Path == "/clusters" {
			calls.Add(1)
			fmt.Fprint(w, `{"clusters":["my-cluster"]}`)
			return
		}
		switch r.FormValue("Action") {
		case "GetCallerIdentity":
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "DescribeDBInstances":
			calls.Add(1)
			name, engine, marker := "orders", "postgres", "<Marker>next</Marker>"
			if r.FormValue("Marker") == "next" {
				name, engine, marker = "inventory", "mysql", ""
			}
			fmt.Fprintf(w, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances>
<DBInstance><Engine>oracle-ee</Engine></DBInstance>
<DBInstance><DBInstanceIdentifier>%s</DBInstanceIdentifier><Engine>%s</Engine><DBInstanceArn>arn:aws:rds:us-west-2:123456789012:db:%s</DBInstanceArn></DBInstance>
</DBInstances>%s</DescribeDBInstancesResult></DescribeDBInstancesResponse>`, name, engine, name, marker)
		case "DescribeDBClusters":
			calls.Add(1)
			fmt.Fprint(w, `<DescribeDBClustersResponse><DescribeDBClustersResult><DBClusters>
<DBCluster><DBClusterIdentifier>store</DBClusterIdentifier><Engine>aurora-postgresql</Engine><DBClusterArn>arn:aws:rds:us-west-2:123456789012:cluster:store</DBClusterArn></DBCluster>
</DBClusters></DescribeDBClustersResult></DescribeDBClustersResponse>`)
		default:
			t.Errorf("unexpected AWS request: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_ENDPOINT_URL_RDS", server.URL)
	t.Setenv("AWS_ENDPOINT_URL_EKS", server.URL)
	want := Account{ID: "987654321098", Region: "us-west-2"}
	if _, err := Resources(t.Context(), "", want, "eks"); !errors.Is(err, ErrAccount) || calls.Load() != 0 {
		t.Fatal("listed resources with mismatched profile", err)
	}
	want.ID = "123456789012"
	instances, err := Resources(t.Context(), "", want, "rds_instance")
	if err != nil || len(instances) != 2 || instances[0] != (Resource{"inventory", "mysql"}) || instances[1] != (Resource{"orders", "postgres"}) {
		t.Fatal("incorrect pagination or engine mapping", instances, err)
	}
	clusters, err := Resources(t.Context(), "", want, "rds_cluster")
	if err != nil || len(clusters) != 1 || clusters[0] != (Resource{"store", "postgres"}) {
		t.Fatal("incorrect Aurora selector", clusters, err)
	}
	eks, err := Resources(t.Context(), "", want, "eks")
	if err != nil || len(eks) != 1 || eks[0] != (Resource{"my-cluster", "kubernetes"}) || calls.Load() != 4 {
		t.Fatal("incorrect EKS selector", eks, err)
	}
}

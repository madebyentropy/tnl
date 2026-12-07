package config

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/applicationlimits"
)

func TestHTTPRegionalRoutingIsExplicitAndValidated(t *testing.T) {
	for _, policy := range []string{"round-robin", "regional"} {
		settings := &HTTPService{Routing: new(policy)}
		if err := ValidateRemoteHTTP(settings); err != nil {
			t.Fatal(err)
		}
		if projected := HTTPRequestPolicy(settings); projected == nil || projected.Routing == nil || *projected.Routing != policy {
			t.Fatal("routing-only policy was discarded", projected)
		}
	}
	for _, policy := range []string{"", "REGIONAL", "nearest", " regional"} {
		if ValidateServiceHTTP(&HTTPService{Routing: new(policy)}) == nil {
			t.Fatal("invalid routing policy accepted", policy)
		}
	}
}

func TestHTTPCachePolicyAndValidation(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		settings := &HTTPService{Cache: &applicationlimits.HTTPCache{Enabled: enabled, MaxBytes: new(int64(64 << 20)), MaxEntryBytes: new(int64(2 << 20)), MaxEntries: new(2000)}}
		for _, validate := range []func(*HTTPService) error{ValidateServiceHTTP, ValidateRemoteHTTP} {
			if err := validate(settings); err != nil {
				t.Fatal(err)
			}
		}
		if policy := HTTPRequestPolicy(settings); policy == nil || policy.Cache == nil || policy.Cache.Enabled != enabled {
			t.Fatal("cache settings lost from saved HTTP policy", policy)
		}
		settings.Cache.MaxBytes = new(int64(0))
		if ValidateServiceHTTP(settings) == nil {
			t.Fatal("zero cache budget accepted")
		}
	}
}

func TestHTTPExposePathRequiresAnExplicitBoolean(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		settings := &HTTPService{ExposePath: new(enabled)}
		for _, validate := range []func(*HTTPService) error{ValidateServiceHTTP, ValidateRemoteHTTP} {
			if err := validate(settings); err != nil {
				t.Fatal(err)
			}
		}
		if policy := HTTPRequestPolicy(settings); policy == nil || policy.ExposePath == nil || *policy.ExposePath != enabled {
			t.Fatal("saved HTTP policy lost response path opt-in", policy)
		}
	}
	if policy := HTTPRequestPolicy(&HTTPService{}); policy != nil {
		t.Fatal("omitted option became enabled", policy)
	}
	for _, invalid := range []string{`"true"`, `1`, `{}`} {
		var settings HTTPService
		if json.Unmarshal([]byte(`{"expose_path":`+invalid+`}`), &settings) == nil {
			t.Fatal("accepted a non-boolean path option", invalid)
		}
	}
}

func TestRequestBodyIdleTimeoutValidation(t *testing.T) {
	for _, value := range []string{"30s", "1ms", "2m30s", "25h", "2562047h47m16.854775807s"} {
		var http HTTPService
		if err := json.Unmarshal([]byte(`{"request_body_idle_timeout":"`+value+`"}`), &http); err != nil {
			t.Fatal(value, err)
		}
		for _, validate := range []func(*HTTPService) error{ValidateServiceHTTP, ValidateRemoteHTTP} {
			if err := validate(&http); err != nil {
				t.Fatal("positive representable timeout was rejected", value, err)
			}
		}
	}
	for _, value := range []string{`"0s"`, `"-1s"`, `"invalid"`, `"2562048h"`, `30`} {
		var http HTTPService
		if err := json.Unmarshal([]byte(`{"request_body_idle_timeout":`+value+`}`), &http); err == nil && ValidateServiceHTTP(&http) == nil {
			t.Fatal("invalid timeout was accepted", value)
		}
	}
}

func TestServiceHTTPRequestPolicyIsIndependentOfPlacementAndExposure(t *testing.T) {
	period := Duration(time.Second)
	for _, deployment := range []string{"local", "production"} {
		for _, public := range []bool{false, true} {
			for _, mode := range []string{"", "restricted", "anonymous"} {
				configuration := TNL{Deployment: deployment, Services: Services{"web": {
					Public: new(public),
					Target: &ServiceTarget{Type: "address", Address: new(Target("http://app.internal:3000"))},
					HTTP: &HTTPService{Access: &Access{Mode: mode, IP: []string{"192.0.2.1"}}, Limits: &WorkLimits{
						Total: new(100), Concurrency: new(2), Rate: &Rate{Count: new(5), Per: &period},
					}},
				}}}
				if err := ValidateTNL(configuration); err != nil {
					t.Fatalf("%s public=%t mode=%q rejected HTTP policy: %v", deployment, public, mode, err)
				}
				service := configuration.Services["web"]
				if service.Public == nil || *service.Public != public || service.HTTP.Access.VisitorMode() != (Access{Mode: mode}).VisitorMode() {
					t.Fatal("visitor access changed reachability or lost its mode")
				}
				service.HTTP.Access.Mode = "invalid"
				if err := ValidateTNL(configuration); err == nil {
					t.Fatalf("%s public=%t accepted an unknown visitor access mode", deployment, public)
				}
			}
		}
	}
}

func TestServiceHTTPSettingsDoNotInheritFromAnotherBinding(t *testing.T) {
	configuration := TNL{Services: Services{
		"web": {HTTP: &HTTPService{Access: &Access{Mode: "anonymous", IP: []string{"192.0.2.1"}}, Limits: &WorkLimits{Total: new(100)}}},
		"api": {HTTP: &HTTPService{Limits: &WorkLimits{Concurrency: new(2)}}},
	}}
	if err := ValidateTNL(configuration); err != nil {
		t.Fatal(err)
	}
	api := configuration.Services["api"].HTTP
	if api.Access != nil || api.Limits.Total != nil || *api.Limits.Concurrency != 2 || configuration.Services["web"].HTTP.Limits.Concurrency != nil {
		t.Fatal("HTTP validation inherited or changed another binding's settings")
	}
	api.Limits.Total = new(0)
	if err := ValidateTNL(configuration); err == nil {
		t.Fatal("invalid request limit accepted")
	}
}

func TestLocalHTTPBehaviorDoesNotBecomeRemotePublisherWork(t *testing.T) {
	for _, value := range []*HTTPService{
		{Readiness: &Readiness{Path: "/health"}},
		{Open: new(true)},
		{Paths: map[string]PathMount{"/api": {Service: "api"}}},
	} {
		if err := ValidateServiceHTTP(value); err != nil {
			t.Fatal("request validation rejected local behavior", err)
		}
		if err := ValidateRemoteHTTP(value); err == nil {
			t.Fatal("remote publisher accepted local behavior")
		}
	}
}

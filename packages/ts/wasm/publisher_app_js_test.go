//go:build js && wasm && !tnlconnector

package main

import (
	"encoding/json"
	"strings"
	"syscall/js"
	"testing"
	"time"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestAppPublisherRetriesAndPreparesExactAppRun(t *testing.T) {
	const server = "https://control.example.test"
	grant := "pgrant_" + strings.Repeat("G", 22)
	scope := controlv1.IntegrationPublisherAssignment{
		AssignmentId: "ia_" + strings.Repeat("A", 22), Project: "project",
		EnvironmentId: "dpl_" + strings.Repeat("D", 22), Name: "production", GrantId: grant,
	}
	lease := controlv1.IntegrationPublisherLease{
		TeamId: "tm_" + strings.Repeat("T", 22), Team: "team", DisplayId: "p-abcdefghijkl",
		PublisherIdentityId: "pub_" + strings.Repeat("P", 22), KeyId: "pkey_" + strings.Repeat("K", 22),
		Assignments: []controlv1.IntegrationPublisherAssignment{scope}, ExpiresAt: time.Now().Add(time.Minute),
	}
	service := controlv1.Service{
		Id: "svc_" + strings.Repeat("S", 22), TeamId: lease.TeamId, Name: "web",
		DomainId: new("dom_" + strings.Repeat("D", 22)),
		Protocol: controlv1.ServiceProtocolHTTP, Enabled: true, TrustRevision: 1, EndpointRevision: 1,
		Endpoint: &controlv1.ServiceEndpoint{Hostname: "web.example.test", Public: true, Port: 443},
	}
	assignment := controlv1.DeploymentPublisherServiceAssignment{
		Service: "web", ServiceId: service.Id, GrantId: grant, TrustRevision: 1,
		Configuration: controlv1.ProjectServiceConfiguration{Target: "app", Protocol: new(controlv1.ServiceProtocolHTTP)},
	}
	env := controlv1.AssignedEnvironment{
		EnvironmentId: scope.EnvironmentId, AssignmentId: scope.AssignmentId, Project: scope.Project,
		Name: scope.Name, Revision: 1, Services: []controlv1.DeploymentPublisherServiceAssignment{assignment},
	}
	encode := func(value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	state := publisherFunction(t, `(lease, service, env, grant) => {
		const state = {keys: [], calls: [], assertions: [], storageCalls: 0};
		const unexpected = () => {state.storageCalls++; throw Error("unexpected storage access")};
		state.host = {
			fetch: () => new Response("application"),
			signal: new AbortController().signal,
			authorize: async (registration, signal) => {
				const r = JSON.parse(registration);
				if (!r.public_key || !r.assertion || r.app.team !== "team" || r.app.project !== env.project ||
					r.app.environment !== env.name || r.activation_id || "private_key" in r ||
					Object.keys(r.evidence).length !== 0 || signal.aborted) throw Error("wrong registration");
				state.keys.push(r.public_key);
				state.assertions.push(r.assertion);
				return JSON.stringify({host_key:"host",host_assertion:"signed"});
			},
			controlFetch: async request => {
				const url = new URL(request.url);
				const path = url.pathname;
				state.calls.push(request.method+" "+path);
				if (request.credentials !== "omit" || request.redirect !== "manual") throw Error("unexpected credential policy");
				if (path === "/v1/publisher/integrations") {
					const body = await request.json();
					if (body.assertion !== state.assertions.at(-1) || body.evidence.host_assertion !== "signed")
						return new Response(null, {status:400});
					if (state.keys.length === 1) return Response.json({code:"unavailable"},{status:503});
					return Response.json(lease);
				}
				if (path === "/v1/publisher/environment") {
					if (url.search || request.headers.get("authorization") !== "Bearer pta_selected") return new Response(null,{status:403});
					return Response.json(env);
				}
				if (path === "/v1/publisher-token") return Response.json({access_token:"pta_selected", token_type:"Bearer", expires_in:300, grant_id:grant});
				if (path === "/v1/publisher/services/"+service.id && request.method === "GET") return Response.json(service);
				// stop at run preparation. relay and visitor readiness are not simulated.
				return new Response(null,{status:400});
			},
			storage: {read:unexpected,write:unexpected,sync:unexpected,lock:unexpected}
		};
		return state;
	}`).Invoke(js.Global().Get("JSON").Call("parse", encode(lease)), js.Global().Get("JSON").Call("parse", encode(service)),
		js.Global().Get("JSON").Call("parse", encode(env)), grant)

	host := state.Get("host")
	api := js.Global().Get("Object").New()
	registerPublisher(api)
	if !api.Get("publish").IsUndefined() {
		t.Fatal("runtime exposed publication without an app owner")
	}
	runtimeMu.Lock()
	before := len(runtimeResources)
	runtimeMu.Unlock()
	options := map[string]string{"control_url": server, "project": "team/project", "environment": scope.Name,
		"reference": "setup_" + strings.Repeat("A", 22)}
	open := func() (js.Value, error) {
		return publisherAwait(t.Context(), api.Call("openPublisher", encode(options), host), nil)
	}
	owner, err := open()
	if err != nil || owner.Get("publisherIdentityID").String() != lease.PublisherIdentityId || owner.Get("environmentID").String() != scope.EnvironmentId {
		t.Fatal("wrong app registration", err, state.Get("calls").Call("join", ", ").String())
	}
	keys, assertions := state.Get("keys"), state.Get("assertions")
	if keys.Length() != 2 || keys.Index(0).String() != keys.Index(1).String() || assertions.Index(0).String() == assertions.Index(1).String() {
		t.Fatal("retry must authorize a fresh assertion for the same key")
	}
	for _, invalid := range []string{`{"service":"other"}`, `{}`, `{"temporary":{"public":false}}`, `{"service":"web","temporary":{}}`, `{"service":"web","credential":"obsolete"}`, `{"service":"web","deployment":"other"}`} {
		if _, err := publisherAwait(t.Context(), owner.Call("publish", invalid, host), nil); err == nil {
			t.Fatal("app published outside its named assignment", invalid)
		}
	}
	run, err := publisherAwait(t.Context(), owner.Call("publish", `{"service":"web"}`, host), nil)
	if err != nil || run.Get("url").String() != "https://web.example.test" {
		t.Fatal("app publisher failed to compose shared service owner", err)
	}
	if _, err := publisherAwait(t.Context(), run.Get("closed"), nil); err == nil {
		t.Fatal("fixture run preparation failure was hidden")
	}
	if _, err := publisherAwait(t.Context(), run.Get("ready"), nil); err == nil {
		t.Fatal("failed service became ready")
	}
	_, _ = publisherAwait(t.Context(), run.Call("close"), nil)
	if state.Get("calls").Call("includes", "DELETE /v1/publisher/services/"+service.Id).Bool() {
		t.Fatal("app handler deleted a retained service")
	}
	want := "POST /v1/services/" + service.Id + "/runs"
	if !state.Get("calls").Call("includes", want).Bool() {
		t.Fatal("app publisher missed shared run preparation")
	}
	if _, err := publisherAwait(t.Context(), owner.Call("close"), nil); err != nil {
		t.Fatal("close failed to release joined owner", err)
	}
	runtimeMu.Lock()
	after := len(runtimeResources)
	runtimeMu.Unlock()
	if after != before {
		t.Fatal("publication survived its joined owner", before, after)
	}
	reloaded, err := open()
	if err != nil || keys.Length() != 3 || keys.Index(2).String() == keys.Index(1).String() || state.Get("storageCalls").Int() != 0 {
		t.Fatal("restart reused a signing key or accessed persisted identity", err)
	}
	if _, err := publisherAwait(t.Context(), reloaded.Call("close"), nil); err != nil {
		t.Fatal(err)
	}
}

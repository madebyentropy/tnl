package public

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	awsstack "github.com/madebyentropy/tnl/deploy/aws"
	"github.com/madebyentropy/tnl/internal/browserpage"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
	failureproblem "github.com/madebyentropy/tnl/internal/failure/problem"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/authorization"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"golang.org/x/oauth2"
)

const (
	integrationCookie      = "__Host-tnl-integration"
	integrationStatePrefix = "integration."
)

type IntegrationBrowserStore interface {
	IntegrationSetupTeam(context.Context, string, time.Time) (string, error)
	ReviewIntegration(context.Context, string, string, string, time.Time) (state.IntegrationReview, error)
	SealIntegrationBrowser(string, state.IntegrationBrowser) (string, error)
	OpenIntegrationBrowser(string, string, time.Time) (state.IntegrationBrowser, error)
}

var integrationPage = browserpage.New(`<p class="eyebrow">[ {{.TeamName}} / {{.Provider}} ]</p>
<h1>{{.Name}}</h1>
{{if eq .Provider "aws"}}
<p>Account <strong>{{.AccountID}}</strong> · {{.Region}}<br>
Amazon ECS on Fargate</p>
{{if not .Paired}}
<details>
<summary>Review permissions · tnl AWS template v1</summary>
<p>The pairing function reads this stack and reports its identity to control. Publishers can describe the RDS databases and EKS clusters you specify, write logs, and read and write certificates in a private S3 bucket shared by this integration.</p>
<p>Manual targets use the publisher's network access without an AWS lookup.</p>
<p>Fargate pulls the publisher image from ECR. Publishers can inspect this ECS service and manage scale-in protection on its tasks. Service Auto Scaling adjusts the task count within your limits.</p>
<p>If the minimum is zero, control can invoke your activation function when a visitor connects. That function can describe and update only this ECS service. It starts one task when the desired count is zero.</p>
<p>Choose subnets with outbound access to control, relays and AWS. Allow the publisher security group to reach your targets. The stack retains the certificate bucket on deletion.</p>
</details>
{{end}}
{{else}}<p>Self-managed host</p>{{end}}
{{if .Paired}}
<p class="intro">Paired. Use <code>via: "{{.Name}}"</code> in an environment to assign its services.</p>
{{if eq .Provider "host"}}<p>On the paired host, start the publisher if it isn't already running:</p>
<pre><code>tnl publisher serve</code></pre>
<p>Use the same state directory you paired. If it holds several installations, add <code>--name</code> with the local installation name.</p>{{end}}
{{else if .Installation}}
<p class="intro">Review the installation before pairing it with {{.TeamName}}.</p>
{{if eq .Provider "host"}}<p>Compare this fingerprint with the one printed by tnl on the host.</p>
<div class="details">Host fingerprint <code class="destination">{{.Installation.RuntimeIdentity}}</code></div>
<p>Approve within 24 hours of pairing. If the request expires, stop any waiting publishers and repeat the pairing command on the same host.</p>
{{else}}
<div class="details">Resource <code class="destination">{{.Installation.ResourceID}}</code>
<p>Publisher identity <code class="destination">{{.Installation.RuntimeIdentity}}</code></p>
{{if .Installation.RuntimeRoleID}}<p>Role ID <code class="destination">{{.Installation.RuntimeRoleID}}</code></p>{{end}}
{{if .Installation.ComputeResource}}<p>Compute <code class="destination">{{.Installation.ComputeResource}}</code></p>{{end}}
{{if .Installation.LauncherARN}}<p>Launcher <code class="destination">{{.Installation.LauncherARN}}</code></p>
<p>Startup from zero is {{if .Installation.OnDemand}}enabled{{else}}disabled{{end}}. Changing the minimum task count can enable or disable this launcher without another approval.</p>{{end}}</div>
{{end}}
<p>This integration is a security boundary. All projects using it share its publishers' network access and cloud permissions. Approval lets you assign environments to it.</p>
<form method="post">
<input type="hidden" name="binding" value="{{.Binding}}">
<button type="submit">pair with {{.TeamName}}</button>
</form>
{{else}}
{{if eq .Provider "aws"}}
{{if .UnsupportedRegion}}
<p>This release has no AWS builds for {{.Region}}. Choose a supported region when creating the integration.</p>
{{else}}
{{if .ConsoleURL}}
<p><a href="{{.ConsoleURL}}" target="_blank" rel="noopener noreferrer">Launch in AWS Console ↗</a></p>
{{else}}
<p>Supply regional artifact pins when deploying. This server has no published bundle for {{.Compute}} in {{.Region}}.</p>
{{end}}
<p>Download <a href="?download=cloudformation">CloudFormation</a> · <a href="?download=pulumi">Pulumi</a> · <a href="?download=terraform">Terraform</a></p>
{{end}}
{{else}}
<p>Run this command on your host:</p>
<pre><code>tnl publisher pair {{.Name}} --team {{.TeamName}} --server {{.ControlURL}} --registration {{.ID}}</code></pre>
<p>Keep the host fingerprint to check before approving.</p>
{{end}}
<p class="intro">Waiting for the installation to report to tnl. You can close this page and return when deployment finishes.</p>
<p><a href="">Check again</a></p>
{{end}}`)

// distinguish login from approval and bind approval to the exact installation
// displayed on this page, even if another stack reports before the click.
func integrationBinding(cookie, reference string) string {
	sum := sha256.Sum256([]byte(cookie + "\x00" + reference))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (h *handler) saveIntegrationCookie(w http.ResponseWriter, r *http.Request, b state.IntegrationBrowser) (string, bool) {
	value, err := h.dependencies.IntegrationBrowser.SealIntegrationBrowser(h.config.ControlURL, b)
	if err != nil {
		writeControlStateProblem(r.Context(), w, "save integration sign-in", err)
		return "", false
	}
	http.SetCookie(w, serverhttp.ControlCookie(h.config.ControlURL, http.Cookie{
		Name: integrationCookie, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: b.ExpiresAt,
	}))
	return value, true
}

func (h *handler) integrationBrowser(r *http.Request) (state.IntegrationBrowser, string) {
	c, err := r.Cookie(serverhttp.ControlCookieName(h.config.ControlURL, integrationCookie))
	if err != nil || h.dependencies.IntegrationBrowser == nil {
		return state.IntegrationBrowser{}, ""
	}
	b, err := h.dependencies.IntegrationBrowser.OpenIntegrationBrowser(h.config.ControlURL, c.Value, time.Now())
	if err != nil {
		return state.IntegrationBrowser{}, ""
	}
	return b, c.Value
}

func (h *handler) beginIntegrationLogin(w http.ResponseWriter, r *http.Request, ref string) {
	now := time.Now()
	team, err := h.dependencies.IntegrationBrowser.IntegrationSetupTeam(r.Context(), ref, now)
	if err != nil {
		if opaqueid.Valid(ref, opaqueid.IntegrationSetupPrefix) && failure.Only(err, state.ErrServiceAccess) {
			writeProblem(w, http.StatusForbidden, controlv1.Forbidden, "this setup URL is no longer available; if approval expired, request a new installation report or repeat the pairing command on the host")
			return
		}
		integrationProblem(w, r, err)
		return
	}
	b := state.IntegrationBrowser{Reference: ref, TeamID: team, Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier(), ExpiresAt: now.Add(5 * time.Minute)}
	callback := h.config.ControlURL + browserCallbackPath
	intent, err := h.dependencies.CompanyBrowser.PrepareCompanyBrowser(r.Context(), team, h.config.OIDCIssuer, h.config.OIDCClientID, callback, now)
	if err != nil {
		writeControlStateProblem(r.Context(), w, "select integration sign-in", err)
		return
	}
	if intent != nil {
		b.CompanyIntent = &state.CompanyIntentBinding{ID: intent.ID, BindingToken: intent.BindingToken, RedirectURI: callback}
		b.Nonce = intent.Nonce
	}
	cookie, ok := h.saveIntegrationCookie(w, r, b)
	if !ok {
		return
	}
	s := integrationStatePrefix + integrationBinding(cookie, "")
	var location string
	if intent != nil {
		location, err = h.browserOIDC.CompanyAuthorizationURL(r.Context(), s, b.Nonce, b.Verifier, intent.ID, intent.BindingToken)
	} else {
		location, err = h.browserOIDC.AuthorizationURL(r.Context(), s, b.Nonce, b.Verifier)
	}
	if err != nil {
		writeUnavailableProblem(r.Context(), w, "discover integration identity provider", "identity provider is unavailable", failure.ServerIdentityProviderUnavailable, err)
		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}

func (h *handler) completeIntegrationLogin(w http.ResponseWriter, r *http.Request, params controlv1.CompletePreviewBrowserLoginParams) {
	b, cookie := h.integrationBrowser(r)
	if h.browserOIDC == nil || b.Verifier == "" || b.AccessToken != "" || params.Code == "" || len(params.Code) > 4096 ||
		params.State != integrationStatePrefix+integrationBinding(cookie, "") {
		writeProblem(w, 403, controlv1.Forbidden, "integration sign-in expired")
		return
	}
	attempt := state.BrowserLoginAttempt{Nonce: b.Nonce, Verifier: b.Verifier, CompanyIntent: b.CompanyIntent}
	lifetime := min(h.config.AccessTokenLifetime, 10*time.Minute)
	issued, ok := h.browserSignIn(w, r, params.Code, attempt, lifetime, lifetime, time.Now())
	if !ok {
		return
	}
	// retain only the access token, scoped by the encrypted cookie to one
	// setup. every review and approval checks the live session again.
	b = state.IntegrationBrowser{Reference: b.Reference, TeamID: b.TeamID, AccessToken: issued.AccessToken.String(), ExpiresAt: issued.AccessExpiresAt}
	if _, ok = h.saveIntegrationCookie(w, r, b); ok {
		http.Redirect(w, r, "/setup/"+b.Reference, http.StatusSeeOther)
	}
}

func (h *handler) integrationSetupPage(w http.ResponseWriter, r *http.Request) {
	w = failureproblem.BrowserResponse(w, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	ref := r.PathValue("reference")
	if !opaqueid.Valid(ref, opaqueid.IntegrationPrefix) && !opaqueid.Valid(ref, opaqueid.IntegrationSetupPrefix) {
		writeProblem(w, 404, controlv1.NotFound, "setup not found")
		return
	}
	if h.dependencies.IntegrationBrowser == nil || h.dependencies.Integrations == nil || h.browserOIDC == nil || h.authorizer == nil || h.dependencies.CompanyBrowser == nil {
		writeProblem(w, 503, controlv1.Unavailable, "integration setup is unavailable")
		return
	}
	b, cookie := h.integrationBrowser(r)
	if b.Reference != ref || b.AccessToken == "" {
		if r.Method != http.MethodGet {
			writeProblem(w, 403, controlv1.Forbidden, "open the setup page again")
			return
		}
		h.beginIntegrationLogin(w, r, ref)
		return
	}
	principal, err := h.authorizer.AuthorizeControlReads(r.Context(), b.AccessToken)
	if errors.Is(err, authorization.ErrUnavailable) {
		writeProblem(w, 503, controlv1.Unavailable, "authorization is unavailable")
		return
	}
	if _, ok := principal.teamIDs[b.TeamID]; err != nil || !ok {
		writeProblem(w, 403, controlv1.Forbidden, "sign in as a team administrator")
		return
	}
	ctx := state.WithControlPrincipal(r.Context(), principal.controlPrincipal)
	review, err := h.dependencies.IntegrationBrowser.ReviewIntegration(ctx, b.TeamID, principal.identityID, ref, time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	binding := integrationBinding(cookie, review.Reference)
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if review.Installation == nil || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != h.config.ControlURL ||
			r.ParseForm() != nil || len(r.PostForm["binding"]) != 1 || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("binding")), []byte(binding)) != 1 {
			writeProblem(w, 403, controlv1.Forbidden, "review the current installation before pairing")
			return
		}
		paired, err := h.dependencies.Integrations.ApproveIntegration(ctx, b.TeamID, principal.identityID, review.Reference, time.Now())
		if err != nil {
			integrationProblem(w, r, err)
			return
		}
		if b.Reference != paired.ID {
			b.Reference = paired.ID
			if _, ok := h.saveIntegrationCookie(w, r, b); !ok {
				return
			}
		}
		http.Redirect(w, r, "/setup/"+paired.ID, http.StatusSeeOther)
		return
	}
	var setup awsstack.Setup
	var unsupported bool
	if !review.Paired && review.Installation == nil && review.Provider == "aws" {
		setup = awsstack.Setup{Name: review.Name, Team: review.TeamName, Registration: review.ID, ControlURL: h.config.ControlURL,
			Region: review.Region}
		if h.config.HostedAWSBuilds {
			setup.Regions = h.config.AWSIntegrations
			_, supported := setup.Regions[review.Region]
			unsupported = !supported
		} else {
			setup.Distribution = h.config.AWSIntegrations[review.Region]
		}
	}
	if query := r.URL.Query(); query.Has("download") {
		kind := query.Get("download")
		if unsupported || setup.Registration == "" || len(query["download"]) != 1 || (kind != "cloudformation" && kind != "pulumi" && kind != "terraform") {
			writeProblem(w, 404, controlv1.NotFound, "installation download not found")
			return
		}
		name, data, err := setup.Download(kind)
		if err != nil {
			writeProblem(w, 503, controlv1.Unavailable, "installation download is unavailable")
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(data)
		return
	}
	browserpage.Headers(w)
	w.Header().Set("Content-Security-Policy", browserpage.FormSecurityPolicy)
	w.Header().Set("Referrer-Policy", "same-origin")
	if !review.Paired && review.Installation == nil {
		w.Header().Set("Refresh", "15")
	}
	_ = integrationPage.Write(w, browserpage.Page{Title: "pair integration", Content: struct {
		state.IntegrationReview
		Binding, ConsoleURL, ControlURL string
		UnsupportedRegion               bool
	}{review, binding, setup.ConsoleURL(), h.config.ControlURL, unsupported}})
}

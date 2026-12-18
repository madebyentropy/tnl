// the Keepalive Worker checks an invitation once. the paired host limits
// every subsequent signature to that turn and that browser process.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json/v2"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sync"
	"time"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

func main() {
	project := flag.String("project", "", "TEAM/PROJECT with a dedicated prod environment")
	flag.Parse()
	token := os.Getenv("AUTHORIZER_TOKEN")
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`).MatchString(token) {
		log.Fatal("set AUTHORIZER_TOKEN to a random base64url secret")
	}
	host, err := tnl.NewAppAuthorizer(tnl.AppAuthorizerOptions{
		Project: *project, Environment: "prod", Integration: "keepalive",
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("control=%s project=%s reference=%s", host.ControlURL(), *project, host.Reference())
	server := http.Server{
		Addr: "127.0.0.1:8091",
		Handler: &authorizer{
			token: token, sign: host.Authorize, now: time.Now, turns: make(map[string]turn),
		},
		ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute,
	}
	log.Fatal(server.ListenAndServe())
}

type authorizer struct {
	token string
	sign  func(context.Context, []byte) ([]byte, error)
	now   func() time.Time
	mu    sync.Mutex
	turns map[string]turn
}

type admission struct {
	RequestID    string `json:"requestID"`
	ReleaseID    string `json:"releaseID"`
	Origin       string `json:"origin"`
	Inviter      string `json:"inviter,omitempty"`
	Bootstrap    bool   `json:"bootstrap"`
	DurationMS   int64  `json:"durationMS"`
	Renewal      bool   `json:"renewal"`
	Registration string `json:"registration"`
}

type turn struct {
	key      [32]byte
	release  string
	origin   string
	inviter  string
	deadline time.Time
}

const maxTurns = 4096

var (
	requestID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	releaseID = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (a *authorizer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RequestURI() != "/authorize" ||
		r.Header.Get("Content-Type") != "application/json" ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.token)) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 20<<10))
	var input admission
	var registration controlv1.IntegrationPublisherRequest
	if err != nil || json.Unmarshal(body, &input, json.RejectUnknownMembers(true)) != nil ||
		!requestID.MatchString(input.RequestID) || !releaseID.MatchString(input.ReleaseID) ||
		input.Origin == "" || input.Bootstrap != (input.Inviter == "") ||
		input.DurationMS <= 0 || input.DurationMS > (65*time.Minute).Milliseconds() ||
		json.Unmarshal([]byte(input.Registration), &registration, json.RejectUnknownMembers(true)) != nil ||
		registration.PublicKey == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	candidate := turn{
		key: sha256.Sum256([]byte(registration.PublicKey)), release: input.ReleaseID,
		origin: input.Origin, inviter: input.Inviter,
		deadline: a.now().Add(time.Duration(input.DurationMS) * time.Millisecond),
	}
	if r.Context().Err() != nil || !a.allowed(input, candidate, false) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	evidence, err := a.sign(ctx, []byte(input.Registration))
	if err != nil || ctx.Err() != nil || !a.allowed(input, candidate, true) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(evidence)
}

// check again after signing: concurrent starts cannot claim the same
// invitation, and waiting for the installation lock cannot extend a turn.
func (a *authorizer) allowed(input admission, candidate turn, commit bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if saved, ok := a.turns[input.RequestID]; ok {
		return saved.deadline.After(now) && saved.key == candidate.key && saved.release == candidate.release &&
			saved.origin == candidate.origin && saved.inviter == candidate.inviter
	}
	if input.Renewal || !candidate.deadline.After(now) {
		return false
	}
	if !commit {
		return true
	}
	for id, saved := range a.turns {
		if !saved.deadline.After(now) {
			delete(a.turns, id)
		}
	}
	if len(a.turns) >= maxTurns {
		return false
	}
	a.turns[input.RequestID] = candidate
	return true
}

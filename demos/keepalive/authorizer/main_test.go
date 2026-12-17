package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func authorizeTurn(ctx context.Context, host *authorizer, input admission, token string) *httptest.ResponseRecorder {
	body, err := json.Marshal(input)
	if err != nil {
		panic(err)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/authorize", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	writer := httptest.NewRecorder()
	host.ServeHTTP(writer, request)
	return writer
}

func TestTurnOnlyReturnsOneProcessSignatureAcrossConcurrentStarts(t *testing.T) {
	signing := make(chan struct{}, 2)
	release := make(chan struct{})
	host := &authorizer{
		token: "fixture", now: time.Now, turns: make(map[string]turn),
		sign: func(ctx context.Context, _ []byte) ([]byte, error) {
			signing <- struct{}{}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return []byte(`{"host_assertion":"signed"}`), nil
			}
		},
	}
	input := admission{
		Origin: "https://site.test", Inviter: "https://donor.test", ReleaseID: strings.Repeat("a", 64),
		DurationMS: 60_000, RequestID: "11111111-1111-4111-8111-111111111111",
	}
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, key := range []string{"first", "second"} {
		start := input
		start.Registration = `{"public_key":"` + key + `"}`
		go func() { results <- authorizeTurn(t.Context(), host, start, host.token) }()
	}
	for range 2 {
		select {
		case <-signing:
		case <-time.After(time.Second):
			t.Fatal("did not reach concurrent signing")
		}
	}
	close(release)
	var codes []int
	for range 2 {
		response := <-results
		codes = append(codes, response.Code)
		if response.Code == http.StatusForbidden && response.Body.Len() != 0 {
			t.Fatal("losing process received evidence")
		}
	}
	slices.Sort(codes)
	if !slices.Equal(codes, []int{http.StatusOK, http.StatusForbidden}) || len(host.turns) != 1 {
		t.Fatal("expected one winner", codes)
	}
}

func TestTurnRequiresAdmissionAndKeepsItsOriginalDeadline(t *testing.T) {
	now := time.Now()
	calls := 0
	host := &authorizer{
		token: "fixture", now: func() time.Time { return now }, turns: make(map[string]turn),
		sign: func(_ context.Context, registration []byte) ([]byte, error) {
			calls++
			if bytes.Contains(registration, []byte("invalid")) {
				return nil, errors.New("private signing failure")
			}
			return []byte(`{"host_assertion":"signed"}`), nil
		},
	}
	start := admission{
		Origin: "https://site.test", Inviter: "https://donor.test", ReleaseID: strings.Repeat("a", 64),
		DurationMS: 60_000, RequestID: "11111111-1111-4111-8111-111111111111",
		Registration: `{"public_key":"first","assertion":"initial"}`,
	}
	check := func(input admission, token string, want int) {
		t.Helper()
		writer := authorizeTurn(t.Context(), host, input, token)
		if writer.Code != want || (writer.Body.Len() > 0) != (want == http.StatusOK) {
			t.Fatalf("got HTTP %d, want %d", writer.Code, want)
		}
	}
	renew := start
	renew.Renewal = true
	renew.Registration = `{"public_key":"first","assertion":"next"}`
	check(start, "wrong", 403)
	check(renew, host.token, 403)
	if calls != 0 {
		t.Fatal("attempted to sign before admission")
	}
	invalid := start
	invalid.Registration = `{"public_key":"invalid"}`
	check(invalid, host.token, 403)
	check(start, host.token, 200)
	now = now.Add(30 * time.Second)
	check(start, host.token, 200)
	check(renew, host.token, 200)
	other := renew
	other.Origin = "https://other.test"
	check(other, host.token, 403)
	other = renew
	other.Inviter = "https://other.test"
	check(other, host.token, 403)
	other = renew
	other.ReleaseID = strings.Repeat("b", 64)
	check(other, host.token, 403)
	other = renew
	other.Registration = `{"public_key":"second"}`
	check(other, host.token, 403)
	other.Renewal = false
	check(other, host.token, 403)
	now = now.Add(30 * time.Second)
	check(renew, host.token, 403)
	if calls != 4 {
		t.Fatal("unexpected authorizations", calls)
	}
	clear(host.turns)
	check(renew, host.token, 403)
	ctx, cancel := context.WithCancel(t.Context())
	host.sign = func(context.Context, []byte) ([]byte, error) {
		cancel()
		return []byte("signed"), nil
	}
	if response := authorizeTurn(ctx, host, start, host.token); response.Code != 403 || response.Body.Len() != 0 || len(host.turns) != 0 {
		t.Fatal("canceled start consumed the invitation")
	}
	host.sign = func(context.Context, []byte) ([]byte, error) {
		now = now.Add(time.Minute)
		return []byte("signed"), nil
	}
	check(start, host.token, 403)
	if len(host.turns) != 0 {
		t.Fatal("signing delay extended the turn")
	}
}

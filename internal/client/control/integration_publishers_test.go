package control

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationPublisherInventoryPinsTeamAndIntegrationAcrossPages(t *testing.T) {
	for _, mode := range []string{"complete", "denied", "repeated-cursor"} {
		t.Run(mode, func(t *testing.T) {
			const cursor = "original+cursor/1="
			calls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "GET" || r.URL.Path != "/v1/integrations/int_selected/publishers" ||
					r.Header.Get("Authorization") != "Bearer selected-access" || r.URL.Query().Get("team_id") != "team-selected" {
					t.Error("publisher inventory changed caller or scope")
				}
				w.Header().Set("Content-Type", "application/json")
				page := controlv1.IntegrationPublisherPage{
					Publishers: []controlv1.IntegrationPublisherObservation{{Publisher: "p-aaaaaaaaaaaa", State: "idle"}},
					NextCursor: new(cursor),
				}
				switch calls {
				case 1:
					if r.URL.Query().Has("cursor") {
						t.Error("unexpected starting cursor")
					}
				case 2:
					if r.URL.Query().Get("cursor") != cursor {
						t.Error("lost the original cursor")
					}
					if mode == "denied" {
						w.Header().Set("Content-Type", "application/problem+json")
						w.WriteHeader(403)
						_ = json.NewEncoder(w).Encode(controlv1.Problem{Type: "https://tnl.dev/p/forbidden", Title: "access denied", Status: 403, Code: controlv1.Forbidden})
						return
					}
					page.Publishers[0].Publisher = "p-bbbbbbbbbbbb"
					if mode == "complete" {
						page.NextCursor = nil
					}
				default:
					t.Error("unexpected inventory retry")
					w.WriteHeader(400)
					return
				}
				_ = json.NewEncoder(w).Encode(page)
			}))
			defer server.Close()
			client, err := New(server.URL, server.Client(), "selected-access")
			if err != nil {
				t.Fatal(err)
			}
			page, err := client.IntegrationPublishers(t.Context(), "team-selected", "int_selected")
			if calls != 2 {
				t.Fatal("expected exactly two pages", calls)
			}
			if mode == "complete" {
				if err != nil || len(page) != 2 || page[0].Publisher != "p-aaaaaaaaaaaa" || page[1].Publisher != "p-bbbbbbbbbbbb" {
					t.Fatal("lost inventory order", page, err)
				}
				return
			}
			if err == nil || page != nil {
				t.Fatal("returned partial inventory", page, err)
			}
			var problem *ProblemError
			if mode == "denied" && (!errors.As(err, &problem) || problem.Status != http.StatusForbidden) {
				t.Fatal("lost authorization failure", err)
			}
		})
	}
}

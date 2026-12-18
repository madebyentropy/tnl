package public

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type integrationRemovalStore struct {
	IntegrationStore
	err   error
	calls int
}

func (s *integrationRemovalStore) RemoveIntegration(_ context.Context, team, actor, id string, now time.Time) error {
	if team != "team_1" || actor != testControlReadPrincipal().identityID || id != "int_selected" || now.IsZero() {
		panic("removal lost its current administrator or installation")
	}
	s.calls++
	return s.err
}

func TestIntegrationRemovalHTTPKeepsIndependentFailures(t *testing.T) {
	fault := errors.New("private independent cleanup fault")
	type outcome struct {
		name   string
		err    error
		status int
		code   controlv1.ProblemCode
	}
	for _, test := range []outcome{
		{"committed", nil, 204, ""},
		{"member denied", state.ErrServiceAccess, 403, controlv1.Forbidden},
		{"manager denied", state.ErrServiceManagerRequired, 403, controlv1.Forbidden},
		{"company denied", errors.Join(state.ErrServiceAccess, state.ErrAuthorityAccess), 403, controlv1.Forbidden},
		{"in use", state.ErrIntegrationInUse, 409, controlv1.Conflict},
		{"conflict", state.ErrServiceConflict, 409, controlv1.Conflict},
		{"invalid", state.ErrProjectConfigurationInvalid, 400, controlv1.InvalidRequest},
		{"storage deadline", context.DeadlineExceeded, 503, controlv1.Unavailable},
		{"admission", state.ErrPublicationAdmissionFull, 503, controlv1.Unavailable},
		{"canceled", context.Canceled, 500, controlv1.Internal},
	} {
		forms := []outcome{{"direct", test.err, test.status, test.code}}
		if test.err != nil {
			forms = append(forms,
				outcome{"wrapped", fmt.Errorf("operation: %w", test.err), test.status, test.code},
				outcome{"joined fault", errors.Join(test.err, fault), 500, controlv1.Internal},
				outcome{"rollback fault", &state.RollbackFailure{OperationErr: test.err, RollbackErr: fault}, 500, controlv1.Internal})
		}
		for _, form := range forms {
			t.Run(test.name+"/"+form.name, func(t *testing.T) {
				store := &integrationRemovalStore{err: form.err}
				authorizer := &recordingAuthorizer{principal: testControlReadPrincipal()}
				h := &handler{dependencies: Stores{Integrations: store}, authorizer: authorizer}
				request := httptest.NewRequest(http.MethodDelete, "/", nil)
				request.Header.Set("Authorization", "Bearer private-human-token")
				response := httptest.NewRecorder()
				h.RemoveIntegration(response, request, "int_selected", controlv1.RemoveIntegrationParams{TeamId: "team_1"})
				if response.Code != form.status || store.calls != 1 || len(authorizer.readTokens) != 1 {
					t.Fatal("removal lost its error or repeated a mutation", response.Code, store.calls, response.Body.String())
				}
				if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("WWW-Authenticate") != "" {
					t.Fatal("removal allowed caching or requested new credentials")
				}
				if form.err == nil {
					if response.Body.Len() != 0 {
						t.Fatal("successful removal returned a body")
					}
					return
				}
				var problem controlv1.Problem
				if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil || problem.Code != form.code || strings.Contains(response.Body.String(), "private") {
					t.Fatal("invalid or unsanitized removal problem", err)
				}
			})
		}
	}
}

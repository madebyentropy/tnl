package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/madebyentropy/tnl/internal/client/state/clientstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// resetDemoFeedback replaces only disposable demo content. it retains the clock
// so event cursors never move backwards. examples have no verified identity.
func (s *Store) ResetDemoFeedback(ctx context.Context, scope controlv1.FeedbackScope, epoch string, examples []controlv1.FeedbackThread) (changed bool, retErr error) {
	if !opaqueid.Valid(scope.PreviewId, opaqueid.PreviewPrefix) || !opaqueid.Valid(scope.ServiceId, opaqueid.ServicePrefix) ||
		!opaqueid.Valid(scope.ServiceRunId, opaqueid.ServiceRunPrefix) || scope.RunNumber < 1 || scope.Service != "demo" ||
		len(epoch) != 10 || len(examples) < 1 || len(examples) > 3 {
		return false, ErrFeedbackInvalid
	}
	project := "demo/" + scope.PreviewId
	tx, err := s.database.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer rollbackFeedback(tx, &retErr)
	q := s.database.queries.WithTx(tx)
	if err := q.EnsureFeedbackClock(ctx, clientstatedb.EnsureFeedbackClockParams{ServerOrigin: s.controlEndpoint, ProjectRoot: project, PreviewID: scope.PreviewId}); err != nil {
		return false, err
	}
	const actor = "tnl-demo-example"
	key := "example/" + epoch + "/0"
	_, err = q.LocalFeedbackReportRetry(ctx, clientstatedb.LocalFeedbackReportRetryParams{
		ServerOrigin: s.controlEndpoint, ProjectRoot: project, PreviewID: scope.PreviewId,
		ServiceID: scope.ServiceId, ServiceRunID: scope.ServiceRunId, ActorReference: actor, IdempotencyKey: key,
	})
	if err == nil {
		return false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err := q.ResetDemoFeedbackThreads(ctx, clientstatedb.ResetDemoFeedbackThreadsParams{ServerOrigin: s.controlEndpoint, ProjectRoot: project, PreviewID: scope.PreviewId}); err != nil {
		return false, err
	}
	now := s.database.now().UTC()
	for i, example := range examples {
		if !validFeedbackText(example.Report.Text, 4000) {
			return false, ErrFeedbackInvalid
		}
		id, err := opaqueid.New(opaqueid.FeedbackPrefix)
		if err != nil {
			return false, err
		}
		cursor, err := q.ReserveLocalFeedbackCursor(ctx, clientstatedb.ReserveLocalFeedbackCursorParams{ServerOrigin: s.controlEndpoint, ProjectRoot: project, PreviewID: scope.PreviewId})
		if err != nil {
			return false, err
		}
		example.Id, example.Scope, example.SchemaVersion = id, scope, 1
		example.State, example.MessageCount, example.LatestEventCursor = controlv1.Open, 1, cursor
		example.Report.Author = &controlv1.FeedbackAuthor{DisplayName: "tnl demo — example", Verified: false}
		example.Report.CreatedAt = now
		raw, err := json.Marshal(example)
		if err != nil {
			return false, err
		}
		digest := sha256.Sum256(raw)
		key := fmt.Sprintf("example/%s/%d", epoch, i)
		if err := q.CreateLocalFeedbackThread(ctx, clientstatedb.CreateLocalFeedbackThreadParams{
			ID: id, ServerOrigin: s.controlEndpoint, ProjectRoot: project, PreviewID: scope.PreviewId, ServiceID: scope.ServiceId, ServiceRunID: scope.ServiceRunId,
			PagePath: scope.PagePath, LatestEventCursor: cursor, Report: string(raw), ActorReference: actor, IdempotencyKey: key, RequestDigest: digest[:],
		}); err != nil {
			return false, err
		}
		event := controlv1.FeedbackEvent{SchemaVersion: 1, Cursor: cursor, FeedbackId: id, Type: controlv1.FeedbackEventType("thread.created"), Actor: controlv1.FeedbackEventActor("implementer"), Author: example.Report.Author, At: now}
		wire, err := json.Marshal(event)
		if err != nil {
			return false, err
		}
		if err := q.InsertLocalFeedbackEvent(ctx, clientstatedb.InsertLocalFeedbackEventParams{FeedbackID: id, Cursor: cursor, ActorKind: string(event.Actor), ActorReference: actor, IdempotencyKey: key, RequestDigest: digest[:], Event: string(wire)}); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

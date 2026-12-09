package state

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
)

// ReadHostedAdoption returns only aggregate account counts. it never joins
// anonymous installation identifiers or exports the account exclusion policy.
func (d *Database) ReadHostedAdoption(ctx context.Context, issuer string, subjects, teams, publishers []string, now time.Time) (observability.HostedAdoptionSnapshot, error) {
	row, err := controlstatedb.New(d.pool).HostedAdoptionSnapshot(ctx, controlstatedb.HostedAdoptionSnapshotParams{
		ObservedAt: pgtype.Timestamptz{Time: now, Valid: true},
		Issuer:     pgtype.Text{String: issuer, Valid: true}, ExcludedSubjects: subjects, ExcludedTeams: teams, ExcludedPublishers: publishers,
	})
	if err != nil {
		return observability.HostedAdoptionSnapshot{}, failure.Wrap("sample hosted account adoption", failure.ServerWorkerFailed, err)
	}
	return observability.HostedAdoptionSnapshot{ObservedAt: now, Today: row.TodayCount, Week: row.WeekCount, Month: row.MonthCount}, nil
}

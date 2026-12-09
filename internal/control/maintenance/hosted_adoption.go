package maintenance

import (
	"context"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
)

func RunHostedAdoption(ctx context.Context, database *controlstate.Database, metrics *observability.Metrics, issuer string, subjects, teams, publishers []string) error {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		snapshot, err := database.ReadHostedAdoption(attempt, issuer, subjects, teams, publishers, time.Now())
		if err == nil {
			metrics.ReplaceHostedAdoption(snapshot)
		} else if ctx.Err() == nil {
			operatorlog.ReportContext(attempt, "sample hosted account adoption", failure.ServerWorkerFailed, "", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

package state

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/security/visitortoken"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

// IngressServiceRun contains the facts ingress needs before a visitor arrives.
// source authority proves the original socket addresses, not visitor permission.
type IngressServiceRun struct {
	ServiceID, RunID, Protocol, Hostname string
	RunHostname                          *string
	AliasDNSUntil                        *time.Time
	RunNumber, EndpointRevision          int64
	Port                                 int
	ValidUntil                           time.Time
	Anonymous                            bool
	RegionalRouting                      bool
	IP                                   *controlv1.VisitorPolicyIP
	Traffic                              trafficlimits.Limits
	Relays                               []ServiceRelay
	SourceAuthority                      []byte
	SourceKey                            []byte
	RecoveryEpisodeID                    *int64
}

type IngressServices struct {
	ObservedAt      time.Time
	ValidUntil      time.Time
	Runs            []IngressServiceRun
	UnavailableRuns []IngressServiceRun
	OnDemandHTTP    []OnDemandHTTPService
}

// ReadIngressServices reads current serving facts without locking publication
// rows or writing visitor records. ingress replaces its local view as one unit.
func (d *Database) ReadIngressServices(ctx context.Context, identity IngressLeaseIdentity, now time.Time) (result IngressServices, retErr error) {
	if validateIngressLeaseIdentity(identity) != nil {
		return result, ErrIngressLeaseStale
	}
	tx, err := d.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "read ingress services", &retErr)()
	q := controlstatedb.New(tx)
	lease, err := q.GetIngressServingLease(ctx, controlstatedb.GetIngressServingLeaseParams{
		IngressID: identity.IngressID, IngressRunID: identity.IngressRunID,
		IngressLeaseRevision: int64(identity.IngressLeaseRevision), Now: timestamptz(now),
	})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && lease.Draining {
		return result, ErrIngressLeaseStale
	}
	if err != nil {
		return result, err
	}
	ports, err := ingressPortInventory(lease.ServicePortRanges)
	if err != nil {
		return result, err
	}
	live, err := q.ListLiveIngressRuns(ctx, controlstatedb.ListLiveIngressRunsParams{
		IngressPoolID: lease.IngressPoolID, Now: timestamptz(now),
	})
	if err != nil {
		return result, err
	}
	rows, err := d.readIngressObservations(ctx, q, lease.IngressPoolID, live, now)
	if err != nil {
		return result, err
	}
	result.ObservedAt = now
	result.ValidUntil = minTime(now.Add(d.servingTolerance()), lease.ServingUntil.Time)
	result.Runs = make([]IngressServiceRun, 0, len(rows))
	ids := make([]string, 0, len(rows))
	serviceIDs := make([]string, 0, len(rows))
	for _, run := range live {
		o, ok := rows[run.ID]
		if !ok {
			continue
		}
		ids = append(ids, run.ID)
		if len(serviceIDs) == 0 || serviceIDs[len(serviceIDs)-1] != o.row.ServiceID {
			serviceIDs = append(serviceIDs, o.row.ServiceID)
		}
	}
	if lease.Https {
		eligible, err := q.ListOnDemandHTTPServices(ctx, lease.IngressPoolID)
		if err != nil {
			return result, err
		}
		for _, service := range eligible {
			result.OnDemandHTTP = append(result.OnDemandHTTP, OnDemandHTTPService{Target: HTTPActivationTarget{
				ServiceID: service.ServiceID, AssignmentID: service.AssignmentID,
				Hostname: service.CertificateHostname, EndpointRevision: service.EndpointRevision,
			}})
			serviceIDs = append(serviceIDs, service.ServiceID)
		}
	}
	configurations, err := d.serviceConfigurations(ctx, q, serviceIDs)
	if err != nil {
		return result, err
	}
	for i, entry := range result.OnDemandHTTP {
		declaration := configurations[entry.Target.ServiceID]
		if declaration == nil {
			return result, ErrServiceAccess
		}
		if settings := declaration.HTTP; settings != nil && settings.Access != nil {
			result.OnDemandHTTP[i].IP, err = d.serviceIPPolicy(entry.Target.ServiceID, settings.Access.IP)
			if err != nil {
				return result, err
			}
		}
	}
	connections, err := q.ListIngressServiceRelays(ctx, controlstatedb.ListIngressServiceRelaysParams{
		ServiceRunIds: ids, Now: timestamptz(now),
	})
	if err != nil {
		return result, err
	}
	relays := make(map[string][]ServiceRelay, len(rows))
	for _, slot := range connections {
		relays[slot.ServiceRunID] = append(relays[slot.ServiceRunID], ServiceRelay{
			RelayAddress:          slot.RelayAddress,
			PublisherConnectionID: slot.PublisherConnectionID, ConnectionSlot: slot.ConnectionSlot,
			ConnectionAssignmentRevision: slot.ConnectionAssignmentRevision, RelayServiceID: slot.RelayServiceID,
			RelayID: slot.RelayID, RelayRunID: slot.RelayRunID, RelayLeaseRevision: slot.RelayLeaseRevision,
			InternalRelayAddress: slot.InternalRelayAddress, TLSServerName: slot.TlsServerName,
			LeaseExpiresAt: slot.LeaseExpiresAt.Time, ServingUntil: slot.ServingUntil.Time,
			Region: slot.Region,
		})
	}
	for _, run := range live {
		o, ok := rows[run.ID]
		if !ok {
			continue
		}
		row := o.row
		if row.Protocol == "http" && !lease.Https ||
			row.Protocol != "http" && !ports.Contains(int(row.ServicePort.Int32)) {
			continue
		}
		connected := relays[run.ID]
		// loss of the last relay demotes a previously ready run to starting.
		// its publisher heartbeat still authorizes existing peer visitors.
		if !run.Routable {
			connected = nil
		}
		until := minTime(result.ValidUntil, run.ValidUntil.Time)
		if row.PermissionUntil.Valid {
			until = minTime(until, row.PermissionUntil.Time)
		}
		// source proofs use whole seconds. omit a run with no usable deadline
		// instead of failing every other service's refresh.
		if until.Unix() <= now.Unix() {
			continue
		}
		entry := IngressServiceRun{ServiceID: row.ServiceID, RunID: run.ID, RunNumber: row.RunNumber,
			Protocol: row.Protocol, Hostname: row.CertificateHostname, Port: int(row.ServicePort.Int32),
			EndpointRevision: row.EndpointRevision, ValidUntil: until, Relays: connected}
		if row.AliasHostname != "" {
			entry.RunHostname = &row.AliasHostname
			if row.AliasDnsUntil.Valid {
				entry.AliasDNSUntil = new(minTime(until, row.AliasDnsUntil.Time))
			}
		}
		if run.RecoveryEpisodeID.Valid {
			entry.RecoveryEpisodeID = &run.RecoveryEpisodeID.Int64
		}
		entry.Traffic, err = decodeRunTraffic(row.TrafficLimits)
		if err != nil {
			return result, err
		}
		var settings *config.HTTPService
		declaration, found := configurations[row.ServiceID]
		if !found {
			return result, ErrServiceAccess
		}
		if declaration != nil {
			settings = declaration.HTTP
		}
		entry.RegionalRouting = row.Protocol == "http" && (settings == nil || settings.Routing == nil || *settings.Routing != "round-robin")
		if settings != nil && settings.Access != nil {
			entry.Anonymous = row.Protocol == "http" && settings.Access.VisitorMode() == "anonymous"
			entry.IP, err = d.serviceIPPolicy(row.ServiceID, settings.Access.IP)
			if err != nil {
				return result, err
			}
		}
		master, err := visitortoken.ServiceVisitorSourceKey(run.RunTokenDigest, run.ID, uint64(row.RunNumber))
		if err != nil {
			return result, err
		}
		authority, key, err := visitortoken.IssueVisitorSourceAuthority(master, tunnelv1.VisitorSourceAuthority{
			ServiceID: row.ServiceID, ServiceRunID: run.ID, RunNumber: uint64(row.RunNumber), EndpointRevision: row.EndpointRevision,
			IngressID: identity.IngressID, IngressRunID: identity.IngressRunID,
			IngressLeaseRevision: identity.IngressLeaseRevision, VisitorPolicyRevision: row.VisitorPolicyRevision,
			ValidUntil: until.Unix(),
		}, now)
		if err != nil {
			return result, err
		}
		entry.SourceAuthority, err = authority.MarshalBinary()
		if err != nil {
			return result, err
		}
		entry.SourceKey = key[:]
		if len(connected) == 0 {
			result.UnavailableRuns = append(result.UnavailableRuns, entry)
		} else {
			result.Runs = append(result.Runs, entry)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return result, err
	}
	d.ingressReads.replace(lease.IngressPoolID, rows)
	return result, nil
}

package state

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

// a reference selects a team for sign-in, never an actor or a permission.
// the browser must still prove current team administration after sign-in.
func (d *Database) IntegrationSetupTeam(ctx context.Context, provider, reference string, now time.Time) (string, error) {
	var team string
	err := d.pool.QueryRow(ctx, `SELECT team_id FROM control.integrations
		WHERE (id=$1 OR installation_id=$1) AND provider=$2 AND removed_at IS NULL
		UNION ALL SELECT team_id FROM control.integration_installations
		WHERE id=$1 AND provider=$2 AND approve_before>$3`, reference, provider, now).Scan(&team)
	return team, publisherLookupError(err, ErrServiceAccess)
}

type IntegrationReview struct {
	TeamName string
	Integration
	Installation *VerifiedInstallation
	Reference    string
}

func (d *Database) ReviewIntegration(ctx context.Context, team, actor, reference string, now time.Time) (review IntegrationReview, err error) {
	err = d.editIntegration(ctx, team, actor, now, func(e *integrationEdit) error {
		if err := e.tx.QueryRow(ctx, `SELECT display_name FROM control.teams WHERE id=$1`, team).Scan(&review.TeamName); err != nil {
			return err
		}
		review.TeamID = team
		if opaqueid.Valid(reference, opaqueid.IntegrationSetupPrefix) {
			// a host or stack keeps its original setup URL after approval.
			// resolve only this installation, even if its name is reused.
			err := e.tx.QueryRow(ctx, `SELECT id,name,provider,compute,account_id,region
				FROM control.integrations WHERE installation_id=$1 AND team_id=$2 AND removed_at IS NULL`,
				reference, team).Scan(&review.ID, &review.Name, &review.Provider, &review.Compute,
				&review.AccountID, &review.Region)
			if !errors.Is(err, pgx.ErrNoRows) {
				review.Paired = err == nil
				return err
			}
		}
		if opaqueid.Valid(reference, opaqueid.IntegrationPrefix) {
			// a pending registration can receive multiple setup attempts. show
			// the latest proof, but submit the exact reviewed reference.
			err := e.tx.QueryRow(ctx, `SELECT i.id,i.name,i.provider,i.compute,i.account_id,i.region,
				i.installation_id IS NOT NULL,COALESCE((SELECT p.id FROM control.integration_installations p
					WHERE p.requested_integration_id=i.id AND p.requested_name=i.name AND p.approve_before>$3
					ORDER BY p.verified_at DESC,p.id LIMIT 1),'')
				FROM control.integrations i WHERE i.id=$1 AND i.team_id=$2 AND i.removed_at IS NULL`,
				reference, team, e.clock.current()).Scan(&review.ID, &review.Name, &review.Provider, &review.Compute,
				&review.AccountID, &review.Region, &review.Paired, &reference)
			if err != nil {
				return publisherLookupError(err, ErrServiceAccess)
			}
			if review.Paired || reference == "" {
				return nil
			}
		}
		p, err := e.installation(ctx, reference)
		if err != nil {
			return err
		}
		review.IntegrationSpec, review.ID, review.Installation, review.Reference = p.IntegrationSpec, p.RequestedIntegrationID, &p, reference
		return nil
	})
	return review, err
}

// short-lived, encrypted browser state is bound to the control origin and
// this setup. only a callback exchanges a login for a non-refreshable session.
type IntegrationBrowser struct {
	Provider, Reference, TeamID string
	Nonce, Verifier             string
	CompanyIntent               *CompanyIntentBinding
	AccessToken                 string
	ExpiresAt                   time.Time
}

func (d *Database) SealIntegrationBrowser(origin string, b IntegrationBrowser) (string, error) {
	if origin == "" || d.storageKey == nil {
		return "", ErrServiceAccess
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sealed, err := d.storageKey.Seal("integration-browser/v1:"+origin, plain)
	if err != nil {
		return "", err
	}
	return d.storageKey.CurrentID() + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (d *Database) OpenIntegrationBrowser(origin, cookie string, now time.Time) (IntegrationBrowser, error) {
	id, encoded, ok := strings.Cut(cookie, ".")
	if !ok || len(cookie) > 3800 || origin == "" || d.storageKey == nil {
		return IntegrationBrowser{}, ErrServiceAccess
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return IntegrationBrowser{}, ErrServiceAccess
	}
	plain, _, err := d.storageKey.Open(id, "integration-browser/v1:"+origin, sealed)
	var b IntegrationBrowser
	if err != nil || json.Unmarshal(plain, &b) != nil || !b.ExpiresAt.After(now) {
		return IntegrationBrowser{}, ErrServiceAccess
	}
	return b, nil
}

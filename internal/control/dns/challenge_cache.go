package dns

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/madebyentropy/tnl/internal/failure"
)

type challengeCacheInvalid struct {
	condition string
	cause     error
}

func (e *challengeCacheInvalid) Error() string                 { return e.condition }
func (e *challengeCacheInvalid) Unwrap() error                 { return e.cause }
func (e *challengeCacheInvalid) Code() string                  { return "dns.challenge_cache_invalid" }
func (e *challengeCacheInvalid) Terminal() bool                { return true }
func (e *challengeCacheInvalid) FailureReason() failure.Reason { return failure.ServerDNSConflict }

// challengeCacheLifetime uses the pre-write TXT snapshot and RFC 2308 negative
// bound. the new RRset's TTL is not evidence of an earlier positive answer.
func (p *Route53Provider) challengeCacheLifetime(ctx context.Context, record ChallengeRecord, existing *types.ResourceRecordSet) (time.Duration, error) {
	var seconds int64
	if existing != nil {
		if existing.TTL == nil || *existing.TTL < 0 || *existing.TTL > 4294967295 {
			return 0, &challengeCacheInvalid{condition: "DNS challenge TXT cache lifetime is invalid"}
		}
		seconds = *existing.TTL
	}
	apex, err := p.listRecordSets(ctx, record.ZoneID, record.ZoneDomain)
	if err != nil {
		return 0, err
	}
	for _, rr := range apex {
		if rr.Type != types.RRTypeSoa {
			continue
		}
		if rr.TTL == nil || *rr.TTL < 0 || *rr.TTL > 4294967295 || len(rr.ResourceRecords) != 1 {
			return 0, &challengeCacheInvalid{condition: "DNS zone negative cache lifetime is invalid"}
		}
		fields := strings.Fields(aws.ToString(rr.ResourceRecords[0].Value))
		if len(fields) != 7 {
			return 0, &challengeCacheInvalid{condition: "DNS zone SOA record is invalid"}
		}
		minimum, err := strconv.ParseUint(fields[6], 10, 32)
		if err != nil {
			return 0, &challengeCacheInvalid{condition: "DNS zone negative cache minimum is invalid", cause: err}
		}
		return time.Duration(max(seconds, min(*rr.TTL, int64(minimum)))) * time.Second, nil
	}
	return 0, &challengeCacheInvalid{condition: "DNS zone has no SOA cache lifetime"}
}

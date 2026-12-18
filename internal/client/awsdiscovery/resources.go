package awsdiscovery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/madebyentropy/tnl/internal/config"
)

type Resource struct {
	Name, Protocol string
}

var ErrInventory = errors.New("could not list AWS resources; check the profile's read permissions or enter the identifier manually")

// Resources lists only the requested target kind, in the integration's region.
// unlike an offline registration, even the default profile must prove its account.
func Resources(ctx context.Context, profile string, expected Account, kind string) ([]Resource, error) {
	if !accountID.MatchString(expected.ID) || !validRegion(expected.Region) {
		return nil, ErrInventory
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cfg, _, err := verifiedProfile(ctx, profile, expected)
	if err != nil {
		return nil, err
	}
	var items []Resource
	addDB := func(id, resource, engine *string, prefix string) error {
		name, protocol := aws.ToString(id), config.RDSProtocol(aws.ToString(engine))
		if protocol == "" {
			return nil
		}
		a, err := arn.Parse(aws.ToString(resource))
		if err != nil || a.AccountID != expected.ID || a.Region != expected.Region || a.Service != "rds" || a.Resource != prefix+name || name == "" {
			return ErrInventory
		}
		items = append(items, Resource{Name: name, Protocol: protocol})
		return nil
	}
	switch kind {
	case "rds_instance":
		pages := rds.NewDescribeDBInstancesPaginator(rds.NewFromConfig(cfg), &rds.DescribeDBInstancesInput{})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, ErrInventory
			}
			for _, db := range page.DBInstances {
				if err := addDB(db.DBInstanceIdentifier, db.DBInstanceArn, db.Engine, "db:"); err != nil {
					return nil, err
				}
			}
		}
	case "rds_cluster":
		pages := rds.NewDescribeDBClustersPaginator(rds.NewFromConfig(cfg), &rds.DescribeDBClustersInput{})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, ErrInventory
			}
			for _, db := range page.DBClusters {
				if err := addDB(db.DBClusterIdentifier, db.DBClusterArn, db.Engine, "cluster:"); err != nil {
					return nil, err
				}
			}
		}
	case "eks":
		pages := eks.NewListClustersPaginator(eks.NewFromConfig(cfg), &eks.ListClustersInput{})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, ErrInventory
			}
			for _, name := range page.Clusters {
				items = append(items, Resource{Name: name, Protocol: "kubernetes"})
			}
		}
	default:
		return nil, ErrInventory
	}
	slices.SortFunc(items, func(a, b Resource) int { return strings.Compare(a.Name, b.Name) })
	return items, nil
}

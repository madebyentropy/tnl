package muxsession_test

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func TestIntegrationRTTFirstReadAfterIdle(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	muxsession.CheckRTTFirstReadAfterIdle(t)
}

package muxsession_test

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
)

func TestLoadTransportResources(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierRuntimeLoad)
	muxsession.MeasureTransportResources(t)
}

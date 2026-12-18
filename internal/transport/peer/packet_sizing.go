//go:build !tnlquictest

package peer

import quic "github.com/quic-go/quic-go"

type packetSizing struct{}

func (*packetSizing) configure(*quic.Config) {}
func (*packetSizing) reduced() bool          { return false }
func (*packetSizing) preferSmall(bool)       {}

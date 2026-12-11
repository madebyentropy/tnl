package ippolicy

import (
	"crypto/sha256"
	"net/netip"
	"testing"
)

func FuzzIPPolicyMembership(f *testing.F) {
	for _, seed := range [][2]string{
		{"192.0.2.0/24", "192.0.2.99"},
		{"::ffff:192.0.2.0/120", "::ffff:192.0.2.99"},
		{"2001:db8::/32", "2001:db8:1::1"},
		{"0.0.0.0/0", "203.0.113.1"},
		{"::/0", "fe80::1%en0"},
	} {
		f.Add(seed[0], seed[1], "test-key")
	}
	f.Fuzz(func(t *testing.T, network, address, material string) {
		key := sha256.Sum256([]byte(material))
		prefix, prefixErr := netip.ParsePrefix(network)
		source, sourceErr := netip.ParseAddr(address)
		entry, err := Hash(key, prefix)
		if err != nil {
			if prefixErr == nil && !prefix.Addr().Is4In6() && key != [32]byte{} {
				t.Fatal("valid prefix rejected", err)
			}
			return
		}
		policy, err := New(key, []Entry{entry, entry})
		if err != nil {
			t.Fatal("hashed policy could not be reconstructed", err)
		}
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		expected := sourceErr == nil && source.Zone() == "" && prefix.Masked().Contains(source.Unmap())
		if policy.Allows(source) != expected {
			t.Fatal("hashed policy disagrees with CIDR membership")
		}
		empty, err := New(key, nil)
		if err != nil || empty.Allows(source) {
			t.Fatal("empty policy granted access")
		}
		if _, err := ParseDigest(entry.Digest); err != nil {
			t.Fatal("policy emitted a noncanonical digest")
		}
		entry.Digest += "="
		if _, err := New(key, []Entry{entry}); err == nil {
			t.Fatal("noncanonical digest was accepted")
		}
	})
}

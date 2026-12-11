package peer

// Current checks that an observation token still names an installed carrier.
// equal counters alone do not prove availability after a failed installation
// or retirement; tokens from another slot are never interchangeable.
func (s *CarrierSlot) Current(revision carrierRevision) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return revision.slot == s && revision.revision == s.revision && !s.closed && s.current != nil
}

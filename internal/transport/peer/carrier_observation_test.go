package peer

import "testing"

func TestPeerObservationTokenRequiresLiveInstalledCarrier(t *testing.T) {
	slot, other := NewCarrierSlot(), NewCarrierSlot()
	defer slot.Close()
	defer other.Close()
	if slot.Current(slot.Generation()) {
		t.Fatal("empty slot reported a current physical carrier")
	}
	carrier, remote := memoryPair()
	defer remote.Close()
	if err := slot.Install(carrier); err != nil {
		t.Fatal(err)
	}
	installed := slot.Generation()
	if !slot.Current(installed) || other.Current(installed) {
		t.Fatal("carrier token lost its exact slot identity")
	}
	slot.retire(installed)
	if slot.Current(installed) || slot.Current(slot.Generation()) {
		t.Fatal("token captured after retirement appeared current")
	}
	carrier, successor := memoryPair()
	defer successor.Close()
	if err := slot.Install(carrier); err != nil {
		t.Fatal(err)
	}
	next := slot.Generation()
	if slot.Current(installed) || !slot.Current(next) {
		t.Fatal("replacement reused predecessor evidence")
	}
	if err := slot.Close(); err != nil {
		t.Fatal(err)
	}
	if slot.Current(next) || slot.Current(slot.Generation()) {
		t.Fatal("closed slot retained a current observation")
	}
}

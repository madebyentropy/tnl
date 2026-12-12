package peer

import (
	"context"
	"testing"
	"time"
)

func TestDeliveryObservationFencesRetiredCarrierAndBinding(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slot := NewCarrierSlot()
	carrier, remote := memoryPair()
	defer remote.Close()
	if err := slot.Install(carrier); err != nil {
		t.Fatal(err)
	}
	defer slot.Close()
	e := &Endpoint{ctx: ctx, bindingActive: true, binding: testBinding(1), config: Config{PathTimeout: time.Second}}
	e.paths[RelayA] = &path{carrier: slot}
	if _, ok := e.ObserveDelivery(); ok {
		t.Fatal("installation alone manufactured a delivery observation")
	}
	e.paths[RelayA].revision = slot.Generation()
	e.paths[RelayA].alive, e.paths[RelayA].ack = true, time.Now()
	got, ok := e.ObserveDelivery()
	if !ok || got.Path != RelayA || got.Binding != e.binding || got.Carrier != slot.Generation() || got.ObservedAt.IsZero() {
		t.Fatal("observation lost selected binding", got, ok)
	}
	if err := slot.Install(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.ObserveDelivery(); ok {
		t.Fatal("retired carrier kept its old observation")
	}
	carrier, replacement := memoryPair()
	defer replacement.Close()
	if err := slot.Install(carrier); err != nil {
		t.Fatal(err)
	}
	if got.Carrier == slot.Generation() {
		t.Fatal("replacement reused the old carrier observation")
	}
	e.paths[RelayA].revision = slot.Generation()
	e.paths[RelayA].alive, e.paths[RelayA].ack = true, time.Now()
	e.bindingActive = false
	if _, ok := e.ObserveDelivery(); ok {
		t.Fatal("inactive binding reported selected delivery")
	}
	e.bindingActive = true
	cancel()
	if _, ok := e.ObserveDelivery(); ok {
		t.Fatal("closed owner reported selected delivery")
	}
}

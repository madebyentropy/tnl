package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
)

// save the state after each edit. replay needs neither the generator nor a
// dictionary of profile names. an unchanged queue retains its loss history.
func networkEvents(c connectorNATCase, rng *rand.Rand) []networkStep {
	healthy := nightlyConditions[0]
	s := networkStep{networkCondition: healthy}
	var steps []networkStep
	record := func(name string, seconds int) {
		s.Name, s.Seconds = name, seconds
		if len(steps) == 0 || !sameQueues(steps[len(steps)-1], s) {
			s.Seeds = [2]uint32{rng.Uint32() | 1, rng.Uint32() | 1}
		}
		steps = append(steps, s)
	}
	direction := func() string { return []string{"up", "down"}[rng.IntN(2)] }
	duration := func() int { return 4 + rng.IntN(3) }
	record("healthy", 3)
	if c.Exercise != "mobility" {
		s.MTU = direction()
		record("mtu-"+s.MTU, 6)
	}
	// vary the order as well as the severity. apply only changes that do
	// not need both relays to confirm a source address at the same instant.
	edits := []func(){
		func() {
			s.Delay = 15 + rng.IntN(26)
			s.Jitter = s.Delay / 3
			record("latency", duration())
		},
		func() {
			rate := 512 + rng.IntN(1536)
			if c.mobile() {
				rate += 3000
			}
			if direction() == "up" {
				s.Up = rate
			} else {
				s.Down = rate
			}
			s.QueuePackets = 32 + rng.IntN(33)
			record("capacity", duration())
		},
	}
	if c.Exercise != "mobility" {
		edits = append(edits, func() {
			s.LossPercent, s.BurstPackets = float64(1+rng.IntN(4))/4, 2+rng.IntN(3)
			record("burst-loss", duration())
		}, func() {
			s.Duplicate, s.Reorder = 1+rng.IntN(2), 1+rng.IntN(5)
			record("packet-order", duration())
		})
	}
	rng.Shuffle(len(edits), func(i, j int) { edits[i], edits[j] = edits[j], edits[i] })
	for _, edit := range edits {
		edit()
	}
	if c.Exercise != "degradation" {
		s.Block = direction()
		record("blackhole-"+s.Block, duration())
		if c.Exercise == "composed" {
			s.RelayDown = []string{"a", "b"}[rng.IntN(2)]
			record("lose-relay-"+s.RelayDown, 5)
			s.RelayDown = ""
			record("restore-relay", 5)
		}
		s.Away = true
		record("uplink-away", 12+rng.IntN(4))
		s.Block = ""
		record("restore-peer", duration())
	}
	s.LossPercent, s.BurstPackets, s.Duplicate, s.Reorder = 0, 1, 0, 0
	s.Delay, s.Jitter = healthy.Delay, healthy.Jitter
	record("clear-latency-and-loss", duration())
	if c.mobile() {
		s.Away = false
		record("uplink-home", 12+rng.IntN(4))
	}
	s = networkStep{networkCondition: healthy}
	record("restore", 5)
	return steps
}

func sameQueues(a, b networkStep) bool {
	a.Name, b.Name = "", ""
	return a.networkCondition == b.networkCondition && a.Duplicate == b.Duplicate && a.Reorder == b.Reorder && a.Away == b.Away
}

func validateNetworkEvent(c connectorNATCase, steps []networkStep, i int, composed bool) error {
	s := steps[i]
	if !composed {
		if s.Away || s.Block != "" || s.MTU != "" || s.RelayDown != "" || s.Duplicate != 0 || s.Reorder != 0 {
			return errors.New("unexpected event in profile trace")
		}
		return nil
	}
	var prev networkStep
	if i > 0 {
		prev = steps[i-1]
	}
	direction := func(v string) bool { return v == "" || v == "up" || v == "down" }
	if !direction(s.MTU) || !direction(s.Block) || s.Duplicate < 0 || s.Duplicate > 5 || s.Reorder < 0 || s.Reorder > 10 ||
		s.Name == "relay-a-only" || s.Name == "relay-b-only" ||
		s.RelayDown != "" && (s.RelayDown != "a" && s.RelayDown != "b" || s.Seconds > 5 || c.Exercise != "composed") ||
		s.Away != prev.Away && (!c.mobile() || prev.RelayDown != "" || s.RelayDown != "") ||
		i == len(steps)-1 && (s.Away || s.Block != "" || s.RelayDown != "" || s.MTU != "") {
		return errors.New("invalid combined network state")
	}
	return nil
}

func (h *connectorNATLab) applyEvent(ctx context.Context, i int, name string, check bool) error {
	steps := h.testCase.Trace.Steps
	s := steps[i]
	var prev networkStep
	if i > 0 {
		prev = steps[i-1]
	}
	// the publisher's router sees both uplinks. count drops independently
	// so an MTU drop cannot satisfy a relay outage or a directional cut.
	rules := "flush chain inet fence topology\n"
	var required []string
	drop := func(kind, match string, verify bool) string {
		counter := fmt.Sprintf("%s_%d", kind, i)
		if verify {
			required = append(required, counter)
		}
		rules += fmt.Sprintf("add counter inet fence %s\nadd rule inet fence topology %s counter name %s drop\n", counter, match, counter)
		return counter
	}
	peer := func(direction string) string {
		field := "saddr"
		if direction == "down" {
			field = "daddr"
		}
		return fmt.Sprintf("ip %s { %s.0.2, %s.0.4 } meta l4proto udp", field, h.prefix, h.prefix)
	}
	if s.Block != "" {
		drop("blackhole", peer(s.Block), s.Block != prev.Block)
	}
	if s.MTU != "" {
		drop("mtu", peer(s.MTU)+" ip length > 1280", s.MTU != prev.MTU)
	}
	if s.RelayDown != "" {
		relay := h.prefix + ".0.10"
		if s.RelayDown == "b" {
			relay = h.prefix + ".0.11"
		}
		counter := drop("relay", "ip daddr "+relay+" meta l4proto { tcp, udp } th dport 8443", true)
		rules += "add rule inet fence topology ip saddr " + relay + " meta l4proto { tcp, udp } th sport 8443 counter name " + counter + " drop\n"
	}
	if !check {
		if err := h.nft(ctx, "router-b", rules); err != nil {
			return err
		}
		if i == 0 || !sameQueues(prev, s) || prev.Seeds != s.Seeds {
			if err := h.shapePeer(ctx, name, s, false); err != nil {
				return err
			}
		}
		if s.Away != prev.Away {
			return h.switchUplink(ctx, s.Away)
		}
		return nil
	}
	if err := h.shapePeer(ctx, name, s, true); err != nil {
		return err
	}
	if s.Away != prev.Away {
		if err := h.checkHandoff(ctx, name+"-uplink"); err != nil {
			return err
		}
	}
	stats, err := h.exec(ctx, "router-b", "nft", "-j", "list", "table", "inet", "fence")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(h.results, name+"-rules.json"), []byte(stats), 0o600); err != nil {
		return err
	}
	for _, counter := range required {
		n, err := h.routerPackets(ctx, "router-b", counter)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("no packets encountered %s at %s", counter, name)
		}
	}
	return nil
}

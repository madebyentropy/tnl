package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const baselineNetworkSeed = 729184

// keep the actual queue settings and independent direction seeds. replay
// doesn't consult today's profile table or consume any random numbers.
type networkTrace struct {
	Version  int           `json:"version"`
	Scenario string        `json:"scenario"`
	Seed     uint64        `json:"seed,string"`
	Steps    []networkStep `json:"steps"`
}

type networkStep struct {
	networkCondition
	Seconds   int
	Seeds     [2]uint32
	Away      bool   `json:",omitempty"`
	Block     string `json:",omitempty"`
	RelayDown string `json:",omitempty"`
	MTU       string `json:",omitempty"`
	Duplicate int    `json:",omitempty"`
	Reorder   int    `json:",omitempty"`
}

func (c connectorNATCase) mobile() bool {
	return c.Exercise == "mobility" || c.Exercise == "composed"
}

func (c connectorNATCase) randomized() bool {
	return c.mobile() || c.Exercise == "degradation" || c.Exercise == "mixed"
}

func generateNetworkTrace(c connectorNATCase, seed uint64) *networkTrace {
	trace := &networkTrace{Version: 1, Scenario: c.Name, Seed: seed}
	rng := rand.New(rand.NewPCG(seed, 1))
	if c.randomized() && c.Exercise != "mixed" {
		trace.Version = 2
		trace.Steps = networkEvents(c, rng)
		return trace
	}
	profiles := nightlyConditions
	if c.Exercise == "mixed" {
		// cross a relay failure in the middle of a changing peer path.
		// keep one relay available and restore both before the last profile.
		profiles = make([]networkCondition, 0, 10)
		for _, index := range rng.Perm(len(nightlyConditions))[:8] {
			profiles = append(profiles, nightlyConditions[index])
		}
		a, b := networkCondition{Name: "relay-a-only"}, networkCondition{Name: "relay-b-only"}
		first := rng.IntN(4) + 2
		if rng.IntN(2) == 1 {
			a, b = b, a
		}
		profiles = slices.Insert(profiles, first, a, b)
	}
	for _, profile := range profiles {
		step := networkStep{networkCondition: profile, Seconds: 10}
		if profile.Name == "relay-a-only" || profile.Name == "relay-b-only" {
			step.Seconds = 5
		} else {
			if c.Exercise == "mixed" {
				step.Seconds = 10 + rng.IntN(6)
			}
			step.Seeds = [2]uint32{rng.Uint32() | 1, rng.Uint32() | 1}
		}
		trace.Steps = append(trace.Steps, step)
	}
	return trace
}

func planNATCases(root, selected string, args harnessArguments) ([]connectorNATCase, error) {
	if args.NetworkSuite != "" && (selected != "nightly" || args.TestShard != "" || args.NetworkReplay != "") {
		return nil, errors.New("SUITE selects a nightly group; omit SCENARIO, SHARD and REPLAY")
	}
	if path := args.NetworkReplay; path != "" {
		if selected != "nightly" || args.TestShard != "" || args.NetworkSeed != "" {
			return nil, errors.New("REPLAY selects one recorded scenario; omit SCENARIO, SHARD and SEED")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		return replayNetworkTrace(path)
	}
	cases, err := selectConnectorNATCases(selected, args.TestShard)
	if err != nil {
		return nil, err
	}
	if suite := args.NetworkSuite; suite != "" {
		cases = slices.DeleteFunc(cases, func(c connectorNATCase) bool { return c.Exercise != suite })
		if len(cases) == 0 {
			return nil, fmt.Errorf("unknown network suite %q", suite)
		}
	}
	full := selected == "nightly" && args.NetworkSuite == ""
	seed := uint64(baselineNetworkSeed)
	if args.NetworkSeed != "" {
		seed, err = strconv.ParseUint(args.NetworkSeed, 10, 64)
		if err != nil || !full && !cases[0].randomized() {
			return nil, errors.New("SEED requires an unsigned integer and a randomized scenario or the nightly campaign")
		}
	}
	var plan []connectorNATCase
	for _, c := range cases {
		switch {
		case c.Exercise == "ladder":
			c.Trace = generateNetworkTrace(c, baselineNetworkSeed)
		case c.randomized():
			if full && seed != baselineNetworkSeed {
				c.Trace = generateNetworkTrace(c, baselineNetworkSeed)
				plan = append(plan, c)
			}
			c.Trace = generateNetworkTrace(c, seed)
		}
		plan = append(plan, c)
	}
	return plan, nil
}

func replayNetworkTrace(path string) ([]connectorNATCase, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 16 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	var trace networkTrace
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if len(data) > limit || !json.Valid(data) || decoder.Decode(&trace) != nil ||
		len(trace.Steps) == 0 || len(trace.Steps) > 20 {
		return nil, errors.New("invalid nightly network trace")
	}
	cases, err := selectConnectorNATCases(trace.Scenario, "")
	if err != nil || len(cases) != 1 || !cases[0].randomized() && cases[0].Exercise != "ladder" {
		return nil, errors.New("unknown recorded network scenario")
	}
	composed := cases[0].mobile() || cases[0].Exercise == "degradation"
	if composed && trace.Version != 2 || !composed && (trace.Version != 1 || len(trace.Steps) > 12) {
		return nil, errors.New("invalid network trace version or size for scenario")
	}
	total := 0
	for i, s := range trace.Steps {
		total += s.Seconds
		if s.Seconds < 1 || s.Seconds > 15 || total > 135 {
			return nil, fmt.Errorf("invalid network duration at step %d", i)
		}
		if err := validateNetworkEvent(cases[0], trace.Steps, i, composed); err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
		if s.Name == "relay-a-only" || s.Name == "relay-b-only" {
			if i == 0 || i == len(trace.Steps)-1 || s.Seconds > 5 {
				return nil, fmt.Errorf("invalid relay isolation at step %d", i)
			}
			continue
		}
		if s.Name == "" || len(s.Name) > 32 || strings.Trim(s.Name, "abcdefghijklmnopqrstuvwxyz-") != "" ||
			s.Up < 256 || s.Up > 100000 || s.Down < 256 || s.Down > 100000 ||
			s.Delay < 1 || s.Delay > 500 || s.Jitter < 0 || s.Jitter > s.Delay ||
			s.LossPercent < 0 || s.LossPercent > 15 || s.BurstPackets < 1 || s.BurstPackets > 32 ||
			s.QueuePackets < 1 || s.QueuePackets > 256 || s.Seeds[0] == 0 || s.Seeds[1] == 0 {
			return nil, fmt.Errorf("invalid network condition at step %d", i)
		}
	}
	cases[0].Trace = &trace
	return cases, nil
}

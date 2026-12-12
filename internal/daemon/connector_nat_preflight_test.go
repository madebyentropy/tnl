package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type connectorNATProbeRequest struct {
	ID, ReplyFrom int
}

func runConnectorNATTopologyProbe(t *testing.T, ctx context.Context, scenario connectorNATScenario, side string) {
	t.Helper()
	index, other := 0, "publisher"
	if side == "publisher" {
		index, other = 1, "connector"
	}
	localPort, remotePort := 10000, 11000
	if index == 1 {
		localPort, remotePort = remotePort, localPort
	}
	local, remote, network := net.JoinHostPort("0.0.0.0", strconv.Itoa(localPort)), "", "udp4"
	switch scenario.Topology {
	case "lan":
		localIP, remoteIP := scenario.Prefix+".1.10", scenario.Prefix+".1.20"
		if index == 1 {
			localIP, remoteIP = remoteIP, localIP
		}
		local = net.JoinHostPort(localIP, strconv.Itoa(localPort))
		remote = net.JoinHostPort(remoteIP, strconv.Itoa(remotePort))
	case "ipv6", "ipv6-blackhole":
		network = "udp6"
		segment := strings.Split(scenario.Prefix, ".")[1]
		local = net.JoinHostPort(fmt.Sprintf("fd42:%s:%d::10", segment, index+1), strconv.Itoa(localPort))
		remote = net.JoinHostPort(fmt.Sprintf("fd42:%s:%d::10", segment, 2-index), strconv.Itoa(remotePort))
	default:
		host := scenario.Prefix + ".0.4"
		if scenario.Topology == "nested" && index == 0 {
			host = scenario.Prefix + ".0.3"
		}
		remote = net.JoinHostPort(host, strconv.Itoa(remotePort^0x4000))
	}
	address, err := net.ResolveUDPAddr(network, local)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := net.ListenUDP(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	destination, err := net.ResolveUDPAddr(network, remote)
	if err != nil {
		t.Fatal(err)
	}
	connectorNATWrite(t, "topology-peer-"+side+".ready", true)
	connectorNATAwait(t, ctx, "topology-peer-"+other+".ready", nil)
	until := time.Now().Add(3 * time.Second)
	seen, packets := false, 0
	body := make([]byte, 512)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(until) {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
		if _, err := packet.WriteToUDP([]byte("topology-"+side), destination); err != nil {
			t.Fatal("topology UDP preflight write", err)
		}
		_ = packet.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, from, err := packet.ReadFromUDP(body)
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			continue
		}
		if err != nil {
			t.Fatal("topology UDP preflight read", err)
		}
		if string(body[:n]) == "topology-"+other {
			if from.String() != remote {
				t.Fatalf("topology source %s differs from verified endpoint %s", from, remote)
			}
			seen = true
			packets++
		}
	}
	expected := scenario.Topology != "no-hairpin"
	result := struct {
		Topology       string
		Expected, Seen bool
		Packets        int
	}{scenario.Topology, expected, seen, packets}
	connectorNATWrite(t, "topology-preflight-"+side+".json", result)
	t.Logf("independent topology UDP preflight: %+v", result)
	if seen != expected {
		t.Fatal("topology does not provide its declared UDP reachability; native tnl has not started")
	}
}

type connectorNATProbeReply struct {
	ID     int
	Source string
}

func connectorNATProbeAddresses(prefix string) []string {
	return []string{prefix + ".0.10:3479", prefix + ".0.10:3480", prefix + ".0.12:3479"}
}

// this reflector is independent of stun and tnl. one real source socket probes
// mapping across two ips/two ports, and admission from uncontacted source tuples.
func runConnectorNATProbe(t *testing.T, ctx context.Context, scenario connectorNATScenario) {
	var packets []*net.UDPConn
	var workers sync.WaitGroup
	for _, address := range connectorNATProbeAddresses(scenario.Prefix) {
		local, err := net.ResolveUDPAddr("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := net.ListenUDP("udp4", local)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, packet)
	}
	t.Cleanup(func() {
		for _, packet := range packets {
			_ = packet.Close()
		}
		workers.Wait()
	})
	for _, packet := range packets {
		workers.Go(func() {
			data := make([]byte, 512)
			for {
				n, source, err := packet.ReadFromUDP(data)
				if err != nil {
					return
				}
				var request connectorNATProbeRequest
				if json.Unmarshal(data[:n], &request) != nil || request.ReplyFrom < 0 || request.ReplyFrom >= len(packets) {
					continue
				}
				response, err := json.Marshal(connectorNATProbeReply{ID: request.ID, Source: source.String()})
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := packets[request.ReplyFrom].WriteToUDP(response, source); err != nil && ctx.Err() == nil {
					t.Error(err)
					return
				}
			}
		})
	}
	connectorNATWrite(t, "probe.ready", true)
	<-ctx.Done()
}

func runConnectorNATPreflight(t *testing.T, ctx context.Context, scenario connectorNATScenario, side string) {
	localPort := "10000"
	if side == "publisher" {
		localPort = "11000"
	}
	local, err := net.ResolveUDPAddr("udp4", "0.0.0.0:"+localPort)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := net.ListenUDP("udp4", local)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	addresses := connectorNATProbeAddresses(scenario.Prefix)
	profile := scenario.Connector
	if side == "publisher" {
		profile = scenario.Publisher
	}
	sequence := 0
	probe := func(destination, replyFrom int) (string, bool) {
		t.Helper()
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		sequence++
		data, err := json.Marshal(connectorNATProbeRequest{ID: sequence, ReplyFrom: replyFrom})
		if err != nil {
			t.Fatal(err)
		}
		remote, err := net.ResolveUDPAddr("udp4", addresses[destination])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := packet.WriteToUDP(data, remote); err != nil {
			t.Fatal(err)
		}
		_ = packet.SetReadDeadline(time.Now().Add(time.Second))
		response := make([]byte, 512)
		for {
			n, from, err := packet.ReadFromUDP(response)
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				return "", false
			}
			if err != nil {
				t.Fatal(err)
			}
			var reply connectorNATProbeReply
			if err := json.Unmarshal(response[:n], &reply); err != nil {
				t.Fatal(err)
			}
			if reply.ID != sequence {
				continue
			}
			if from.String() != addresses[replyFrom] {
				t.Fatal("preflight received a reply from the wrong physical source", from)
			}
			return reply.Source, true
		}
	}
	first, contacted := probe(0, 0)
	_, differentPort := probe(0, 1)
	_, differentIP := probe(0, 2)
	second, secondOK := probe(1, 1)
	third, thirdOK := probe(2, 2)
	result := struct {
		Profile                               string
		Mappings                              []string
		Contacted, DifferentPort, DifferentIP bool
	}{profile, []string{first, second, third}, contacted, differentPort, differentIP}
	t.Logf("verified network preflight: %+v", result)
	connectorNATWrite(t, "preflight-"+side+".json", result)
	if profile == "udp-blocked" {
		if contacted || differentPort || differentIP || secondOK || thirdOK {
			t.Fatal("UDP-blocked profile admitted UDP")
		}
		return
	}
	if !contacted || !secondOK || (!thirdOK && profile != "relay-only") {
		t.Fatal("NAT profile blocked an expected contacted endpoint")
	}
	if differentPort != (profile == "open" || profile == "easy-address") || differentIP != (profile == "open") {
		t.Fatal("NAT profile filtering disagrees with its declared behavior")
	}
	switch profile {
	case "open", "easy-strict", "easy-address":
		if first != second || first != third {
			t.Fatal("endpoint-independent NAT mapping changed across destinations")
		}
	case "hard-address":
		if first != second || first == third {
			t.Fatal("destination-address NAT mapping does not vary by IP only")
		}
	case "hard-endpoint":
		if first == second || first == third || second == third {
			t.Fatal("destination-endpoint NAT mapping does not vary by IP and port")
		}
	case "relay-only":
		if thirdOK {
			t.Fatal("relay-only profile admitted UDP to an unapproved IP")
		}
	default:
		t.Fatal("unknown NAT profile", profile)
	}
	if profile == "easy-strict" {
		_, port, err := net.SplitHostPort(first)
		if err != nil || port == localPort {
			t.Fatal("easy-strict profile did not translate the local port", fmt.Sprint(err))
		}
	}
	if scenario.Fault == "conntrack" && side == "connector" {
		// contact the second port but have the first reply before it has
		// a new reverse mapping. the router must discard that late reply.
		connectorNATAwait(t, ctx, "preflight-conntrack.done", nil)
		if _, received := probe(1, 0); received {
			t.Fatal("unmapped peer reply reached the connector after the flush")
		}
		if restored, ok := probe(0, 0); !ok || restored != first {
			t.Fatalf("unmapped reply prevented restoring %s after the flush: got %q", first, restored)
		}
		t.Log("restored the original mapping after an inbound-first conntrack flush")
	}
}

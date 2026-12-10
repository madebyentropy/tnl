//go:build !js || !wasm

package observability

import (
	"fmt"
	"testing"
	"testing/fstest"
	"time"
)

func capacityFixture() (fstest.MapFS, fstest.MapFS) {
	proc := hostProcFixture()
	proc["sys/net/netfilter/nf_conntrack_count"].Data = []byte("100")
	proc["meminfo"].Data = []byte("MemTotal: 500000 kB\nMemAvailable: 180000 kB\nSUnreclaim: 20000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	proc["stat"] = &fstest.MapFile{Data: []byte("cpu 10 0 0 90 0 0 0 0\ncpu0 10 0 0 90 0 0 0 0\n")}
	proc["swaps"] = &fstest.MapFile{Data: []byte("Filename Type Size Used Priority\n")}
	proc["net/netstat"] = &fstest.MapFile{Data: []byte("TcpExt: ListenOverflows ListenDrops\nTcpExt: 4 8\n")}
	proc["net/snmp"] = &fstest.MapFile{Data: []byte("Tcp: RetransSegs\nTcp: 5\n")}
	proc["self/cgroup"] = &fstest.MapFile{Data: []byte("0::/task\n")}
	proc["self/mountinfo"] = &fstest.MapFile{Data: []byte("30 20 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")}
	sys := fstest.MapFS{}
	for _, dir := range []string{"fs/cgroup", "fs/cgroup/task"} {
		sys[dir+"/memory.max"] = &fstest.MapFile{Data: []byte("max")}
		sys[dir+"/cpu.max"] = &fstest.MapFile{Data: []byte("max 100000")}
	}
	sys["fs/cgroup/task/memory.current"] = &fstest.MapFile{Data: []byte("100000000")}
	sys["fs/cgroup/task/memory.max"].Data = []byte("268435456")
	sys["fs/cgroup/task/cpu.stat"] = &fstest.MapFile{Data: []byte("nr_throttled 5\nthrottled_usec 100\n")}
	sys["fs/cgroup/task/memory.events"] = &fstest.MapFile{Data: []byte("oom 2\noom_kill 1\n")}
	return proc, sys
}

func TestCapacityIdleGapsPressureAndRestarts(t *testing.T) {
	proc, sys := capacityFixture()
	var sampler hostSampler
	now := time.Unix(1700000000, 0)
	tick := 0
	sample := func() hostSample {
		tick++
		proc["stat"].Data = fmt.Appendf(nil, "cpu %d 0 0 %d 0 0 0 0\ncpu0 %d 0 0 %d 0 0 0 0\n", tick*10, tick*90, tick*10, tick*90)
		raw := readHostSample(proc)
		readCapacity(proc, sys, &raw)
		return sampler.sample(raw, now)
	}
	first := sample()
	if first.gauges[hostSampleTime].valid || first.gauges[hostIdleSince].value != 0 {
		t.Fatal("startup invented idle evidence")
	}
	now = now.Add(10 * time.Second)
	idle := sample().gauges[hostIdleSince].value
	if idle == 0 {
		t.Fatal("healthy host did not become idle")
	}
	for range 60 {
		now = now.Add(10 * time.Second)
		if got := sample(); got.gauges[hostIdleSince].value != idle {
			t.Fatal("idle history was lost")
		}
	}
	now = now.Add(26 * time.Second)
	if got := sample(); got.gauges[hostIdleSince].value != 0 || got.gauges[hostSampleTime].valid {
		t.Fatal("gap did not block idle")
	}
	now = now.Add(10 * time.Second)
	proc["vmstat"].Data = []byte("pswpin 100\npswpout 200\noom_kill 31\n")
	if got := sample(); got.gauges[hostPressureTime].value != float64(now.Unix()) || got.gauges[hostIdleSince].value != 0 {
		t.Fatal("OOM was not retained", got)
	}
	now = now.Add(10 * time.Second)
	if got := sample(); got.gauges[hostPressureTime].value == 0 {
		t.Fatal("pressure disappeared between exports")
	}
	now = now.Add(10 * time.Second)
	delete(proc, "pressure/memory")
	if got := sample(); got.gauges[hostSampleTime].valid || got.gauges[hostIdleSince].value != 0 {
		t.Fatal("missing source invented idle")
	}
}

func TestCgroupV2AncestorLimitsAndOptionalDiagnostics(t *testing.T) {
	proc, sys := capacityFixture()
	sys["fs/cgroup/memory.max"].Data = []byte("134217728")
	sys["fs/cgroup/cpu.max"].Data = []byte("50000 100000")
	var got hostSample
	readCapacity(proc, sys, &got)
	if got.gauges[containerMemoryLimit].value != 134217728 || got.gauges[containerCPUQuota].value != 0.5 ||
		got.counters[containerThrottledTime].raw[0] != 100000 || got.counters[hostListenOverflows].raw[0] != 4 {
		t.Fatal(got)
	}
	sys["fs/cgroup/memory.max"].Data = []byte("max")
	sys["fs/cgroup/task/memory.max"].Data = []byte("max")
	got = readHostSample(proc)
	readCapacity(proc, sys, &got)
	if got.gauges[containerMemoryLimit].valid || !got.gauges[containerMemory].valid {
		t.Fatal("unlimited was a fabricated limit")
	}
	delete(sys, "fs/cgroup/task/cpu.stat")
	got = readHostSample(proc)
	readCapacity(proc, sys, &got)
	if got.counters[containerThrottledTime].raw != nil || !got.capacity.swapKnown {
		t.Fatal("optional diagnostic hid capacity evidence")
	}
}

func TestCgroupV1AndPrivateNamespace(t *testing.T) {
	proc, _ := capacityFixture()
	proc["self/cgroup"].Data = []byte("2:cpu,cpuacct:/\n3:memory:/\n")
	proc["self/mountinfo"].Data = []byte("30 20 0:1 /docker/task /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu,cpuacct\n31 20 0:2 /docker/task /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n")
	sys := fstest.MapFS{}
	for name, value := range map[string]string{
		"cpu/cpu.cfs_quota_us": "100000", "cpu/cpu.cfs_period_us": "100000",
		"cpu/cpu.stat":                 "nr_throttled 2\nthrottled_time 1000",
		"memory/memory.usage_in_bytes": "100", "memory/memory.limit_in_bytes": "1000",
		"memory/memory.failcnt": "3", "memory/memory.oom_control": "oom_kill 1",
	} {
		sys["fs/cgroup/"+name] = &fstest.MapFile{Data: []byte(value)}
	}
	var got hostSample
	readContainer(proc, sys, &got)
	if got.gauges[containerCPUQuota].value != 1 || got.gauges[containerMemoryLimit].value != 1000 || got.counters[containerOOMKills].raw[0] != 1 {
		t.Fatal(got)
	}
}

func TestCompressedSwapNeedsStableMinuteAndBoundsGrowth(t *testing.T) {
	proc, sys := capacityFixture()
	proc["meminfo"].Data = []byte("MemTotal: 500000 kB\nMemAvailable: 180000 kB\nSUnreclaim: 20000 kB\nSwapTotal: 8192 kB\nSwapFree: 6144 kB\n")
	proc["swaps"].Data = []byte("Filename Type Size Used Priority\n/dev/zram0 partition 8192 2048 100\n")
	sys["block/zram0/mm_stat"] = &fstest.MapFile{Data: []byte("2097152 1000000 1100000 0 0 0 0")}
	sys["block/zram0/backing_dev"] = &fstest.MapFile{Data: []byte("none")}
	var sampler hostSampler
	start := time.Unix(1700000000, 0)
	for i := range 9 {
		proc["stat"].Data = fmt.Appendf(nil, "cpu %d 0 0 %d 0 0 0 0\ncpu0 %d 0 0 %d 0 0 0 0\n", (i+1)*10, (i+1)*90, (i+1)*10, (i+1)*90)
		raw := readHostSample(proc)
		readCapacity(proc, sys, &raw)
		got := sampler.sample(raw, start.Add(time.Duration(i)*10*time.Second))
		if i < 6 && got.gauges[hostIdleSince].value != 0 {
			t.Fatal("zram became idle before baseline")
		}
		if i >= 6 && got.gauges[hostIdleSince].value == 0 {
			t.Fatal("stable zram did not become idle", got)
		}
	}
	sys["block/zram0/backing_dev"].Data = []byte("/dev/sda")
	var raw hostSample
	readHostMemory(proc, &raw)
	readSwapDevices(proc, sys, &raw)
	if raw.capacity.compressed || raw.gauges[hostDiskSwap].value != 1 {
		t.Fatal("disk-backed zram treated as memory-only")
	}
}

func TestCriticalPressureDoesNotRequireOtherSources(t *testing.T) {
	proc, sys := capacityFixture()
	delete(proc, "stat")
	delete(proc, "pressure/memory")
	proc["meminfo"].Data = []byte("MemTotal: 500000 kB\nMemAvailable: 10000 kB\nSUnreclaim: 20000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
	var sampler hostSampler
	raw := readHostSample(proc)
	readCapacity(proc, sys, &raw)
	now := time.Unix(1700000000, 0)
	got := sampler.sample(raw, now)
	if got.gauges[hostPressureTime].value != float64(now.Unix()) || got.gauges[hostSampleTime].valid || got.gauges[hostIdleSince].value != 0 {
		t.Fatal("critical memory was hidden by unavailable sources", got)
	}
}

func TestCapacityRetainsOOMAcrossReadFailureWithoutReplayingReset(t *testing.T) {
	proc, sys := capacityFixture()
	var sampler hostSampler
	now := time.Unix(1700000000, 0)
	read := func() hostSample {
		raw := readHostSample(proc)
		readCapacity(proc, sys, &raw)
		return sampler.sample(raw, now)
	}
	read()
	delete(proc, "vmstat")
	now = now.Add(10 * time.Second)
	read()
	proc["vmstat"] = &fstest.MapFile{Data: []byte("pswpin 100\npswpout 200\noom_kill 31\n")}
	now = now.Add(10 * time.Second)
	if got := read(); got.gauges[hostPressureTime].value != float64(now.Unix()) {
		t.Fatal("intervening OOM was lost")
	}
	last := float64(now.Unix())
	proc["vmstat"].Data = []byte("pswpin 0\npswpout 0\noom_kill 0\n")
	now = now.Add(10 * time.Second)
	if got := read(); got.gauges[hostPressureTime].value != last {
		t.Fatal("reset replayed OOM history")
	}
}

func TestBusyIntervalsResetIdleAndPeaksSurviveMinuteExports(t *testing.T) {
	proc, sys := capacityFixture()
	var sampler hostSampler
	start := time.Unix(1700000000, 0)
	var initial float64
	for i := range 12 {
		busy, idle := 10, 90
		if i >= 4 {
			busy, idle = 200, 300
		}
		proc["stat"].Data = fmt.Appendf(nil, "cpu %d 0 0 %d 0 0 0 0\ncpu0 %d 0 0 %d 0 0 0 0\n", (i+1)*busy, (i+1)*idle, (i+1)*busy, (i+1)*idle)
		if i == 3 {
			proc["sys/net/netfilter/nf_conntrack_count"].Data = []byte("40000")
		} else {
			proc["sys/net/netfilter/nf_conntrack_count"].Data = []byte("100")
		}
		raw := readHostSample(proc)
		readCapacity(proc, sys, &raw)
		got := sampler.sample(raw, start.Add(time.Duration(i)*10*time.Second))
		if i == 2 {
			initial = got.gauges[hostIdleSince].value
		}
		if i == 3 && got.gauges[hostIdleSince].value != 0 {
			t.Fatal("connection spike did not reset idle")
		}
		if i >= 3 && i <= 9 && got.gauges[hostConnectionPeak].value < 50 {
			t.Fatal("connection peak disappeared before export")
		}
		if i > 4 && got.gauges[hostIdleSince].value == initial {
			t.Fatal("busy samples bridged idle history")
		}
	}
}

func TestMalformedOptionalCgroupAndNetworkSourcesStayAbsent(t *testing.T) {
	for _, filename := range []string{"memory.current", "memory.max", "cpu.max"} {
		proc, sys := capacityFixture()
		sys["fs/cgroup/task/"+filename].Data = []byte("secret-invalid")
		var s hostSample
		readContainer(proc, sys, &s)
		index := map[string]int{"memory.current": containerMemory, "memory.max": containerMemoryLimit, "cpu.max": containerCPUQuota}[filename]
		if s.gauges[index].valid {
			t.Fatal("malformed cgroup field became a reading", filename)
		}
	}
	proc, sys := capacityFixture()
	proc["net/snmp"].Data = []byte("Tcp: RetransSegs\nTcp: -1\n")
	s := readHostSample(proc)
	readCapacity(proc, sys, &s)
	if s.counters[hostRetransmits].raw != nil || !s.capacity.swapKnown {
		t.Fatal("invalid diagnostic affected capacity")
	}
}

func BenchmarkHostCapacitySampling(b *testing.B) {
	proc, sys := capacityFixture()
	var sampler hostSampler
	now := time.Unix(1700000000, 0)
	b.ReportAllocs()
	for b.Loop() {
		raw := readHostSample(proc)
		readCapacity(proc, sys, &raw)
		now = now.Add(10 * time.Second)
		sampler.sample(raw, now)
	}
}

func TestCapacityRejectsDuplicatePressureAverages(t *testing.T) {
	proc, _ := capacityFixture()
	proc["pressure/memory"].Data = []byte("full avg10=0 avg60=0 total=0\nsome avg10=0 avg10=90 avg60=0 total=0\n")
	var s hostSample
	readPressureAverages(proc, &s)
	if s.gauges[hostSome10].valid {
		t.Fatal("duplicate average became idle evidence")
	}
}

func TestCapacityRetainsContainerOOMAcrossReadFailure(t *testing.T) {
	proc, sys := capacityFixture()
	var sampler hostSampler
	now := time.Unix(1700000000, 0)
	read := func() hostSample {
		raw := readHostSample(proc)
		readCapacity(proc, sys, &raw)
		return sampler.sample(raw, now)
	}
	read()
	events := sys["fs/cgroup/task/memory.events"]
	delete(sys, "fs/cgroup/task/memory.events")
	now = now.Add(10 * time.Second)
	read()
	sys["fs/cgroup/task/memory.events"] = events
	events.Data = []byte("oom 3\noom_kill 2\n")
	now = now.Add(10 * time.Second)
	if got := read(); got.gauges[hostPressureTime].value != float64(now.Unix()) || got.gauges[hostIdleSince].value != 0 {
		t.Fatal("container OOM between source reads was lost")
	}
}

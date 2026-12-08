package observability

// RuntimeInstrumentDefinitions names the pinned OTel runtime instruments and
// process observations. semantic gauges can be cumulative non-monotonic sums.
// GC cycles, GC pauses, and CPU time follow the upstream runtime opt-in setting.
// unavailable OS process observations are omitted.
func RuntimeInstrumentDefinitions() []InstrumentDefinition {
	return []InstrumentDefinition{
		{Name: "go.config.gogc", Kind: KindGauge, Semantics: "configured GC heap growth target percentage", Dimensions: []Key{}},
		{Name: "go.cpu.time", Kind: KindCounter, Semantics: "opt-in estimated Go runtime CPU seconds", Dimensions: []Key{runtimeCPUState.Key(), runtimeCPUDetail.Key()}},
		{Name: "go.goroutine.count", Kind: KindGauge, Semantics: "current goroutine count", Dimensions: []Key{}},
		{Name: "go.memory.allocated", Kind: KindCounter, Semantics: "cumulative heap allocation bytes", Dimensions: []Key{}},
		{Name: "go.memory.allocations", Kind: KindCounter, Semantics: "cumulative heap allocation count", Dimensions: []Key{}},
		{Name: "go.memory.gc.cycles", Kind: KindCounter, Semantics: "opt-in completed GC cycle count", Dimensions: []Key{}},
		{Name: "go.memory.gc.goal", Kind: KindGauge, Semantics: "target heap bytes at the next GC cycle", Dimensions: []Key{}},
		{Name: "go.memory.gc.pause.duration", Kind: KindHistogram, Semantics: "opt-in cumulative histogram of individual GC stop-the-world pause seconds; sum is estimated from bucket lower bounds", Dimensions: []Key{}},
		{Name: "go.memory.limit", Kind: KindGauge, Semantics: "configured Go memory limit in bytes; absent when unlimited", Dimensions: []Key{}},
		{Name: "go.memory.used", Kind: KindGauge, Semantics: "Go runtime memory bytes by memory class; cumulative non-monotonic sum", Dimensions: []Key{runtimeMemoryType.Key(), runtimeMemoryDetail.Key()}},
		{Name: "go.processor.limit", Kind: KindGauge, Semantics: "maximum threads executing Go code simultaneously", Dimensions: []Key{}},
		{Name: "go.schedule.duration", Kind: KindHistogram, Semantics: "cumulative histogram of runnable goroutine scheduling delay seconds; sum is estimated from bucket lower bounds", Dimensions: []Key{}},
		{Name: "process_cpu_seconds_total", Kind: KindCounter, Semantics: "cumulative process CPU seconds", Dimensions: []Key{}},
		{Name: "process_resident_memory_bytes", Kind: KindGauge, Semantics: "resident process memory bytes", Dimensions: []Key{}},
		{Name: "process_virtual_memory_bytes", Kind: KindGauge, Semantics: "virtual process memory bytes", Dimensions: []Key{}},
		{Name: "process_start_time_seconds", Kind: KindGauge, Semantics: "process start Unix timestamp in seconds", Dimensions: []Key{}},
		{Name: "process_open_fds", Kind: KindGauge, Semantics: "current open file descriptors when supported", Dimensions: []Key{}},
		{Name: "process_max_fds", Kind: KindGauge, Semantics: "maximum file descriptors when supported", Dimensions: []Key{}},
	}
}

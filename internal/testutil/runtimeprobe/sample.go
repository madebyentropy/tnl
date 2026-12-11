// package runtimeprobe samples Go process resources without transport or fixture dependencies.
package runtimeprobe

import "runtime"

type Sample struct {
	Heap, Stack, Allocated uint64
	Goroutines             int
}

// Read collects live memory after GC. callers own workload stages and retained roots.
func Read() Sample {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return Sample{stats.HeapAlloc, stats.StackInuse, stats.TotalAlloc, runtime.NumGoroutine()}
}

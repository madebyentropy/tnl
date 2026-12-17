// the measurement image runs this before the usual health check. sample the
// publisher (pid 1), not the probe, and keep telemetry out of health decisions.
package main

import (
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	sample()
	if syscall.Exec("/publisher", []string{"/publisher", "health"}, os.Environ()) != nil {
		os.Exit(1)
	}
}

func sample() {
	data, err := os.ReadFile("/proc/1/stat")
	if err != nil {
		return
	}
	// linux stat fields 14, 15 and 24 are cpu ticks and resident pages.
	fields := strings.Fields(string(data))
	fds, err := os.ReadDir("/proc/1/fd")
	if err != nil || len(fields) < 24 || fields[1] != "(publisher)" {
		return
	}
	client := http.Client{Timeout: time.Second}
	res, err := client.PostForm("https://control.private.integration.test:8443/sample", url.Values{
		"user": {fields[13]}, "system": {fields[14]}, "pages": {fields[23]},
		"size": {strconv.Itoa(os.Getpagesize())}, "fds": {strconv.Itoa(len(fds))},
	})
	if err == nil {
		res.Body.Close()
	}
}

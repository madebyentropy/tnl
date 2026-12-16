//go:build !unix

package muxsession

// portable reads use a full UDP buffer and report errors through ReadFrom.
const udpTruncated = 0

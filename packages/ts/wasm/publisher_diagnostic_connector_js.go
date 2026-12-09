//go:build js && wasm && tnlconnector

package main

import "syscall/js"

// connector-only builds do not compose the publisher lifecycle.
func setPublicationFailure(js.Value, error) {}

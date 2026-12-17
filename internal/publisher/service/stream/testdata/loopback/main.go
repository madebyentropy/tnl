// a native client in the disposable database container must dial its own
// loopback. bridge one connection to the test publisher on the Docker host.
package main

import (
	"context"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	args := os.Args[3:]
	for i, value := range args {
		args[i] = strings.NewReplacer(":0/", ":"+port+"/", "--port=0", "--port="+port).Replace(value)
	}
	cmd := exec.CommandContext(ctx, os.Args[2], args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	done := make(chan error, 1)
	go func() { done <- cmd.Run(); listener.Close() }()
	client, err := listener.Accept()
	if err != nil {
		return <-done
	}
	defer client.Close()
	upstream, err := (&net.Dialer{}).DialContext(ctx, "tcp", os.Args[1])
	if err != nil {
		client.Close()
		<-done
		return err
	}
	defer upstream.Close()
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		io.Copy(client, upstream)
		client.Close()
	}()
	io.Copy(upstream, client)
	upstream.Close()
	<-copied
	return <-done
}

package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"keywarden/cmd"
	"keywarden/internal/cleanup"
)

func main() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		cleanup.RunAll()
		os.Exit(130)
	}()

	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

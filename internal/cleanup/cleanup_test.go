package cleanup_test

import (
	"testing"

	"keywarden/internal/cleanup"
)

func TestRegisterThenRunAllRunsEverything(t *testing.T) {
	ran := map[string]int{}
	cleanup.Register(func() { ran["a"]++ })
	cleanup.Register(func() { ran["b"]++ })
	cleanup.RunAll()
	if ran["a"] != 1 || ran["b"] != 1 {
		t.Fatalf("want each fn run once, got %v", ran)
	}
}

func TestReturnedFuncRunsOnceAndDeregisters(t *testing.T) {
	ran := 0
	done := cleanup.Register(func() { ran++ })
	done()
	done() // idempotent
	cleanup.RunAll()
	if ran != 1 {
		t.Fatalf("want fn run exactly once, got %d", ran)
	}
}

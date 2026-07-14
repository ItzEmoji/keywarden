// Package cleanup tracks temp resources so an interrupted run (SIGINT/SIGTERM)
// never leaves clones or key files on disk.
package cleanup

import "sync"

var (
	mu   sync.Mutex
	next int
	fns  = map[int]func(){}
)

// Register adds fn to the set run by RunAll. The returned function runs fn
// exactly once and removes it from the set; callers use it as their defer.
func Register(fn func()) func() {
	mu.Lock()
	id := next
	next++
	fns[id] = fn
	mu.Unlock()

	var once sync.Once
	return func() {
		mu.Lock()
		delete(fns, id)
		mu.Unlock()
		once.Do(fn)
	}
}

// RunAll runs every still-registered function and clears the set.
// Called from the signal handler in main.
func RunAll() {
	mu.Lock()
	defer mu.Unlock()
	for id, fn := range fns {
		fn()
		delete(fns, id)
	}
}

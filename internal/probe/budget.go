package probe

import (
	"sync"
	"sync/atomic"
)

// Budget counts the bytes a run moves and remembers targets that refused it
// (HTTP 429 or 403). A refused target is skipped for the rest of the run.
type Budget struct {
	used    atomic.Int64
	mu      sync.Mutex
	refused map[string]int
}

// NewBudget returns an empty budget.
func NewBudget() *Budget { return &Budget{refused: map[string]int{}} }

// Add counts n bytes moved.
func (b *Budget) Add(n int64) { b.used.Add(n) }

// Used is the number of bytes moved so far.
func (b *Budget) Used() int64 { return b.used.Load() }

// Refuse records that target answered with code; the first code is kept.
func (b *Budget) Refuse(target string, code int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.refused[target]; !ok {
		b.refused[target] = code
	}
}

// Refused returns the status a target refused the run with, if it did.
func (b *Budget) Refused(target string) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	code, ok := b.refused[target]
	return code, ok
}

package probe

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

// Budget enforces the daily traffic limit, quiet hours, one heavy probe at a
// time, and per-target back-off after a 429 or 403.
type Budget struct {
	limit     int64
	quietFrom int
	quietTo   int
	path      string
	now       func() time.Time
	mu        sync.Mutex
	day       string
	used      int64
	backoff   map[string]time.Time
	heavy     sync.Mutex
	lastSaved time.Time
}

type budgetState struct {
	Day  string `json:"day"`
	Used int64  `json:"used"`
}

// NewBudget restores today's usage from the state directory.
func NewBudget(cfg *config.Config) *Budget {
	from, to, _ := config.ParseQuietHours(cfg.Budget.QuietHours)
	b := &Budget{limit: int64(cfg.Budget.DailyBytes), quietFrom: from, quietTo: to,
		path: filepath.Join(cfg.StateDir(), "budget.json"), now: time.Now, backoff: map[string]time.Time{}}
	if raw, err := os.ReadFile(b.path); err == nil {
		var st budgetState
		if json.Unmarshal(raw, &st) == nil && st.Day == b.now().Format("2006-01-02") {
			b.day, b.used = st.Day, st.Used
		}
	}
	return b
}

func (b *Budget) roll() {
	if d := b.now().Format("2006-01-02"); d != b.day {
		b.day, b.used = d, 0
	}
}

// Add counts probe traffic against today's budget.
func (b *Budget) Add(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	b.used += n
	if b.now().Sub(b.lastSaved) > 10*time.Second {
		b.saveLocked()
	}
}

func (b *Budget) saveLocked() {
	b.lastSaved = b.now()
	raw, _ := json.Marshal(budgetState{b.day, b.used})
	os.MkdirAll(filepath.Dir(b.path), 0o755)
	os.WriteFile(b.path, raw, 0o644)
}

// Save persists usage; call it at shutdown.
func (b *Budget) Save() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.saveLocked()
}

// Used returns today's bytes.
func (b *Budget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	return b.used
}

// Exhausted reports whether the daily limit has been reached.
func (b *Budget) Exhausted() bool { return b.limit > 0 && b.Used() >= b.limit }

// Quiet reports whether heavy probes should be skipped now.
func (b *Budget) Quiet() bool {
	if b.quietFrom < 0 {
		return false
	}
	t := b.now()
	m := t.Hour()*60 + t.Minute()
	if b.quietFrom <= b.quietTo {
		return m >= b.quietFrom && m < b.quietTo
	}
	return m >= b.quietFrom || m < b.quietTo // spans midnight
}

// BackOff pauses a target for d.
func (b *Budget) BackOff(target string, d time.Duration) {
	b.mu.Lock()
	b.backoff[target] = b.now().Add(d)
	b.mu.Unlock()
}

// BackedOff reports whether the target is paused.
func (b *Budget) BackedOff(target string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now().Before(b.backoff[target])
}

// HeavyAllowed says whether a heavy probe for target may run now, and if
// not, why.
func (b *Budget) HeavyAllowed(target string) (bool, string) {
	switch {
	case b.Exhausted():
		return false, "daily budget reached"
	case b.Quiet():
		return false, "quiet hours"
	case b.BackedOff(target):
		return false, "target asked us to back off"
	}
	return true, ""
}

// Heavy serialises heavy probes: call the returned function when done.
func (b *Budget) Heavy() (release func()) {
	b.heavy.Lock()
	return b.heavy.Unlock
}

package grype

import (
	"context"
	"sync"
)

// Gate coordinates grype processes that share one vulnerability DB. Scans
// take a shared slot (at most max at a time); a DB update takes exclusive
// access. A waiting update blocks new scans from starting, so it cannot be
// starved by a steady stream of scan jobs. All waits honour their context,
// and the holders (scans, updates) are themselves bounded by timeouts, so
// neither side can wait forever.
type Gate struct {
	mu       sync.Mutex
	max      int
	active   int           // running scans
	updating bool          // an update holds the gate
	waiting  int           // updates waiting for active scans to drain
	changed  chan struct{} // closed and replaced on every state change
}

// NewGate returns a Gate allowing max concurrent scans (values < 1 mean 1).
func NewGate(max int) *Gate {
	if max < 1 {
		max = 1
	}
	return &Gate{max: max, changed: make(chan struct{})}
}

// broadcast wakes every waiter. Callers hold g.mu.
func (g *Gate) broadcast() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// wait blocks until the gate state changes or ctx ends. Callers hold g.mu
// on entry; it is released while waiting and not held on return.
func (g *Gate) wait(ctx context.Context) error {
	ch := g.changed
	g.mu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// AcquireScan blocks until a scan slot is free and no update is running or
// waiting. The returned func releases the slot; it is safe to call once.
func (g *Gate) AcquireScan(ctx context.Context) (release func(), err error) {
	for {
		g.mu.Lock()
		if err := ctx.Err(); err != nil {
			g.mu.Unlock()
			return nil, err
		}
		if !g.updating && g.waiting == 0 && g.active < g.max {
			g.active++
			g.mu.Unlock()
			return g.releaseScan, nil
		}
		if err := g.wait(ctx); err != nil {
			return nil, err
		}
	}
}

func (g *Gate) releaseScan() {
	g.mu.Lock()
	g.active--
	g.broadcast()
	g.mu.Unlock()
}

// AcquireExclusive blocks until no scan is running and no other update
// holds the gate; new scans are held back meanwhile. If ctx ends first the
// wait is abandoned and scans resume.
func (g *Gate) AcquireExclusive(ctx context.Context) (release func(), err error) {
	g.mu.Lock()
	g.waiting++
	for {
		if err := ctx.Err(); err != nil {
			g.waiting--
			g.broadcast()
			g.mu.Unlock()
			return nil, err
		}
		if !g.updating && g.active == 0 {
			g.waiting--
			g.updating = true
			g.mu.Unlock()
			return g.releaseExclusive, nil
		}
		if err := g.wait(ctx); err != nil {
			g.mu.Lock()
			g.waiting--
			g.broadcast()
			g.mu.Unlock()
			return nil, err
		}
		g.mu.Lock()
	}
}

func (g *Gate) releaseExclusive() {
	g.mu.Lock()
	g.updating = false
	g.broadcast()
	g.mu.Unlock()
}

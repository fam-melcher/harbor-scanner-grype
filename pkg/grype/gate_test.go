package grype

import (
	"context"
	"testing"
	"time"
)

func TestGateLimitsScans(t *testing.T) {
	g := NewGate(2)
	ctx := context.Background()
	r1, err := g.AcquireScan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.AcquireScan(ctx); err != nil {
		t.Fatal(err)
	}
	tctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := g.AcquireScan(tctx); err == nil {
		t.Fatal("third scan must queue while two are running")
	}
	r1()
	if _, err := g.AcquireScan(ctx); err != nil {
		t.Fatalf("slot should be free after release: %v", err)
	}
}

func TestGateExclusiveWaitsForScansAndBlocksNew(t *testing.T) {
	g := NewGate(2)
	ctx := context.Background()
	rel, _ := g.AcquireScan(ctx)

	got := make(chan func(), 1)
	go func() {
		r, err := g.AcquireExclusive(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		got <- r
	}()
	select {
	case <-got:
		t.Fatal("exclusive acquired while a scan was running")
	case <-time.After(50 * time.Millisecond):
	}

	// A waiting update holds back new scans, so it cannot be starved.
	tctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := g.AcquireScan(tctx); err == nil {
		t.Fatal("new scan started while an update was waiting")
	}

	rel()
	var rex func()
	select {
	case rex = <-got:
	case <-time.After(time.Second):
		t.Fatal("exclusive not granted after scans drained")
	}

	tctx2, cancel2 := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel2()
	if _, err := g.AcquireScan(tctx2); err == nil {
		t.Fatal("scan started during an update")
	}
	rex()
	if _, err := g.AcquireScan(ctx); err != nil {
		t.Fatalf("scan after update: %v", err)
	}
}

func TestGateExclusiveTimeoutUnblocksScans(t *testing.T) {
	g := NewGate(1)
	ctx := context.Background()
	rel, _ := g.AcquireScan(ctx)
	defer rel()

	tctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := g.AcquireExclusive(tctx); err == nil {
		t.Fatal("exclusive must time out while a scan is running")
	}
	// The abandoned wait must not leave scans blocked.
	g2 := NewGate(2)
	r, _ := g2.AcquireScan(ctx)
	defer r()
	ectx, ecancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer ecancel()
	_, _ = g2.AcquireExclusive(ectx)
	if _, err := g2.AcquireScan(ctx); err != nil {
		t.Fatalf("scan after abandoned update wait: %v", err)
	}
}

func TestGateRefusesExpiredContext(t *testing.T) {
	g := NewGate(1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.AcquireScan(ctx); err == nil {
		t.Fatal("AcquireScan with a canceled context must fail even with a free slot")
	}
	if _, err := g.AcquireExclusive(ctx); err == nil {
		t.Fatal("AcquireExclusive with a canceled context must fail")
	}
	release, err := g.AcquireScan(context.Background())
	if err != nil {
		t.Fatalf("slot must still be free: %v", err)
	}
	release()
}

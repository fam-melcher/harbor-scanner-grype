package grype

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeCLI struct {
	mu        sync.Mutex
	updates   int
	updateErr error
	built     time.Time
	hook      func()
}

func (f *fakeCLI) UpdateDB(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates++
	if f.hook != nil {
		f.hook()
	}
	return f.updateErr
}

func (f *fakeCLI) DBBuilt(context.Context) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.built, nil
}

func TestUpdaterRefreshesBuildTime(t *testing.T) {
	t1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	cli := &fakeCLI{built: t2}
	u := NewDBUpdater(cli, NewGate(2), time.Hour, t1, nil)
	if !u.BuiltAt().Equal(t1) {
		t.Fatalf("seed = %v", u.BuiltAt())
	}
	if err := u.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !u.BuiltAt().Equal(t2) {
		t.Fatalf("built = %v, want %v", u.BuiltAt(), t2)
	}
}

func TestUpdaterFailureKeepsBuildTime(t *testing.T) {
	t1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cli := &fakeCLI{updateErr: errors.New("boom"), built: t1.Add(time.Hour)}
	u := NewDBUpdater(cli, nil, time.Hour, t1, nil)
	if err := u.Update(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if !u.BuiltAt().Equal(t1) {
		t.Fatalf("built changed on failure: %v", u.BuiltAt())
	}
}

func TestUpdaterExcludesScans(t *testing.T) {
	g := NewGate(2)
	cli := &fakeCLI{built: time.Now()}
	started := make(chan struct{})
	cli.hook = func() {
		close(started)
		time.Sleep(100 * time.Millisecond)
	}
	u := NewDBUpdater(cli, g, 0, time.Now(), nil)
	done := make(chan error, 1)
	go func() { done <- u.Update(context.Background()) }()
	<-started
	tctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := g.AcquireScan(tctx); err == nil {
		t.Fatal("scan acquired during update")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUpdaterTimeoutWaitingForScans(t *testing.T) {
	g := NewGate(1)
	rel, _ := g.AcquireScan(context.Background())
	defer rel()
	u := NewDBUpdater(&fakeCLI{}, g, 0, time.Now(), nil)
	u.Timeout = 50 * time.Millisecond
	if err := u.Update(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestRunUpdatesAtStartupWithoutDBAndPeriodically(t *testing.T) {
	cli := &fakeCLI{built: time.Now()}
	u := NewDBUpdater(cli, nil, 20*time.Millisecond, time.Time{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx); close(done) }()
	time.Sleep(110 * time.Millisecond)
	cancel()
	<-done
	cli.mu.Lock()
	defer cli.mu.Unlock()
	if cli.updates < 3 {
		t.Fatalf("updates = %d, want startup + several ticks", cli.updates)
	}
}

func TestRunSkipsStartupWhenDBPresentAndIntervalZero(t *testing.T) {
	cli := &fakeCLI{}
	u := NewDBUpdater(cli, nil, 0, time.Now(), nil)
	u.Run(context.Background()) // returns immediately
	if cli.updates != 0 {
		t.Fatalf("updates = %d, want 0", cli.updates)
	}
}

func TestUpdateDBCommand(t *testing.T) {
	f := &fakeExec{}
	r := NewCLIRunner(CLIOptions{Path: "/bin/grype"})
	r.Exec = f
	if err := r.UpdateDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.gotName != "/bin/grype" || len(f.gotArgs) != 2 || f.gotArgs[0] != "db" || f.gotArgs[1] != "update" {
		t.Fatalf("got %s %v", f.gotName, f.gotArgs)
	}
}

func TestDBBuilt(t *testing.T) {
	f := &fakeExec{stdout: []byte(`{"built":"2026-12-04T06:21:49Z","valid":true}`)}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = f
	got, err := r.DBBuilt(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(time.Date(2026, 12, 4, 6, 21, 49, 0, time.UTC)) {
		t.Fatalf("built = %v", got)
	}
	if strings.Join(f.gotArgs, " ") != "db status -o json" {
		t.Fatalf("args = %v", f.gotArgs)
	}

	f.stdout = []byte(`{"built":"","valid":false}`)
	if _, err := r.DBBuilt(context.Background()); err == nil {
		t.Fatal("missing DB must be an error")
	}

	f.stdout = []byte(`{"built":"2026-12-04T06:21:49Z","valid":false}`)
	if _, err := r.DBBuilt(context.Background()); err == nil {
		t.Fatal("installed but invalid DB must be an error")
	}
}

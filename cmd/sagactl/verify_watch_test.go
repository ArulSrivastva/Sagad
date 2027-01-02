package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeWatchFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitForRuns(t *testing.T, runs *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runs.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d runs, got %d", want, runs.Load())
}

func TestWatchSnapshotChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	writeWatchFile(t, path, "one")
	pattern := filepath.Join(dir, "*.txt")

	before, err := snapshotWatchFiles(pattern)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	same, err := snapshotWatchFiles(pattern)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if watchSnapshotChanged(before, same) {
		t.Fatal("unchanged files reported as changed")
	}

	writeWatchFile(t, path, "one-two-three")
	modified, err := snapshotWatchFiles(pattern)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !watchSnapshotChanged(before, modified) {
		t.Fatal("modified file not detected")
	}

	writeWatchFile(t, filepath.Join(dir, "b.txt"), "new")
	created, err := snapshotWatchFiles(pattern)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !watchSnapshotChanged(modified, created) {
		t.Fatal("created file not detected")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	deleted, err := snapshotWatchFiles(pattern)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !watchSnapshotChanged(created, deleted) {
		t.Fatal("deleted file not detected")
	}
}

func TestWatchInvalidPattern(t *testing.T) {
	if _, err := snapshotWatchFiles("[invalid"); err == nil {
		t.Fatal("expected error for invalid glob pattern")
	}
	err := runWatchLoop(context.Background(), "[invalid", time.Millisecond, time.Millisecond,
		func(context.Context) error { return nil }, nil)
	if err == nil {
		t.Fatal("expected runWatchLoop to reject invalid pattern")
	}
}

func TestWatchLoopRerunsOnChangeAndShutsDown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	writeWatchFile(t, path, "one")

	ctx, cancel := context.WithCancel(context.Background())
	var runs atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- runWatchLoop(ctx, filepath.Join(dir, "*.txt"), 5*time.Millisecond, 20*time.Millisecond,
			func(context.Context) error {
				runs.Add(1)
				return nil
			}, nil)
	}()

	waitForRuns(t, &runs, 1)
	writeWatchFile(t, path, "one-two")
	waitForRuns(t, &runs, 2)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown should return nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch loop did not stop after context cancellation")
	}
}

func TestWatchLoopDebouncesBurstIntoOneRerun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	writeWatchFile(t, path, "0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runs atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- runWatchLoop(ctx, filepath.Join(dir, "*.txt"), 5*time.Millisecond, 60*time.Millisecond,
			func(context.Context) error {
				runs.Add(1)
				return nil
			}, nil)
	}()

	waitForRuns(t, &runs, 1)
	// Burst of writes inside the debounce window.
	for i := 1; i <= 5; i++ {
		writeWatchFile(t, path, strings.Repeat("x", i))
		time.Sleep(10 * time.Millisecond)
	}
	waitForRuns(t, &runs, 2)
	// Give any incorrectly scheduled extra re-run time to fire.
	time.Sleep(200 * time.Millisecond)
	if got := runs.Load(); got != 2 {
		t.Fatalf("expected exactly 2 runs (initial + one debounced), got %d", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown should return nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch loop did not stop after context cancellation")
	}
}

func TestWatchLoopContinuesAfterRunFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")
	writeWatchFile(t, path, "one")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runs atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- runWatchLoop(ctx, filepath.Join(dir, "*.txt"), 5*time.Millisecond, 20*time.Millisecond,
			func(context.Context) error {
				runs.Add(1)
				return errors.New("verification failed")
			}, nil)
	}()

	waitForRuns(t, &runs, 1)
	writeWatchFile(t, path, "one-two-three")
	waitForRuns(t, &runs, 2)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown should return nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch loop did not stop after context cancellation")
	}
}

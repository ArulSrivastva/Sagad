package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Watch mode polls a glob pattern with the standard library only (zero extra
// dependencies), debounces bursts of file changes into a single re-run, and
// stops cleanly when the context is cancelled by SIGINT/SIGTERM.
const (
	defaultWatchPollInterval = 500 * time.Millisecond
	defaultWatchDebounce     = 300 * time.Millisecond
)

type watchFileState struct {
	modTime time.Time
	size    int64
}

// snapshotWatchFiles stats every path matching pattern. A pattern with no
// matches is not an error: creating a matching file later is a change.
func snapshotWatchFiles(pattern string) (map[string]watchFileState, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid --watch-files pattern %q: %w", pattern, err)
	}
	snapshot := make(map[string]watchFileState, len(matches))
	for _, match := range matches {
		info, statErr := os.Stat(match)
		if statErr != nil {
			// A file removed between Glob and Stat is simply absent from
			// this snapshot; the next poll sees the settled state.
			continue
		}
		snapshot[match] = watchFileState{modTime: info.ModTime(), size: info.Size()}
	}
	return snapshot, nil
}

func watchSnapshotChanged(a, b map[string]watchFileState) bool {
	if len(a) != len(b) {
		return true
	}
	for path, state := range a {
		other, ok := b[path]
		if !ok || other.size != state.size || !other.modTime.Equal(state.modTime) {
			return true
		}
	}
	return false
}

// runWatchLoop runs run once immediately, then re-runs it after matching
// files change and stay quiet for the debounce window. A failing run is
// reported and watching continues; only context cancellation (SIGINT or
// SIGTERM in the CLI) stops the loop, and that shutdown is graceful (nil).
func runWatchLoop(ctx context.Context, pattern string, pollInterval, debounce time.Duration, run func(context.Context) error, logf func(string, ...any)) error {
	if pollInterval <= 0 {
		pollInterval = defaultWatchPollInterval
	}
	if debounce < 0 {
		debounce = defaultWatchDebounce
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	baseline, err := snapshotWatchFiles(pattern)
	if err != nil {
		return err
	}

	runOnce := func() bool {
		if runErr := run(ctx); runErr != nil {
			if ctx.Err() != nil {
				return false
			}
			logf("watch: verification failed: %v", runErr)
		}
		return ctx.Err() == nil
	}

	if !runOnce() {
		return nil
	}
	// Files may have changed while the first run was in flight; treat the
	// post-run state as the baseline only if it matches the pre-run one,
	// otherwise schedule a re-run instead of silently swallowing the change.
	pending := false
	var lastChange time.Time
	if after, snapErr := snapshotWatchFiles(pattern); snapErr == nil {
		if watchSnapshotChanged(baseline, after) {
			pending = true
			lastChange = time.Now()
		}
		baseline = after
	}
	logf("watch: watching %q (Ctrl+C to stop)", pattern)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			logf("watch: stopped")
			return nil
		case now := <-ticker.C:
			current, snapErr := snapshotWatchFiles(pattern)
			if snapErr != nil {
				return snapErr
			}
			if watchSnapshotChanged(baseline, current) {
				baseline = current
				pending = true
				lastChange = now
				continue
			}
			if pending && now.Sub(lastChange) >= debounce {
				pending = false
				logf("watch: change detected, re-running verification")
				preRun := baseline
				if !runOnce() {
					return nil
				}
				if after, snapErr := snapshotWatchFiles(pattern); snapErr == nil {
					if watchSnapshotChanged(preRun, after) {
						pending = true
						lastChange = time.Now()
					}
					baseline = after
				}
			}
		}
	}
}

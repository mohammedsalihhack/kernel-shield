package storage

import (
	"context"
	"time"
)

// WatchUntilAvailable polls probe every interval until it succeeds, then calls onUp once and
// returns. It is used when the agent starts while PostgreSQL is down: instead of staying in
// memory-only mode for hours (silently losing events/alerts/audit), the agent notices when the
// database comes back and restarts itself so persistence is re-enabled.
func WatchUntilAvailable(ctx context.Context, interval time.Duration, probe func(context.Context) error, onUp func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if probe(ctx) == nil {
				onUp()
				return
			}
		}
	}
}

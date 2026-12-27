package main

import (
	"context"
	"fmt"
)

// awaitFinalSnapshot waits for a final persistence flush result until ctx expires.
// On timeout, the underlying writer goroutine may remain blocked on OS I/O until
// process exit, so callers must treat the error as an incomplete shutdown.
func awaitFinalSnapshot(ctx context.Context, ch <-chan error) error {
	if ch == nil {
		return nil
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return fmt.Errorf("timed out waiting for final snapshot: %w", ctx.Err())
	}
}

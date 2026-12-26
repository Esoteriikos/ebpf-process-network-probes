//go:build !linux

package compare

import "time"

// CPUTime is not measured off Linux.
func CPUTime() time.Duration { return 0 }

// KernelRelease is unknown off Linux.
func KernelRelease() string { return "unknown" }

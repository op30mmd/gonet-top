//go:build windows
// +build windows

package ui

import (
	"fmt"
	"time"
)

// --- Formatting Helpers ---

// formatBytes converts bytes to a human-readable string (KB, MB, GB).
func formatBytes(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// formatBytesPerSecond converts a rate in bytes/sec to a human-readable string.
func formatBytesPerSecond(rate float64) string {
	if rate < 1024 {
		return fmt.Sprintf("%.0f B/s", rate)
	}
	rate /= 1024
	if rate < 1024 {
		return fmt.Sprintf("%.1f K/s", rate)
	}
	rate /= 1024
	if rate < 1024 {
		return fmt.Sprintf("%.1f M/s", rate)
	}
	rate /= 1024
	return fmt.Sprintf("%.1f G/s", rate)
}

// formatDuration converts a duration to a compact, human-readable string.
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%dh", int(d.Hours())/24, int(d.Hours())%24)
}

// truncateString shortens a string to a max length, adding an ellipsis.
func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return "..."
	}
	return s[:maxLen-3] + "..."
}

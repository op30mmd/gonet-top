//go:build windows
// +build windows

package process

import (
	"log"
	"strings"
	"sync"
	"time"

	"github.com/mitchellh/go-ps"
	"gonet-top/internal/winsys"
)

// Details contains detailed information about a process.
type Details struct {
	PID          uint32
	Name         string
	StartTime    time.Time
	IsSystem     bool
	IO           winsys.IO_COUNTERS
	PrevIO       winsys.IO_COUNTERS
	LastUpdate   time.Time
	PrevUpdate   time.Time
	UploadRate   float64
	DownloadRate float64
	HasIOData    bool
}

var (
	pidNameCache = struct {
		sync.RWMutex
		m map[uint32]string
	}{m: make(map[uint32]string)}

	pidStartTimeCache = struct {
		sync.RWMutex
		m map[uint32]time.Time
	}{m: make(map[uint32]time.Time)}
)

// IsSystem checks if a process is a system process.
func IsSystem(pid uint32) bool {
	systemPids := map[uint32]bool{
		0: true, // System Idle Process
		4: true, // System
	}
	if systemPids[pid] {
		return true
	}

	pidNameCache.RLock()
	defer pidNameCache.RUnlock()

	if name, ok := pidNameCache.m[pid]; ok {
		systemNames := []string{
			"System", "svchost.exe", "lsass.exe", "wininit.exe",
			"services.exe", "csrss.exe", "smss.exe",
		}
		for _, sysName := range systemNames {
			if strings.EqualFold(name, sysName) {
				return true
			}
		}
	}
	return false
}

// getNames retrieves all process names and caches them.
func getNames() (map[uint32]string, error) {
	processes, err := ps.Processes()
	if err != nil {
		return nil, err
	}
	pidMap := make(map[uint32]string, len(processes))
	for _, p := range processes {
		pidMap[uint32(p.Pid())] = p.Executable()
	}
	return pidMap, nil
}

// StartNameWatcher starts a goroutine to periodically update the process name cache.
func StartNameWatcher(done chan struct{}) {
	update := func() {
		names, err := getNames()
		if err != nil {
			log.Printf("Error getting process names: %v", err)
			return
		}
		pidNameCache.Lock()
		pidNameCache.m = names
		pidNameCache.Unlock()
	}
	update()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			update()
		case <-done:
			log.Println("Process name watcher stopping")
			return
		}
	}
}

// StartTimeWatcher starts a goroutine to periodically update the process start time cache.
func StartTimeWatcher(done chan struct{}) {
	update := func() {
		pidNameCache.RLock()
		defer pidNameCache.RUnlock()

		startTimeMap := make(map[uint32]time.Time)
		for pid := range pidNameCache.m {
			if IsSystem(pid) {
				startTimeMap[pid] = time.Now().Add(-24 * time.Hour) // Estimate for system
				continue
			}
			startTime, err := winsys.GetProcessStartTime(pid)
			if err == nil {
				startTimeMap[pid] = startTime
			}
		}

		pidStartTimeCache.Lock()
		pidStartTimeCache.m = startTimeMap
		pidStartTimeCache.Unlock()
	}
	update()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			update()
		case <-done:
			log.Println("Process start time watcher stopping")
			return
		}
	}
}

// GetName returns the cached name for a given PID.
func GetName(pid uint32) string {
	pidNameCache.RLock()
	defer pidNameCache.RUnlock()
	if name, ok := pidNameCache.m[pid]; ok {
		return name
	}
	return ""
}

// GetStartTime returns the cached start time for a given PID.
func GetStartTime(pid uint32) time.Time {
	pidStartTimeCache.RLock()
	defer pidStartTimeCache.RUnlock()
	if startTime, ok := pidStartTimeCache.m[pid]; ok {
		return startTime
	}
	return time.Time{}
}

//go:build windows
// +build windows

// Package ui handles the user interface using Bubble Tea.
package ui

import (
	"fmt"
	"gonet-top/internal/netinfo"
	"gonet-top/internal/process"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// --- Constants for UI Modes and Sorting ---
const (
	// viewModeSummary displays a high-level overview of network activity.
	viewModeSummary = iota
	// viewModeDetailed provides a more in-depth look at connection stats.
	viewModeDetailed
	// viewModeConnections lists all active connections for a selected process.
	viewModeConnections
)

const (
	// sortByTotalConns sorts processes by the total number of connections.
	sortByTotalConns = iota
	// sortByUploadRate sorts processes by their current upload rate.
	sortByUploadRate
	// sortByDownloadRate sorts processes by their current download rate.
	sortByDownloadRate
	// sortByProcessName sorts processes alphabetically by their name.
	sortByProcessName
	// sortByPID sorts processes by their process ID.
	sortByPID
	// sortByTotalIO sorts processes by their total I/O.
	sortByTotalIO
)

// --- Data Structures ---
type processDisplayInfo struct {
	PID                uint32
	ProcessName        string
	TCPConns           uint32
	UDPConns           uint32
	TotalConns         uint32
	ListenPortsStr     string
	EstablishedConns   uint32
	TopRemoteHost      string
	TopRemoteHostConns uint32
	LastRemoteDest     string
	Uptime             string
	UploadRate         string
	DownloadRate       string
	TotalBytesSent     string
	TotalBytesReceived string
	Connections        []netinfo.Connection
	UploadRateValue    float64
	DownloadRateValue  float64
	TotalIO            uint64
	HasIOData          bool
	IsSystemProcess    bool
}

// --- Settings Management ---
type Settings struct {
	sync.RWMutex
	RefreshDelay time.Duration
	SortDelay    time.Duration
}

var AppSettings = &Settings{
	RefreshDelay: 2 * time.Second,
	SortDelay:    500 * time.Millisecond,
}

func (s *Settings) Save() error {
	s.RLock()
	defer s.RUnlock()
	ex, err := os.Executable()
	if err != nil {
		return err
	}
	settingsFile := filepath.Join(filepath.Dir(ex), "gonet-top-settings.txt")
	file, err := os.Create(settingsFile)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = fmt.Fprintf(file, "refresh_delay=%v\nsort_delay=%v\n", s.RefreshDelay, s.SortDelay)
	return err
}

func (s *Settings) Load() error {
	s.Lock()
	defer s.Unlock()
	ex, err := os.Executable()
	if err != nil {
		return err
	}
	settingsFile := filepath.Join(filepath.Dir(ex), "gonet-top-settings.txt")
	data, err := os.ReadFile(settingsFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Use defaults if file doesn't exist
		}
		return err
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			switch key {
			case "refresh_delay":
				if d, err := time.ParseDuration(value); err == nil {
					s.RefreshDelay = d
				}
			case "sort_delay":
				if d, err := time.ParseDuration(value); err == nil {
					s.SortDelay = d
				}
			}
		}
	}
	return nil
}

type statsUpdatedMsg struct {
	processes []processDisplayInfo
}

type checkPendingSortMsg struct{}

// --- Bubble Tea Model ---
type model struct {
	processes            []processDisplayInfo
	lastUpdate           time.Time
	selectedIdx          int
	showDetails          bool
	viewMode             int
	sortBy               int
	showSettings         bool
	pendingSort          int
	width, height        int
	lockedProcessPID     int
	nameWatcherDone      chan struct{}
	startTimeWatcherDone chan struct{}
	netMonitorDone       chan struct{}
	statsMap             map[uint32]*netinfo.FullProcessDetails
	statsMutex           sync.RWMutex
}

// InitialModel creates the initial model for the Bubble Tea application.
func InitialModel() model {
	AppSettings.Load()
	return model{
		viewMode:             viewModeSummary,
		sortBy:               sortByTotalConns,
		pendingSort:          -1,
		width:                80,
		height:               24,
		lockedProcessPID:     -1,
		nameWatcherDone:      make(chan struct{}),
		startTimeWatcherDone: make(chan struct{}),
		netMonitorDone:       make(chan struct{}),
		statsMap:             make(map[uint32]*netinfo.FullProcessDetails),
	}
}

func (m model) Init() tea.Cmd {
	go process.StartNameWatcher(m.nameWatcherDone)
	go process.StartTimeWatcher(m.startTimeWatcherDone)
	return tea.Batch(
		m.getNetworkStatsCmd(),
		m.tickCmd(),
	)
}

func (m *model) getNetworkStats() statsUpdatedMsg {
	newNetStats, err := netinfo.GetStats()
	if err != nil {
		log.Printf("Error getting network stats: %v", err)
		return statsUpdatedMsg{}
	}

	m.statsMutex.Lock()
	now := time.Now()
	for pid, newDetails := range newNetStats {
		if prevDetails, ok := m.statsMap[pid]; ok {
			timeDiff := now.Sub(prevDetails.LastUpdate).Seconds()
			if timeDiff > 0 {
				newDetails.UploadRate = float64(newDetails.BytesSent-prevDetails.BytesSent) / timeDiff
				newDetails.DownloadRate = float64(newDetails.BytesReceived-prevDetails.BytesReceived) / timeDiff
			}
		}
		newDetails.PrevBytesSent = newDetails.BytesSent
		newDetails.PrevBytesReceived = newDetails.BytesReceived
		newDetails.PrevUpdate = now
		m.statsMap[pid] = newDetails
	}
	m.statsMutex.Unlock()

	var displayInfos []processDisplayInfo
	for _, details := range newNetStats {
		if details.TCPConns+details.UDPConns == 0 {
			continue
		}
		displayInfos = append(displayInfos, m.processDetailsToDisplayInfo(details))
	}

	sort.Slice(displayInfos, func(i, j int) bool {
		switch m.sortBy {
		case sortByUploadRate:
			return sortByUploadRate(displayInfos[i], displayInfos[j])
		case sortByDownloadRate:
			return sortByDownloadRate(displayInfos[i], displayInfos[j])
		case sortByProcessName:
			return displayInfos[i].ProcessName < displayInfos[j].ProcessName
		case sortByPID:
			return displayInfos[i].PID < displayInfos[j].PID
		case sortByTotalIO:
			return sortByTotalIO(displayInfos[i], displayInfos[j])
		default: // sortByTotalConns
			return displayInfos[i].TotalConns > displayInfos[j].TotalConns
		}
	})

	if len(displayInfos) > 50 {
		displayInfos = displayInfos[:50]
	}

	return statsUpdatedMsg{processes: displayInfos}
}

func (m *model) getNetworkStatsCmd() tea.Cmd {
	return func() tea.Msg {
		return m.getNetworkStats()
	}
}

func (m *model) tickCmd() tea.Cmd {
	return tea.Tick(AppSettings.RefreshDelay, func(t time.Time) tea.Msg {
		return m.getNetworkStatsCmd()()
	})
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		if m.showSettings {
			switch msg.String() {
			case "up":
				AppSettings.RefreshDelay += time.Second
			case "down":
				if AppSettings.RefreshDelay > time.Second {
					AppSettings.RefreshDelay -= time.Second
				}
			case "right":
				AppSettings.SortDelay += 100 * time.Millisecond
			case "left":
				if AppSettings.SortDelay > 100*time.Millisecond {
					AppSettings.SortDelay -= 100 * time.Millisecond
				}
			case "enter", "r":
				m.showSettings = false
				AppSettings.Save()
			}
			return m, nil
		}
		switch msg.String() {
		case "ctrl+c", "q":
			close(m.nameWatcherDone)
			close(m.startTimeWatcherDone)
			return m, tea.Quit
		case "up", "k":
			if m.selectedIdx > 0 {
				m.selectedIdx--
			}
		case "down", "j":
			if m.selectedIdx < len(m.processes)-1 {
				m.selectedIdx++
			}
		case "enter", "d":
			m.showDetails = !m.showDetails
		case "tab":
			m.viewMode = (m.viewMode + 1) % 3
		case "s":
			m.sortBy = (m.sortBy + 1) % 6
			return m, m.getNetworkStatsCmd()
		case "l":
			if m.lockedProcessPID == -1 {
				if len(m.processes) > 0 && m.selectedIdx < len(m.processes) {
					m.lockedProcessPID = int(m.processes[m.selectedIdx].PID)
				}
			} else {
				m.lockedProcessPID = -1
			}
		case "r":
			m.showSettings = true
		}
	case statsUpdatedMsg:
		oldSelectedPID := uint32(0)
		if len(m.processes) > 0 && m.selectedIdx < len(m.processes) {
			oldSelectedPID = m.processes[m.selectedIdx].PID
		}

		m.processes = msg.processes
		m.lastUpdate = time.Now()

		if m.lockedProcessPID != -1 {
			lockedIdx := -1
			for i, p := range m.processes {
				if int(p.PID) == m.lockedProcessPID {
					lockedIdx = i
					break
				}
			}
			if lockedIdx != -1 {
				lockedProc := m.processes[lockedIdx]
				m.processes = append(m.processes[:lockedIdx], m.processes[lockedIdx+1:]...)
				m.processes = append([]processDisplayInfo{lockedProc}, m.processes...)
				m.selectedIdx = 0
			} else {
				m.lockedProcessPID = -1 // Process disappeared, unlock
			}
		} else if oldSelectedPID != 0 {
			newIdx := -1
			for i, p := range m.processes {
				if p.PID == oldSelectedPID {
					newIdx = i
					break
				}
			}
			if newIdx != -1 {
				m.selectedIdx = newIdx
			}
		}

		if m.selectedIdx >= len(m.processes) {
			m.selectedIdx = len(m.processes) - 1
		}
		if m.selectedIdx < 0 {
			m.selectedIdx = 0
		}
		return m, m.tickCmd()
	}
	return m, nil
}

func (m model) View() string {
	var s strings.Builder
	header := fmt.Sprintf("gonet-top | View: %s | Sort: %s | Updated: %s",
		m.getViewModeName(), m.getSortModeName(), m.lastUpdate.Format("15:04:05"))
	s.WriteString(header + "\n")

	if m.showSettings {
		s.WriteString(m.renderSettingsView())
		return s.String()
	}

	if m.lockedProcessPID != -1 {
		s.WriteString(fmt.Sprintf("🔒 LOCKED on PID %d\n", m.lockedProcessPID))
	}
	s.WriteString("\n")

	switch m.viewMode {
	case viewModeSummary:
		s.WriteString(m.renderSummaryView())
	case viewModeDetailed:
		s.WriteString(m.renderDetailedView())
	case viewModeConnections:
		s.WriteString(m.renderConnectionsView())
	}
	return s.String()
}

func (m model) getViewModeName() string {
	switch m.viewMode {
	case viewModeSummary:
		return "Summary"
	case viewModeDetailed:
		return "Detailed"
	case viewModeConnections:
		return "Connections"
	default:
		return "Unknown"
	}
}

func (m model) getSortModeName() string {
	switch m.sortBy {
	case sortByTotalConns:
		return "Total Connections"
	case sortByUploadRate:
		return "Upload Rate"
	case sortByDownloadRate:
		return "Download Rate"
	case sortByProcessName:
		return "Process Name"
	case sortByPID:
		return "PID"
	case sortByTotalIO:
		return "Total I/O"
	default:
		return "Unknown"
	}
}

func (m *model) processDetailsToDisplayInfo(details *netinfo.FullProcessDetails) processDisplayInfo {
	var topRemoteHost string
	var topRemoteHostConns uint32
	for host, count := range details.RemoteHosts {
		if count > topRemoteHostConns {
			topRemoteHost = host
			topRemoteHostConns = count
		}
	}
	return processDisplayInfo{
		PID:                details.PID,
		ProcessName:        details.ProcessName,
		TCPConns:           details.TCPConns,
		UDPConns:           details.UDPConns,
		TotalConns:         details.TCPConns + details.UDPConns,
		ListenPortsStr:     netinfo.FormatPorts(details.ListenPorts),
		EstablishedConns:   details.EstablishedConns,
		TopRemoteHost:      topRemoteHost,
		TopRemoteHostConns: topRemoteHostConns,
		LastRemoteDest:     details.LastRemoteDest,
		Uptime:             formatDuration(time.Since(details.ProcessStartTime)),
		UploadRate:         formatBytesPerSecond(details.UploadRate),
		DownloadRate:       formatBytesPerSecond(details.DownloadRate),
		TotalBytesSent:     formatBytes(details.BytesSent),
		TotalBytesReceived: formatBytes(details.BytesReceived),
		Connections:        details.Connections,
		UploadRateValue:    details.UploadRate,
		DownloadRateValue:  details.DownloadRate,
		TotalIO:            details.TotalIO,
		HasIOData:          details.HasIOData,
		IsSystemProcess:    details.IsSystemProcess,
	}
}

// --- Sorting Helpers ---
func sortByUploadRate(a, b processDisplayInfo) bool {
	if a.HasIOData && b.HasIOData {
		return a.UploadRateValue > b.UploadRateValue
	}
	return a.HasIOData && !b.HasIOData
}

func sortByDownloadRate(a, b processDisplayInfo) bool {
	if a.HasIOData && b.HasIOData {
		return a.DownloadRateValue > b.DownloadRateValue
	}
	return a.HasIOData && !b.HasIOData
}

func sortByTotalIO(a, b processDisplayInfo) bool {
	if a.HasIOData && b.HasIOData {
		return a.TotalIO > b.TotalIO
	}
	return a.HasIOData && !b.HasIOData
}

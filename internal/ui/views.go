//go:build windows
// +build windows

package ui

import (
	"fmt"
	"strings"
	"github.com/charmbracelet/lipgloss"
)

func (m model) renderSummaryView() string {
	var s strings.Builder
	headerStyle := lipgloss.NewStyle().Bold(true)
	s.WriteString(headerStyle.Render(fmt.Sprintf("%-8s %-25s %-5s %-5s %-7s %-10s %-10s",
		"PID", "Process Name", "TCP", "UDP", "Total", "Up", "Down")) + "\n")

	for i, p := range m.processes {
		style := lipgloss.NewStyle()
		if i == m.selectedIdx {
			style = style.Background(lipgloss.Color("240"))
		}
		s.WriteString(style.Render(fmt.Sprintf("%-8d %-25s %-5d %-5d %-7d %-10s %-10s",
			p.PID, truncateString(p.ProcessName, 25), p.TCPConns, p.UDPConns, p.TotalConns, p.UploadRate, p.DownloadRate)) + "\n")
	}
	return s.String()
}

func (m model) renderDetailedView() string {
	var s strings.Builder
	headerStyle := lipgloss.NewStyle().Bold(true)
	s.WriteString(headerStyle.Render(fmt.Sprintf("%-8s %-25s %-5s %-5s %-10s %-15s",
		"PID", "Process Name", "TCP", "UDP", "Established", "Top Remote Host")) + "\n")

	for i, p := range m.processes {
		style := lipgloss.NewStyle()
		if i == m.selectedIdx {
			style = style.Background(lipgloss.Color("240"))
		}
		s.WriteString(style.Render(fmt.Sprintf("%-8d %-25s %-5d %-5d %-10d %-15s",
			p.PID, truncateString(p.ProcessName, 25), p.TCPConns, p.UDPConns, p.EstablishedConns, p.TopRemoteHost)) + "\n")
	}

	if m.showDetails && m.selectedIdx < len(m.processes) {
		p := m.processes[m.selectedIdx]
		s.WriteString("\n--- Details ---\n")
		s.WriteString(fmt.Sprintf("PID: %d\nName: %s\n", p.PID, p.ProcessName))
		s.WriteString(fmt.Sprintf("TCP: %d, UDP: %d, Established: %d\n", p.TCPConns, p.UDPConns, p.EstablishedConns))
		s.WriteString(fmt.Sprintf("Upload: %s, Download: %s\n", p.UploadRate, p.DownloadRate))
		s.WriteString(fmt.Sprintf("Total Sent: %s, Total Received: %s\n", p.TotalBytesSent, p.TotalBytesReceived))
	}
	return s.String()
}

func (m model) renderConnectionsView() string {
	var s strings.Builder
	if m.selectedIdx >= len(m.processes) {
		return "No process selected."
	}
	p := m.processes[m.selectedIdx]
	s.WriteString(fmt.Sprintf("Connections for %s (PID: %d)\n\n", p.ProcessName, p.PID))

	headerStyle := lipgloss.NewStyle().Bold(true)
	s.WriteString(headerStyle.Render(fmt.Sprintf("%-10s %-22s %-22s %-15s",
		"Protocol", "Local Address", "Remote Address", "State")) + "\n")

	for _, c := range p.Connections {
		s.WriteString(fmt.Sprintf("%-10s %-22s %-22s %-15s",
			c.Protocol, fmt.Sprintf("%s:%d", c.LocalAddr, c.LocalPort), fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort), c.State) + "\n")
	}
	return s.String()
}

func (m model) renderSettingsView() string {
	var s strings.Builder
	s.WriteString("--- Settings ---\n\n")
	s.WriteString(fmt.Sprintf("Refresh Delay: %v (Up/Down to change)\n", AppSettings.RefreshDelay))
	s.WriteString(fmt.Sprintf("Sort Delay:    %v (Left/Right to change)\n\n", AppSettings.SortDelay))
	s.WriteString("Press 'Enter' or 'r' to save and exit settings.")
	return s.String()
}

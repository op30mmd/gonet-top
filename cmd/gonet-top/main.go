//go:build windows
// +build windows
package main

import (
	"flag"
	"fmt"
	"gonet-top/internal/netinfo"
	"gonet-top/internal/process"
	"gonet-top/internal/ui"
	"gonet-top/internal/winsys"
	"log"
	"os"
	"path/filepath"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)
// --- Main ---
func main() {
	debugMode := flag.Bool("debug", false, "Enable debug mode (logs to console instead of running TUI)")
	flag.Parse()

	setupLogging(*debugMode)

	log.Println("Starting gonet-top...")
	if !winsys.IsAdmin() {
		log.Println("Warning: Running without administrator privileges. Some information may be limited.")
		fmt.Println("Warning: Running without administrator privileges. For full functionality, run as administrator.")
	}

	if *debugMode {
		runDebugMode()
		return
	}

	runTUI()
}

func setupLogging(debugMode bool) {
	ex, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to get executable path: %v\n", err)
		os.Exit(1)
	}
	logDir := filepath.Dir(ex)
	logFile := filepath.Join(logDir, "gonet-top.log")

	if !debugMode {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to open log file: %v\n", err)
			os.Exit(1)
		}
		log.SetOutput(f)
	}

	log.Println("Logging setup complete")
}

func runTUI() {
	fmt.Println("Starting gonet-top...")
	time.Sleep(2 * time.Second)

	p := tea.NewProgram(ui.InitialModel(), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		log.Fatalf("Error running program: %v", err)
	}
}

func runDebugMode() {
	fmt.Println("Debug mode enabled - network stats will be logged to console")
	fmt.Println("Press Ctrl+C to exit")

	done := make(chan struct{})
	go process.StartNameWatcher(done)
	go process.StartTimeWatcher(done)

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			showDebugStats()
		}
	}
}

func showDebugStats() {
	stats, err := netinfo.GetStats()
	if err != nil {
		log.Printf("Error getting stats for debug: %v", err)
		return
	}

	fmt.Println("\n--- Network Stats ---")
	for pid, s := range stats {
		fmt.Printf("PID: %d, Name: %s, TCP: %d, UDP: %d, Upload: %.2f B/s, Download: %.2f B/s\n",
			pid, s.ProcessName, s.TCPConns, s.UDPConns, s.UploadRate, s.DownloadRate)
	}
	fmt.Println("---------------------\n")
}

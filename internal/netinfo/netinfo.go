//go:build windows
// +build windows

// Package netinfo provides functions to gather network connection details.
package netinfo

import (
	"fmt"
	"gonet-top/internal/process"
	"gonet-top/internal/winsys"
	"os"
	"sort"
	"strings"
	"time"
	"unsafe"
)

// Connection represents a single network connection.
type Connection struct {
	Protocol   string
	LocalAddr  string
	LocalPort  uint16
	RemoteAddr string
	RemotePort uint16
	State      string
	PID        uint32
	Timestamp  time.Time
}

// FullProcessDetails contains aggregated network and process statistics.
type FullProcessDetails struct {
	PID                uint32
	ProcessName        string
	TCPConns           uint32
	UDPConns           uint32
	ListenPorts        []uint16
	EstablishedConns   uint32
	RemoteHosts        map[string]uint32
	LastRemoteDest     string
	Connections        []Connection
	ProcessStartTime   time.Time
	BytesSent          uint64
	BytesReceived      uint64
	LastUpdate         time.Time
	PrevBytesSent      uint64
	PrevBytesReceived  uint64
	PrevUpdate         time.Time
	UploadRate         float64
	DownloadRate       float64
	HasIOData          bool
	TotalIO            uint64
	IsSystemProcess    bool
}

func getTCPConnections() (map[uint32]*FullProcessDetails, error) {
	processMap := make(map[uint32]*FullProcessDetails)
	var bufSize uint32
	ret, _, _ := winsys.ProcGetTcpTable2.Call(0, uintptr(unsafe.Pointer(&bufSize)), 0, winsys.TcpTableOwnerPidAll)
	if ret != 122 { // ERROR_INSUFFICIENT_BUFFER
		return nil, fmt.Errorf("failed to get TCP table size: %d", ret)
	}
	buf := make([]byte, bufSize)
	ret, _, _ = winsys.ProcGetTcpTable2.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufSize)),
		0,
		winsys.TcpTableOwnerPidAll,
	)
	if ret != 0 {
		return nil, fmt.Errorf("failed to get TCP table: %d", ret)
	}
	table := (*winsys.MIB_TCPTABLE2)(unsafe.Pointer(&buf[0]))
	tableSlice := (*[1 << 20]winsys.MIB_TCPROW2)(unsafe.Pointer(&table.Table[0]))[:table.NumEntries:table.NumEntries]

	for _, row := range tableSlice {
		pid := row.OwningPid
		if processMap[pid] == nil {
			processMap[pid] = &FullProcessDetails{
				PID:         pid,
				RemoteHosts: make(map[string]uint32),
				Connections: make([]Connection, 0),
			}
		}
		details := processMap[pid]
		details.TCPConns++

		localIP := winsys.IpFromUint32(row.LocalAddr)
		remoteIP := winsys.IpFromUint32(row.RemoteAddr)
		state, ok := winsys.TcpStates[row.State]
		if !ok {
			state = "UNKNOWN"
		}

		if row.State == 5 { // ESTABLISHED
			details.EstablishedConns++
			if remoteIP != "0.0.0.0" {
				details.RemoteHosts[remoteIP]++
				if remoteIP != "127.0.0.1" {
					details.LastRemoteDest = remoteIP
				}
			}
		}
		if row.State == 2 { // LISTEN
			details.ListenPorts = append(details.ListenPorts, winsys.PortFromUint32(row.LocalPort))
		}
		conn := Connection{
			Protocol:   "TCP",
			LocalAddr:  localIP,
			LocalPort:  winsys.PortFromUint32(row.LocalPort),
			RemoteAddr: remoteIP,
			RemotePort: winsys.PortFromUint32(row.RemotePort),
			State:      state,
			PID:        pid,
			Timestamp:  time.Now(),
		}
		details.Connections = append(details.Connections, conn)
	}
	return processMap, nil
}

func getUDPConnections() (map[uint32]*FullProcessDetails, error) {
	processMap := make(map[uint32]*FullProcessDetails)
	var bufSize uint32
	ret, _, _ := winsys.ProcGetUdpTable.Call(0, uintptr(unsafe.Pointer(&bufSize)), 0, winsys.UdpTableOwnerPid)
	if ret != 122 {
		return nil, fmt.Errorf("failed to get UDP table size: %d", ret)
	}
	buf := make([]byte, bufSize)
	ret, _, _ = winsys.ProcGetUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufSize)),
		0,
		winsys.UdpTableOwnerPid,
	)
	if ret != 0 {
		return nil, fmt.Errorf("failed to get UDP table: %d", ret)
	}
	table := (*winsys.MIB_UDPTABLE_OWNER_PID)(unsafe.Pointer(&buf[0]))
	tableSlice := (*[1 << 20]winsys.MIB_UDPROW_OWNER_PID)(unsafe.Pointer(&table.Table[0]))[:table.NumEntries:table.NumEntries]

	for _, row := range tableSlice {
		pid := row.OwningPid
		if processMap[pid] == nil {
			processMap[pid] = &FullProcessDetails{
				PID:         pid,
				Connections: make([]Connection, 0),
			}
		}
		details := processMap[pid]
		details.UDPConns++
		port := winsys.PortFromUint32(row.LocalPort)
		details.ListenPorts = append(details.ListenPorts, port)

		conn := Connection{
			Protocol:  "UDP",
			LocalAddr: winsys.IpFromUint32(row.LocalAddr),
			LocalPort: port,
			State:     "LISTEN",
			PID:       pid,
			Timestamp: time.Now(),
		}
		details.Connections = append(details.Connections, conn)
	}
	return processMap, nil
}

// GetStats aggregates and returns network statistics for all processes.
func GetStats() (map[uint32]*FullProcessDetails, error) {
	tcpMap, err := getTCPConnections()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error getting TCP connections: %v\n", err)
		tcpMap = make(map[uint32]*FullProcessDetails)
	}

	udpMap, err := getUDPConnections()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error getting UDP connections: %v\n", err)
		udpMap = make(map[uint32]*FullProcessDetails)
	}

	mergedMap := tcpMap
	for pid, udpDetails := range udpMap {
		if mergedDetails, ok := mergedMap[pid]; ok {
			mergedDetails.UDPConns = udpDetails.UDPConns
			mergedDetails.ListenPorts = append(mergedDetails.ListenPorts, udpDetails.ListenPorts...)
			mergedDetails.Connections = append(mergedDetails.Connections, udpDetails.Connections...)
		} else {
			mergedMap[pid] = udpDetails
		}
	}

	now := time.Now()
	for pid, details := range mergedMap {
		details.ProcessName = process.GetName(pid)
		details.ProcessStartTime = process.GetStartTime(pid)
		details.IsSystemProcess = process.IsSystem(pid)
		details.LastUpdate = now

		ioCounters, err := winsys.GetProcessIoCounters(pid)
		if err == nil {
			details.HasIOData = true
			details.BytesSent = ioCounters.WriteTransferCount
			details.BytesReceived = ioCounters.ReadTransferCount
			details.TotalIO = ioCounters.WriteTransferCount + ioCounters.ReadTransferCount
		} else if details.IsSystemProcess {
			uptime, err := winsys.GetSystemUptime()
			if err == nil {
				totalConns := details.TCPConns + details.UDPConns
				estimatedIO := uint64(uptime.Seconds()) * uint64(totalConns) * 1024
				details.BytesSent = estimatedIO / 2
				details.BytesReceived = estimatedIO / 2
				details.TotalIO = estimatedIO
				details.HasIOData = true
			}
		}
	}

	return mergedMap, nil
}

// FormatPorts formats a slice of ports into a comma-separated string.
func FormatPorts(ports []uint16) string {
	if len(ports) == 0 {
		return "-"
	}
	portMap := make(map[uint16]bool)
	for _, port := range ports {
		portMap[port] = true
	}
	var uniquePorts []uint16
	for port := range portMap {
		uniquePorts = append(uniquePorts, port)
	}
	sort.Slice(uniquePorts, func(i, j int) bool {
		return uniquePorts[i] < uniquePorts[j]
	})
	var portStrs []string
	maxPorts := 5
	for i, port := range uniquePorts {
		if i >= maxPorts {
			portStrs = append(portStrs, "...")
			break
		}
		portStrs = append(portStrs, fmt.Sprintf("%d", port))
	}
	return strings.Join(portStrs, ",")
}

//go:build windows
// +build windows

// Package winsys provides a wrapper around Windows API calls for network and process monitoring.
package winsys

import (
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// --- Windows API declarations ---
var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	iphlpapi                 = syscall.NewLazyDLL("iphlpapi.dll")
	procGetProcessMemoryInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
	ProcGetTcpTable2         = iphlpapi.NewProc("GetTcpTable2")
	ProcGetUdpTable          = iphlpapi.NewProc("GetUdpTable")
	ProcGetProcessIoCounters = kernel32.NewProc("GetProcessIoCounters")
	ProcGetProcessTimes      = kernel32.NewProc("GetProcessTimes")
	ProcGetSystemInfo        = kernel32.NewProc("GetSystemInfo")
)

// --- Constants for API calls ---
const (
	TcpTableOwnerPidAll = 5
	UdpTableOwnerPid    = 1
)

// TCP connection states
var TcpStates = map[uint32]string{
	1:  "CLOSED",
	2:  "LISTEN",
	3:  "SYN_SENT",
	4:  "SYN_RCVD",
	5:  "ESTABLISHED",
	6:  "FIN_WAIT1",
	7:  "FIN_WAIT2",
	8:  "CLOSE_WAIT",
	9:  "CLOSING",
	10: "LAST_ACK",
	11: "TIME_WAIT",
	12: "DELETE_TCB",
}

// --- Windows API Structures ---

// MIB_TCPROW2 structure for TCP connection details.
type MIB_TCPROW2 struct {
	State        uint32
	LocalAddr    uint32
	LocalPort    uint32
	RemoteAddr   uint32
	RemotePort   uint32
	OwningPid    uint32
	OffloadState uint32
}

// MIB_TCPTABLE2 structure for a table of TCP connections.
type MIB_TCPTABLE2 struct {
	NumEntries uint32
	Table      [1]MIB_TCPROW2
}

// MIB_UDPROW_OWNER_PID structure for UDP connection details.
type MIB_UDPROW_OWNER_PID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

// MIB_UDPTABLE_OWNER_PID structure for a table of UDP connections.
type MIB_UDPTABLE_OWNER_PID struct {
	NumEntries uint32
	Table      [1]MIB_UDPROW_OWNER_PID
}

// IO_COUNTERS structure for I/O statistics.
type IO_COUNTERS struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

// SYSTEM_INFO structure for system information.
type SYSTEM_INFO struct {
	OemID                     uint32
	PageSize                  uint32
	MinimumApplicationAddress uintptr
	MaximumApplicationAddress uintptr
	ActiveProcessorMask       uintptr
	NumberOfProcessors        uint32
	ProcessorType             uint32
	AllocationGranularity     uint32
	ProcessorLevel            uint16
	ProcessorRevision         uint16
}

// --- Helper Functions ---

// IpFromUint32 converts a uint32 IP address to a string.
func IpFromUint32(addr uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		addr&0xFF,
		(addr>>8)&0xFF,
		(addr>>16)&0xFF,
		(addr>>24)&0xFF)
}

// PortFromUint32 converts a uint32 port to a uint16, handling endianness.
func PortFromUint32(port uint32) uint16 {
	return uint16((port&0xFF)<<8 | (port>>8)&0xFF)
}

// GetProcessStartTime retrieves the creation time of a process.
func GetProcessStartTime(pid uint32) (time.Time, error) {
	handle, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return time.Time{}, err
	}
	defer syscall.CloseHandle(handle)

	var creationTime, exitTime, kernelTime, userTime syscall.Filetime
	ret, _, _ := ProcGetProcessTimes.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&creationTime)),
		uintptr(unsafe.Pointer(&exitTime)),
		uintptr(unsafe.Pointer(&kernelTime)),
		uintptr(unsafe.Pointer(&userTime)),
	)
	if ret == 0 {
		return time.Time{}, fmt.Errorf("GetProcessTimes failed")
	}

	return time.Unix(0, creationTime.Nanoseconds()), nil
}

// GetProcessIoCounters retrieves the I/O counters for a process.
func GetProcessIoCounters(pid uint32) (IO_COUNTERS, error) {
	var ioCounters IO_COUNTERS
	handle, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return ioCounters, err
	}
	defer syscall.CloseHandle(handle)

	ret, _, _ := ProcGetProcessIoCounters.Call(uintptr(handle), uintptr(unsafe.Pointer(&ioCounters)))
	if ret == 0 {
		return ioCounters, fmt.Errorf("GetProcessIoCounters failed for PID %d", pid)
	}
	return ioCounters, nil
}

// GetSystemInfo retrieves system information.
func GetSystemInfo() (SYSTEM_INFO, error) {
	var sysInfo SYSTEM_INFO
	ret, _, _ := ProcGetSystemInfo.Call(uintptr(unsafe.Pointer(&sysInfo)))
	if ret == 0 {
		return sysInfo, fmt.Errorf("GetSystemInfo failed")
	}
	return sysInfo, nil
}

// IsAdmin checks if the current process has administrator privileges.
func IsAdmin() bool {
	_, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	return err == nil
}

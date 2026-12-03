package sysinfo

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGetTickCount64       = kernel32.NewProc("GetTickCount64")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memory() (memInfo, bool) {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 || m.TotalPhys == 0 {
		return memInfo{}, false
	}
	// The page file total includes physical memory; the rest is swap.
	var swapTotal, swapFree uint64
	if m.TotalPageFile > m.TotalPhys {
		swapTotal = m.TotalPageFile - m.TotalPhys
		if m.AvailPageFile > m.AvailPhys {
			swapFree = min(m.AvailPageFile-m.AvailPhys, swapTotal)
		}
	}
	return memInfo{total: m.TotalPhys, avail: m.AvailPhys, swapTotal: swapTotal, swapFree: swapFree}, true
}

func cpuTimes() (total, idle uint64, ok bool) {
	var idleT, kernelT, userT windows.Filetime
	if r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idleT)), uintptr(unsafe.Pointer(&kernelT)), uintptr(unsafe.Pointer(&userT))); r == 0 {
		return 0, 0, false
	}
	ft := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
	// Kernel time includes idle time.
	return ft(kernelT) + ft(userT), ft(idleT), true
}

func uptime() (int64, bool) {
	r, _, _ := procGetTickCount64.Call()
	if r == 0 {
		return 0, false
	}
	return int64(r) / 1000, true
}

func diskUsage(path string) (total, free, avail uint64, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, 0, err
	}
	err = windows.GetDiskFreeSpaceEx(p, &avail, &total, &free)
	return total, free, avail, err
}

func loadAvg() ([3]float64, bool)        { return [3]float64{}, false }
func netBytes() (rx, tx uint64, ok bool) { return 0, 0, false }
func mountPoints() []string              { return nil }

func rootPath() string {
	if d := os.Getenv("SystemDrive"); d != "" {
		return d + `\`
	}
	return `C:\`
}

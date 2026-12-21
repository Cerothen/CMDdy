// Package sysinfo reads host operating system statistics (CPU, memory, load, disks,
// network, uptime) for the dashboard. It uses only the standard library and
// golang.org/x/sys: /proc on Linux, sysctl on FreeBSD and macOS, and the Win32 API on
// Windows. Values a platform can't provide are left out (the matching flag is false).
package sysinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Disk is the usage of one filesystem.
type Disk struct {
	Path  string  `json:"path"`
	Total uint64  `json:"total"`
	Used  uint64  `json:"used"`
	Free  uint64  `json:"free"` // available to unprivileged users
	Pct   float64 `json:"pct"`
}

// Info is one sample of the host's statistics.
type Info struct {
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`
	Arch     string    `json:"arch"`
	CPUs     int       `json:"cpus"`

	CPUAvailable bool    `json:"cpu_available"`
	CPUPercent   float64 `json:"cpu_percent"` // all cores, 0-100, since the previous sample

	LoadAvailable bool       `json:"load_available"`
	Load          [3]float64 `json:"load"`

	MemAvailable bool    `json:"mem_available"`
	MemTotal     uint64  `json:"mem_total"`
	MemUsed      uint64  `json:"mem_used"`
	MemFree      uint64  `json:"mem_free"` // available for new programs
	MemPct       float64 `json:"mem_pct"`
	SwapTotal    uint64  `json:"swap_total"`
	SwapUsed     uint64  `json:"swap_used"`

	UptimeAvailable bool  `json:"uptime_available"`
	UptimeSec       int64 `json:"uptime_sec"`

	NetAvailable bool    `json:"net_available"`
	NetRx        uint64  `json:"net_rx"` // bytes received since boot (all interfaces but loopback)
	NetTx        uint64  `json:"net_tx"`
	NetRxRate    float64 `json:"net_rx_rate"` // bytes per second since the previous sample
	NetTxRate    float64 `json:"net_tx_rate"`

	Disks []Disk `json:"disks"`

	Process Process `json:"process"`
}

// Process is CMDdy's own resource use.
type Process struct {
	StartedAt  time.Time `json:"started_at"`
	Goroutines int       `json:"goroutines"`
	HeapBytes  uint64    `json:"heap_bytes"`
	SysBytes   uint64    `json:"sys_bytes"` // memory obtained from the OS by the Go runtime
	GoVersion  string    `json:"go_version"`
}

var started = time.Now()

// Sampler turns cumulative counters (CPU time, network bytes) into rates between
// calls. It is safe for concurrent use.
type Sampler struct {
	mu       sync.Mutex
	at       time.Time
	cpuTotal uint64
	cpuIdle  uint64
	netRx    uint64
	netTx    uint64
	hasNet   bool
}

// Sample reads the current statistics. paths are directories whose filesystems are
// reported (for example the data directory); on Linux other real filesystems are added.
func (s *Sampler) Sample(paths ...string) Info {
	now := time.Now()
	in := Info{Time: now, OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	in.Hostname, _ = os.Hostname()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	in.Process = Process{StartedAt: started, Goroutines: runtime.NumGoroutine(), HeapBytes: ms.HeapAlloc, SysBytes: ms.Sys, GoVersion: runtime.Version()}

	if l, ok := loadAvg(); ok {
		in.LoadAvailable, in.Load = true, l
	}
	if m, ok := memory(); ok {
		in.MemAvailable = true
		in.MemTotal, in.MemFree = m.total, m.avail
		if m.avail <= m.total {
			in.MemUsed = m.total - m.avail
		}
		if m.total > 0 {
			in.MemPct = float64(in.MemUsed) / float64(m.total) * 100
		}
		in.SwapTotal = m.swapTotal
		if m.swapFree <= m.swapTotal {
			in.SwapUsed = m.swapTotal - m.swapFree
		}
	}
	if u, ok := uptime(); ok {
		in.UptimeAvailable, in.UptimeSec = true, u
	}
	in.Disks = disks(paths)

	total, idle, cpuOK := cpuTimes()
	rx, tx, netOK := netBytes()
	s.mu.Lock()
	defer s.mu.Unlock()
	dt := now.Sub(s.at).Seconds()
	if cpuOK {
		in.CPUAvailable = true
		if s.cpuTotal > 0 && total > s.cpuTotal {
			busy := float64((total - s.cpuTotal) - min(idle-s.cpuIdle, total-s.cpuTotal))
			in.CPUPercent = clampPct(busy / float64(total-s.cpuTotal) * 100)
		} else if t2, i2, ok := cpuTimesAfter(100 * time.Millisecond); ok && t2 > total {
			// First sample: measure over a short interval so the value is never empty.
			in.CPUPercent = clampPct(float64((t2-total)-min(i2-idle, t2-total)) / float64(t2-total) * 100)
			total, idle = t2, i2
		}
		s.cpuTotal, s.cpuIdle = total, idle
	}
	if netOK {
		in.NetAvailable, in.NetRx, in.NetTx = true, rx, tx
		if s.hasNet && dt > 0 && rx >= s.netRx && tx >= s.netTx {
			in.NetRxRate = float64(rx-s.netRx) / dt
			in.NetTxRate = float64(tx-s.netTx) / dt
		}
		s.netRx, s.netTx, s.hasNet = rx, tx, true
	}
	s.at = now
	return in
}

// TotalMemory returns the system's physical memory in bytes.
func TotalMemory() (uint64, bool) {
	m, ok := memory()
	return m.total, ok && m.total > 0
}

func cpuTimesAfter(d time.Duration) (total, idle uint64, ok bool) {
	time.Sleep(d)
	return cpuTimes()
}

func clampPct(v float64) float64 {
	switch {
	case v < 0 || v != v:
		return 0
	case v > 100:
		return 100
	}
	return v
}

type memInfo struct{ total, avail, swapTotal, swapFree uint64 }

// disks reports the filesystems holding paths plus, where known, the other mounted
// real filesystems, each once.
func disks(paths []string) []Disk {
	seen := map[[2]uint64]bool{}
	out := []Disk{}
	add := func(p string) {
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		total, free, avail, err := diskUsage(p)
		if err != nil || total == 0 {
			return
		}
		key := [2]uint64{total, free}
		if seen[key] {
			return
		}
		seen[key] = true
		d := Disk{Path: p, Total: total, Free: avail}
		if free <= total {
			d.Used = total - free
		}
		if d.Used+avail > 0 {
			d.Pct = float64(d.Used) / float64(d.Used+avail) * 100
		}
		out = append(out, d)
	}
	for _, p := range paths {
		add(p)
	}
	add(rootPath())
	extra := mountPoints()
	sort.Strings(extra)
	for _, p := range extra {
		add(p)
	}
	return out
}

// Memory returns the host's total and available RAM in bytes (not counting cgroup limits).
func Memory() (total, avail uint64, ok bool) {
	m, ok := memory()
	return m.total, m.avail, ok && m.total > 0
}

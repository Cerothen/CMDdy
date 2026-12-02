//go:build darwin || freebsd

package sysinfo

import (
	"encoding/binary"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// loadAvg reads vm.loadavg: three fixed-point uint32 values, then the scale (a C long).
func loadAvg() ([3]float64, bool) {
	var l [3]float64
	b, err := unix.SysctlRaw("vm.loadavg")
	if err != nil || len(b) < 24 {
		return l, false
	}
	scale := float64(binary.LittleEndian.Uint64(b[16:24]))
	if scale == 0 {
		return l, false
	}
	for i := range l {
		l[i] = float64(binary.LittleEndian.Uint32(b[i*4:])) / scale
	}
	return l, true
}

func uptime() (int64, bool) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil || tv.Sec == 0 {
		return 0, false
	}
	return int64(time.Since(time.Unix(int64(tv.Sec), 0)).Seconds()), true
}

func memory() (memInfo, bool) {
	if runtime.GOOS == "darwin" {
		total, err := unix.SysctlUint64("hw.memsize")
		if err != nil || total == 0 {
			return memInfo{}, false
		}
		// Free pages need the Mach API: report the total only, all of it as available.
		return memInfo{total: total, avail: total}, true
	}
	total, err := unix.SysctlUint64("hw.physmem")
	if err != nil || total == 0 {
		return memInfo{}, false
	}
	page, err1 := unix.SysctlUint32("hw.pagesize")
	free, err2 := unix.SysctlUint32("vm.stats.vm.v_free_count")
	inact, err3 := unix.SysctlUint32("vm.stats.vm.v_inactive_count")
	if err1 != nil || err2 != nil || err3 != nil {
		return memInfo{total: total, avail: total}, true
	}
	avail := (uint64(free) + uint64(inact)) * uint64(page)
	return memInfo{total: total, avail: min(avail, total)}, true
}

// cpuTimes reads kern.cp_time (FreeBSD): user, nice, system, interrupt, idle ticks as
// C longs. macOS has no such sysctl.
func cpuTimes() (total, idle uint64, ok bool) {
	if runtime.GOOS != "freebsd" {
		return 0, 0, false
	}
	b, err := unix.SysctlRaw("kern.cp_time")
	if err != nil || len(b) < 40 {
		return 0, 0, false
	}
	for i := 0; i < 5; i++ {
		v := binary.LittleEndian.Uint64(b[i*8:])
		total += v
		if i == 4 {
			idle = v
		}
	}
	return total, idle, true
}

func netBytes() (rx, tx uint64, ok bool) { return 0, 0, false }
func mountPoints() []string              { return nil }
func rootPath() string                   { return "/" }

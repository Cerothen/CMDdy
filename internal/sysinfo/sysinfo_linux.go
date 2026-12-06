package sysinfo

import "os"

func readProc(name string) string {
	b, err := os.ReadFile(name)
	if err != nil {
		return ""
	}
	return string(b)
}

func cpuTimes() (total, idle uint64, ok bool) { return parseProcStat(readProc("/proc/stat")) }
func memory() (memInfo, bool)                 { return parseMeminfo(readProc("/proc/meminfo")) }
func loadAvg() ([3]float64, bool)             { return parseLoadavg(readProc("/proc/loadavg")) }
func uptime() (int64, bool)                   { return parseUptime(readProc("/proc/uptime")) }
func netBytes() (rx, tx uint64, ok bool)      { return parseNetDev(readProc("/proc/net/dev")) }
func mountPoints() []string                   { return parseMounts(readProc("/proc/mounts")) }
func rootPath() string                        { return "/" }

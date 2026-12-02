//go:build !linux && !windows && !darwin && !freebsd

package sysinfo

func cpuTimes() (total, idle uint64, ok bool) { return 0, 0, false }
func memory() (memInfo, bool)                 { return memInfo{}, false }
func loadAvg() ([3]float64, bool)             { return [3]float64{}, false }
func uptime() (int64, bool)                   { return 0, false }
func netBytes() (rx, tx uint64, ok bool)      { return 0, 0, false }
func mountPoints() []string                   { return nil }
func rootPath() string                        { return "/" }

func diskUsage(string) (total, free, avail uint64, err error) { return 0, 0, 0, errUnsupported }

type unsupported struct{}

func (unsupported) Error() string { return "not supported on this platform" }

var errUnsupported error = unsupported{}

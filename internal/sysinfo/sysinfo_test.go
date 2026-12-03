package sysinfo

import (
	"runtime"
	"testing"
)

func TestParsers(t *testing.T) {
	total, idle, ok := parseProcStat("cpu  100 5 50 800 20 1 4 0 7 0\ncpu0 1 1 1 1 1 1 1 1\n")
	if !ok || total != 980 || idle != 820 {
		t.Fatalf("proc stat: total=%d idle=%d ok=%v", total, idle, ok)
	}
	if _, _, ok := parseProcStat("intr 1 2 3"); ok {
		t.Fatal("no cpu line should fail")
	}

	m, ok := parseMeminfo("MemTotal:       16000 kB\nMemFree:  1000 kB\nMemAvailable:   6000 kB\nSwapTotal: 2000 kB\nSwapFree: 500 kB\n")
	if !ok || m.total != 16000*1024 || m.avail != 6000*1024 || m.swapTotal != 2000*1024 || m.swapFree != 500*1024 {
		t.Fatalf("meminfo: %+v", m)
	}
	if m, ok = parseMeminfo("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 20 kB\n"); !ok || m.avail != 35*1024 {
		t.Fatalf("meminfo without MemAvailable: %+v", m)
	}

	if l, ok := parseLoadavg("0.52 1.25 2.00 3/456 7890\n"); !ok || l != [3]float64{0.52, 1.25, 2} {
		t.Fatalf("loadavg: %v", l)
	}
	if u, ok := parseUptime("12345.67 99999.00\n"); !ok || u != 12345 {
		t.Fatalf("uptime: %d", u)
	}

	netdev := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999     10    0    0    0     0          0         0     9999     10    0    0    0     0       0          0
  eth0: 1000     10    0    0    0     0          0         0     2000     20    0    0    0     0       0          0
 wlan0:  500      5    0    0    0     0          0         0      300      3    0    0    0     0       0          0
`
	if rx, tx, ok := parseNetDev(netdev); !ok || rx != 1500 || tx != 2300 {
		t.Fatalf("net/dev: rx=%d tx=%d", rx, tx)
	}

	mounts := "proc /proc proc rw 0 0\n/dev/sda1 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n/dev/loop0 /snap/core/1 squashfs ro 0 0\n"
	got := parseMounts(mounts)
	if len(got) != 2 || got[0] != "/" || got[1] != "/mnt/my disk" {
		t.Fatalf("mounts: %q", got)
	}
}

// TestSample: a live sample on the test machine has the basics and sane values.
func TestSample(t *testing.T) {
	var s Sampler
	in := s.Sample(t.TempDir())
	if in.CPUs < 1 || in.OS != runtime.GOOS || in.Process.Goroutines < 1 {
		t.Fatalf("basics: %+v", in)
	}
	if in.CPUPercent < 0 || in.CPUPercent > 100 || in.MemPct < 0 || in.MemPct > 100 {
		t.Fatalf("percentages out of range: cpu %v mem %v", in.CPUPercent, in.MemPct)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		if !in.CPUAvailable || !in.MemAvailable || in.MemTotal == 0 || !in.UptimeAvailable {
			t.Fatalf("cpu/memory/uptime should be available on %s: %+v", runtime.GOOS, in)
		}
		if len(in.Disks) == 0 || in.Disks[0].Total == 0 {
			t.Fatalf("the temp dir's filesystem should be listed: %+v", in.Disks)
		}
	}
	for _, d := range in.Disks {
		if d.Pct < 0 || d.Pct > 100 || d.Used > d.Total {
			t.Fatalf("disk %+v", d)
		}
	}
	if in2 := s.Sample(); in2.CPUAvailable != in.CPUAvailable {
		t.Fatal("second sample differs in availability")
	}
}

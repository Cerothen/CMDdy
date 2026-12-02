package sysinfo

import (
	"bufio"
	"strconv"
	"strings"
)

// parseProcStat reads the first "cpu" line of /proc/stat: total and idle (idle + iowait)
// jiffies.
func parseProcStat(s string) (total, idle uint64, ok bool) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		for i, v := range f[1:] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			// guest and guest_nice (fields 9, 10) are already counted in user and nice.
			if i >= 8 {
				break
			}
			total += n
			if i == 3 || i == 4 {
				idle += n
			}
		}
		return total, idle, true
	}
	return 0, 0, false
}

// parseMeminfo reads /proc/meminfo (values in kB).
func parseMeminfo(s string) (memInfo, bool) {
	v := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, rest, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			v[k] = n * 1024
		}
	}
	total, ok := v["MemTotal"]
	if !ok || total == 0 {
		return memInfo{}, false
	}
	avail, ok := v["MemAvailable"]
	if !ok { // kernels before 3.14
		avail = v["MemFree"] + v["Buffers"] + v["Cached"]
	}
	return memInfo{total: total, avail: avail, swapTotal: v["SwapTotal"], swapFree: v["SwapFree"]}, true
}

// parseLoadavg reads /proc/loadavg.
func parseLoadavg(s string) ([3]float64, bool) {
	var l [3]float64
	f := strings.Fields(s)
	if len(f) < 3 {
		return l, false
	}
	for i := range l {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil {
			return l, false
		}
		l[i] = v
	}
	return l, true
}

// parseUptime reads /proc/uptime (seconds since boot).
func parseUptime(s string) (int64, bool) {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	return int64(v), true
}

// parseNetDev sums received and sent bytes over all interfaces but loopback from
// /proc/net/dev.
func parseNetDev(s string) (rx, tx uint64, ok bool) {
	for _, line := range strings.Split(s, "\n") {
		name, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if name == "lo" || len(f) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(f[0], 10, 64)
		t, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rx += r
		tx += t
		ok = true
	}
	return rx, tx, ok
}

// realFS are the filesystem types reported as disks; pseudo filesystems (proc, tmpfs,
// overlay, squashfs snaps...) are left out.
var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "f2fs": true, "jfs": true, "reiserfs": true,
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "fuseblk": true, "ufs": true, "hfs": true, "apfs": true}

// parseMounts returns the mount points of real filesystems in /proc/mounts.
func parseMounts(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !realFS[f[2]] {
			continue
		}
		// /proc/mounts escapes spaces and other characters as octal (\040).
		p := f[1]
		if strings.Contains(p, `\`) {
			if u, err := strconv.Unquote(`"` + strings.ReplaceAll(p, `"`, `\"`) + `"`); err == nil {
				p = u
			}
		}
		if strings.HasPrefix(p, "/snap/") || strings.HasPrefix(p, "/boot/efi") {
			continue
		}
		out = append(out, p)
	}
	return out
}

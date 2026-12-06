package caddy

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProfilingData holds Go runtime, GC, HTTP latency, and live pprof summaries from Caddy.
type ProfilingData struct {
	Available           bool      `json:"available"`
	Error               string    `json:"error,omitempty"`
	Goroutines          float64   `json:"goroutines"`
	Threads             float64   `json:"threads"`
	HeapAllocBytes      float64   `json:"heap_alloc_bytes"`
	HeapInuseBytes      float64   `json:"heap_inuse_bytes"`
	HeapObjects         float64   `json:"heap_objects"`
	SysBytes            float64   `json:"sys_bytes"`
	ResidentMemBytes    float64   `json:"resident_mem_bytes"`
	CPUSecondsTotal     float64   `json:"cpu_seconds_total"`
	GCCount             float64   `json:"gc_count"`
	GCTotalPauseMs      float64   `json:"gc_total_pause_ms"`
	AvgRequestLatencyMs float64   `json:"avg_request_latency_ms"`
	GoroutineProfile    string    `json:"goroutine_profile"`
	HeapProfile         string    `json:"heap_profile"`
	FetchedAt           time.Time `json:"fetched_at"`
}

// ProfilingCollector fetches performance and pprof profiling data from Caddy's Admin API.
type ProfilingCollector struct {
	adminAPI string // base URL
	api      string // configured address (HTTP or Unix socket)
	client   *http.Client
	mu       sync.RWMutex
	cached   *ProfilingData
	expires  time.Time
}

// NewProfilingCollector creates a ProfilingCollector targeting the given Caddy Admin API URL.
func NewProfilingCollector(adminAPI string) *ProfilingCollector {
	return &ProfilingCollector{
		adminAPI: AdminBase(adminAPI),
		api:      adminAPI,
		client:   AdminClient(adminAPI, 4*time.Second),
	}
}

// Fetch returns runtime performance metrics and pprof summaries from Caddy (cached 3s).
func (pc *ProfilingCollector) Fetch() *ProfilingData {
	pc.mu.RLock()
	if pc.cached != nil && time.Now().Before(pc.expires) {
		c := pc.cached
		pc.mu.RUnlock()
		return c
	}
	pc.mu.RUnlock()

	data := &ProfilingData{FetchedAt: time.Now()}

	resp, err := pc.client.Get(pc.adminAPI + "/metrics")
	if err != nil {
		data.Error = fmt.Sprintf("admin API unreachable: %v", err)
		return data
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		data.Error = fmt.Sprintf("metrics returned HTTP %d", resp.StatusCode)
		return data
	}

	data.Available = true
	parseRuntimeMetrics(string(bodyBytes), data)

	// Fetch human-readable pprof summaries (truncated to keep dashboard snappy)
	if gText, err := pc.fetchText(pc.adminAPI+"/debug/pprof/goroutine?debug=1", 4096); err == nil {
		data.GoroutineProfile = gText
	}
	if hText, err := pc.fetchText(pc.adminAPI+"/debug/pprof/heap?debug=1", 4096); err == nil {
		data.HeapProfile = hText
	}

	pc.mu.Lock()
	pc.cached = data
	pc.expires = time.Now().Add(3 * time.Second)
	pc.mu.Unlock()

	return data
}

func (pc *ProfilingCollector) fetchText(url string, maxBytes int) (string, error) {
	resp, err := pc.client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ValidProfileType reports whether FetchRawProfile accepts this profile type.
func ValidProfileType(t string) bool {
	switch t {
	case "goroutine", "heap", "allocs", "threadcreate", "block", "mutex", "profile":
		return true
	}
	return false
}

// FetchRawProfile retrieves a raw binary or debug pprof snapshot from Caddy's Admin API.
func (pc *ProfilingCollector) FetchRawProfile(profileType string, seconds int) ([]byte, error) {
	if !ValidProfileType(profileType) {
		return nil, fmt.Errorf("unsupported profile type %q", profileType)
	}

	u := fmt.Sprintf("%s/debug/pprof/%s", pc.adminAPI, profileType)
	timeout := 10 * time.Second
	if profileType == "profile" {
		if seconds <= 0 || seconds > 30 {
			seconds = 5
		}
		u += fmt.Sprintf("?seconds=%d", seconds)
		timeout = time.Duration(seconds+5) * time.Second
	}

	client := AdminClient(pc.api, timeout)
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pprof returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func parseRuntimeMetrics(text string, d *ProfilingData) {
	var durSum, durCount float64

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, _, valStr := parsePrometheusLine(line)
		if name == "" {
			continue
		}
		val, err := strconv.ParseFloat(valStr, 64)
		if err != nil {
			continue
		}

		switch name {
		case "go_goroutines":
			d.Goroutines = val
		case "go_threads":
			d.Threads = val
		case "go_memstats_alloc_bytes":
			d.HeapAllocBytes = val
		case "go_memstats_heap_inuse_bytes":
			d.HeapInuseBytes = val
		case "go_memstats_heap_objects":
			d.HeapObjects = val
		case "go_memstats_sys_bytes":
			d.SysBytes = val
		case "process_resident_memory_bytes":
			d.ResidentMemBytes = val
		case "process_cpu_seconds_total":
			d.CPUSecondsTotal = val
		case "go_gc_duration_seconds_count":
			d.GCCount = val
		case "go_gc_duration_seconds_sum":
			d.GCTotalPauseMs = val * 1000.0
		case "caddy_http_request_duration_seconds_sum":
			durSum += val
		case "caddy_http_request_duration_seconds_count":
			durCount += val
		}
	}

	if durCount > 0 {
		d.AvgRequestLatencyMs = (durSum / durCount) * 1000.0
	}
}

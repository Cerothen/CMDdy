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

// ServiceMetrics holds per-service (host/handler) metric breakdowns.
type ServiceMetrics struct {
	Requests         float64 `json:"requests"`
	Connections      float64 `json:"connections"`
	InFlight         float64 `json:"in_flight"`
	BytesRead        float64 `json:"bytes_read"`
	BytesWritten     float64 `json:"bytes_written"`
	RequestDurations float64 `json:"request_durations"`
}

// Metrics holds the parsed metrics snapshot from Caddy's Prometheus endpoint.
type Metrics struct {
	TotalRequests     float64                   `json:"total_requests"`
	ActiveConnections float64                   `json:"active_connections"`
	InFlightRequests  float64                   `json:"in_flight_requests"`
	TotalBytesRead    float64                   `json:"total_bytes_read"`
	TotalBytesWritten float64                   `json:"total_bytes_written"`
	PerService        map[string]ServiceMetrics `json:"per_service"`
	// UpstreamsHealthy is Caddy's health result per reverse_proxy upstream dial address
	// (1 healthy, 0 not), from caddy_reverse_proxy_upstreams_healthy.
	UpstreamsHealthy map[string]float64 `json:"upstreams_healthy,omitempty"`
	// StreamsActive is the number of open upgraded (WebSocket) connections per upstream,
	// from caddy_reverse_proxy_streams_active (only Caddy versions that publish it).
	StreamsActive map[string]float64 `json:"streams_active,omitempty"`
	FetchedAt     time.Time          `json:"fetched_at"`
}

// MetricsCache holds a time-limited cached copy of the metrics.
type MetricsCache struct {
	mu      sync.RWMutex
	metrics *Metrics
	expires time.Time
}

// MetricsCollector fetches and caches Caddy metrics from the Prometheus endpoint.
type MetricsCollector struct {
	adminAPI string
	client   *http.Client
	cache    MetricsCache
}

// NewMetricsCollector creates a MetricsCollector that reads from the given admin API.
func NewMetricsCollector(adminAPI string) *MetricsCollector {
	return &MetricsCollector{
		adminAPI: adminAPI,
		client:   AdminClient(adminAPI, 10*time.Second),
	}
}

// Fetch retrieves metrics from Caddy's Prometheus /metrics endpoint.
// Results are cached for 5 seconds to avoid excessive polling.
func (mc *MetricsCollector) Fetch() (*Metrics, error) {
	return mc.fetch(false)
}

// UpstreamHealth returns Caddy's health result per upstream dial address.
func (mc *MetricsCollector) UpstreamHealth() (map[string]float64, error) {
	m, err := mc.fetch(false)
	if err != nil {
		return nil, err
	}
	out := make(map[string]float64, len(m.UpstreamsHealthy))
	for k, v := range m.UpstreamsHealthy {
		out[k] = v
	}
	return out, nil
}

// FetchFresh skips the cache (the live chart samples every second).
func (mc *MetricsCollector) FetchFresh() (*Metrics, error) {
	return mc.fetch(true)
}

func (mc *MetricsCollector) fetch(fresh bool) (*Metrics, error) {
	// Check cache first.
	mc.cache.mu.RLock()
	if !fresh && mc.cache.metrics != nil && time.Now().Before(mc.cache.expires) {
		m := mc.cache.metrics
		mc.cache.mu.RUnlock()
		return m, nil
	}
	mc.cache.mu.RUnlock()

	url := AdminBase(mc.adminAPI) + "/metrics"
	resp, err := mc.client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch metrics: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("metrics endpoint returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read metrics body: %w", err)
	}

	metrics := parsePrometheusText(string(body))
	metrics.FetchedAt = time.Now()

	// Update cache.
	mc.cache.mu.Lock()
	mc.cache.metrics = metrics
	mc.cache.expires = time.Now().Add(5 * time.Second)
	mc.cache.mu.Unlock()

	return metrics, nil
}

// parsePrometheusText parses Prometheus text-format exposition data into a Metrics struct.
func parsePrometheusText(text string) *Metrics {
	m := &Metrics{
		PerService: make(map[string]ServiceMetrics),
	}

	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)

		// Skip comments and the Go runtime's metrics.
		if !strings.HasPrefix(line, "caddy_") {
			continue
		}

		// Histogram buckets are most of the text (per host, code and method) and aren't used.
		name, labels, value := parsePrometheusLine(line)
		if name == "" || strings.HasSuffix(name, "_bucket") {
			continue
		}

		val, err := strconv.ParseFloat(value, 64)
		if err != nil {
			continue
		}

		// Determine the service name from labels (use "server" or "handler" label).
		service := extractLabel(labels, "server")
		if service == "" {
			service = extractLabel(labels, "handler")
		}

		switch {
		case name == "caddy_reverse_proxy_upstreams_healthy":
			if up := extractLabel(labels, "upstream"); up != "" {
				if m.UpstreamsHealthy == nil {
					m.UpstreamsHealthy = map[string]float64{}
				}
				m.UpstreamsHealthy[up] = val
			}
			// Healthy upstreams have long been shown as the "active connections" count.
			m.ActiveConnections += val
			if service != "" {
				sm := m.PerService[service]
				sm.Connections += val
				m.PerService[service] = sm
			}
		case name == "caddy_reverse_proxy_streams_active":
			if up := extractLabel(labels, "upstream"); up != "" {
				if m.StreamsActive == nil {
					m.StreamsActive = map[string]float64{}
				}
				m.StreamsActive[up] += val
			}
		case name == "caddy_http_requests_total":
			m.TotalRequests += val
			if service != "" {
				sm := m.PerService[service]
				sm.Requests += val
				m.PerService[service] = sm
			}

		case name == "caddy_http_request_duration_seconds_count":
			if service != "" {
				sm := m.PerService[service]
				sm.RequestDurations += val
				m.PerService[service] = sm
			}

		case name == "caddy_admin_http_requests_total":
			// Admin requests are tracked separately; skip for user-facing totals.

		case name == "caddy_http_requests_in_flight":
			m.InFlightRequests += val
			if service != "" {
				sm := m.PerService[service]
				sm.InFlight += val
				m.PerService[service] = sm
			}

		case name == "caddy_http_response_size_bytes_total" ||
			name == "caddy_http_response_size_bytes_sum":
			m.TotalBytesWritten += val
			if service != "" {
				sm := m.PerService[service]
				sm.BytesWritten += val
				m.PerService[service] = sm
			}

		case name == "caddy_http_request_size_bytes_total" ||
			name == "caddy_http_request_size_bytes_sum":
			m.TotalBytesRead += val
			if service != "" {
				sm := m.PerService[service]
				sm.BytesRead += val
				m.PerService[service] = sm
			}
		}
	}

	return m
}

// parsePrometheusLine splits a Prometheus text line into its metric name,
// labels string, and value. It handles lines with and without labels.
//
// Examples:
//
//	caddy_http_requests_total{server="srv0",handler="reverse_proxy"} 42
//	caddy_http_requests_in_flight 7
func parsePrometheusLine(line string) (name, labels, value string) {
	// Check for labels enclosed in {}.
	braceOpen := strings.IndexByte(line, '{')
	if braceOpen >= 0 {
		name = line[:braceOpen]
		braceClose := strings.IndexByte(line[braceOpen:], '}')
		if braceClose < 0 {
			return "", "", ""
		}
		braceClose += braceOpen
		labels = line[braceOpen+1 : braceClose]
		rest := strings.TrimSpace(line[braceClose+1:])
		// The value may be followed by a timestamp; take only the first field.
		if idx := strings.IndexByte(rest, ' '); idx >= 0 {
			value = rest[:idx]
		} else {
			value = rest
		}
		return name, labels, value
	}

	// No labels — split on space: "metric_name value [timestamp]".
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return "", "", ""
	}
	return parts[0], "", parts[1]
}

// extractLabel finds the value of a given label key within a Prometheus labels string.
// The labels string is comma-separated key="value" pairs.
func extractLabel(labels, key string) string {
	if labels == "" {
		return ""
	}

	search := key + "=\""
	idx := strings.Index(labels, search)
	if idx < 0 {
		return ""
	}

	start := idx + len(search)
	end := strings.IndexByte(labels[start:], '"')
	if end < 0 {
		return ""
	}

	return labels[start : start+end]
}

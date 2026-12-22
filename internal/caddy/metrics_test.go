package caddy

import "testing"

func TestParsePrometheusText(t *testing.T) {
	sample := `
# HELP caddy_http_requests_total Total HTTP requests
# TYPE caddy_http_requests_total counter
caddy_http_requests_total{server="srv0",handler="reverse_proxy",code="200"} 120
caddy_http_requests_total{server="srv1",handler="file_server",code="200"} 30
caddy_http_requests_in_flight{server="srv0"} 4
caddy_http_response_size_bytes_bucket{server="srv0",le="256"} 7
caddy_http_response_size_bytes_sum{server="srv0"} 4096
caddy_http_request_size_bytes_sum{server="srv0"} 1024
caddy_reverse_proxy_upstreams_healthy{upstream="127.0.0.1:3000"} 1
caddy_reverse_proxy_upstreams_healthy{upstream="tcp/auth:9091"} 0
caddy_reverse_proxy_streams_active{upstream="127.0.0.1:3000"} 2
`
	m := parsePrometheusText(sample)
	if m.StreamsActive["127.0.0.1:3000"] != 2 {
		t.Fatalf("streams active %v", m.StreamsActive)
	}
	if m.TotalRequests != 150 {
		t.Fatalf("expected 150 total requests, got %v", m.TotalRequests)
	}
	if m.InFlightRequests != 4 {
		t.Fatalf("expected 4 in-flight requests, got %v", m.InFlightRequests)
	}
	if m.TotalBytesWritten != 4096 || m.TotalBytesRead != 1024 {
		t.Fatalf("unexpected bytes: read=%v written=%v", m.TotalBytesRead, m.TotalBytesWritten)
	}
	if m.ActiveConnections != 1 {
		t.Fatalf("expected 1 active connection, got %v", m.ActiveConnections)
	}
	if m.PerService["srv0"].Requests != 120 || m.PerService["srv0"].InFlight != 4 {
		t.Fatalf("unexpected srv0 metrics: %+v", m.PerService["srv0"])
	}
	if m.UpstreamsHealthy["127.0.0.1:3000"] != 1 || m.UpstreamsHealthy["tcp/auth:9091"] != 0 || len(m.UpstreamsHealthy) != 2 {
		t.Fatalf("upstream health: %v", m.UpstreamsHealthy)
	}
	if m.PerService["srv1"].Requests != 30 {
		t.Fatalf("unexpected srv1 metrics: %+v", m.PerService["srv1"])
	}
}

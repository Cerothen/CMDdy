package main

import "embed"

// agentSource is the source of cmddy-port-agent, built by the Build Center for the
// remote host's OS and architecture (see internal/plugins/agent.go).
//
//go:embed go.mod go.sum cmd/cmddy-port-agent/*.go internal/portagent/*.go
var agentSource embed.FS

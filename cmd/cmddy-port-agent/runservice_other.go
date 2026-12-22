//go:build !windows

package main

// runService reports false: only Windows has a service manager that starts the agent
// in a special way.
func runService(source, int) (bool, error) { return false, nil }

//go:build !linux

package doctor

// readOnlyMount is only meaningful on Linux (systemd's sandbox); elsewhere
// nothing is reported.
func readOnlyMount(string) bool { return false }

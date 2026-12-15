package main

func tunnelReady() bool { return true }
func guardReady() bool  { return true }

func stopCoreProbe() M { return M{"error": "Linux container only"} }

func platformTunnel() bool         { return false }
func syncParent(path string) error { return nil } // Directory fsync is Linux-specific.
func prepareForwarding() error     { return nil }
func platformProbe() M {
	return M{"os": "windows", "tunCreate": false, "mode": "local UI and protocol checks"}
}

func verifyRuntime(path string) error { return nil }

func trafficCounters() (uint64, uint64, bool) { return 0, 0, false }

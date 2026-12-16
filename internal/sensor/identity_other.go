//go:build !linux

package sensor

// A registry and decoy service can run on a development machine. Such
// placements cannot enable Linux process control.
func FileID(fd int) (string, error) { return "non-linux", nil }

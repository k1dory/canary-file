package sensor

// FileStatusFor compares the current path with the recorded file identity.
func FileStatusFor(name, want string) string { return fileStatus(name, want) }

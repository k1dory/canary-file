//go:build !linux

package sensor

import (
	"context"
	"errors"

	"canary-guard/internal/ledger"
)

func Run(context.Context, *ledger.DB, Config) error {
	return errors.New("watch requires Linux with privileged fanotify, FAN_RENAME and FAN_REPORT_PIDFD")
}

func lockHeld(dir string) (bool, error)   { return false, nil }
func fileStatus(name, want string) string { return "linux_required" }

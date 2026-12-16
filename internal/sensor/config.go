package sensor

import (
	"errors"
	"strconv"
	"strings"

	"canary-guard/internal/model"
)

type Config struct {
	Node   string
	Action string
	UIDs   map[uint32]bool
	Emit   func(model.Event) error // called only after the local journal commit
	Ready  func(armed int, effectiveAction string)
}

func UIDs(s string) (map[uint32]bool, error) {
	out := map[uint32]bool{}
	if s == "" {
		return out, nil
	}
	for item := range strings.SplitSeq(s, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(item), 10, 32)
		if err != nil || n == 0 || n >= 1<<32-1 {
			return nil, errors.New("expected a comma-separated list of non-root UIDs")
		}
		out[uint32(n)] = true
	}
	return out, nil
}

func (c Config) validate() error {
	if c.Action != "kill" && c.Action != "log" {
		return errors.New("action must be kill or log")
	}
	if c.Action == "kill" && (len(c.UIDs) == 0 || c.UIDs[0]) {
		return errors.New("kill requires explicit non-root -uids, use -action log for observation only")
	}
	if !model.ValidNode(c.Node) || c.Emit == nil {
		return errors.New("invalid sensor configuration")
	}
	return nil
}

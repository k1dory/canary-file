package sensor

import (
	"canary-guard/internal/ledger"
)

type FileStatus struct {
	Armed bool   `json:"armed"`
	ID    string `json:"placement_id"`
	Path  string `json:"path"`
	State string `json:"state"`
}

type Report struct {
	ledger.Stats
	WatchLockHeld bool         `json:"watch_lock_held"`
	Files         []FileStatus `json:"local_files"`
}

func Status(db *ledger.DB) (Report, error) {
	r := Report{Files: []FileStatus{}}
	var err error
	if r.Stats, err = db.Stats(); err != nil {
		return r, err
	}
	if r.WatchLockHeld, err = lockHeld(db.Dir); err != nil {
		return r, err
	}
	var armed map[string]bool
	if r.WatchLockHeld {
		armed, err = db.Armed()
		if err != nil {
			return r, err
		}
	}
	rows, err := db.Placements(true)
	if err != nil {
		return r, err
	}
	for _, s := range rows {
		r.Files = append(r.Files, FileStatus{Armed: armed[s.ID], ID: s.ID, Path: s.Path, State: fileStatus(s.Path, s.Identity)})
	}
	return r, nil
}

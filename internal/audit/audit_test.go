package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
)

func TestAuditShortLivedProcess(t *testing.T) {
	db, err := ledger.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := model.Placement{ID: model.RandomHex(16), Kind: "file", Node: "n1", Path: "/srv/backup/.env", PlacedAt: time.Unix(1600000000, 0).UTC()}
	if _, err = db.Register(model.Registration{Placement: p}, "test-fid", true); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	line := fmt.Sprintf(`type=SYSCALL msg=audit(1700000000.123:999): arch=c000003e syscall=264 success=yes exit=0 items=2 ppid=87 pid=99 auid=1000 uid=1000 euid=1000 comm="mv" exe=2F7573722F62696E2F6D76 key="%s"`, key(p.ID))
	rows := []string{line, line, "type=PROCTITLE msg=audit(1700000000.123:999): proctitle=SECRET", strings.Replace(line, key(p.ID), "other", 1), strings.Replace(line, "1700000000", "1400000000", 1)}
	if err = Read(db, strings.NewReader(strings.Join(rows, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	var e model.Event
	if err = json.Unmarshal(out.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Process.Exe != "/usr/bin/mv" || e.Process.Name != "mv" || e.Process.PID != 99 || e.Process.PPID != 87 || *e.Process.UID != 1000 || e.Action != "logged" || e.At.UnixMilli() != 1700000000123 || strings.Contains(out.String(), "SECRET") {
		t.Fatal("audit record incorrectly normalized")
	}
}

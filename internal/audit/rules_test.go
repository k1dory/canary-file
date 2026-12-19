package audit

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/sensor"
)

func auditFixture(t *testing.T) (*ledger.DB, model.Placement) {
	t.Helper()
	root := t.TempDir()
	db, err := ledger.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var p model.Placement
	for _, name := range []string{"first", "second"} {
		p = model.Placement{ID: model.RandomHex(16), Kind: "file", Node: "n1", Path: filepath.Join(root, name), PlacedAt: time.Unix(1600000000, 0).UTC()}
		file, err := os.Create(p.Path)
		if err != nil {
			t.Fatal(err)
		}
		id, err := sensor.FileID(int(file.Fd()))
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Register(model.Registration{Placement: p}, id, true); err != nil {
			t.Fatal(err)
		}
	}
	return db, p
}

func TestRulesVerifyEveryFile(t *testing.T) {
	db, p := auditFixture(t)
	var out bytes.Buffer
	err := Rules(db, &out, "b64")
	if runtime.GOOS != "linux" {
		if err == nil || out.Len() != 0 {
			t.Fatal("generated rules without Linux file identities")
		}
		return
	}
	if err != nil || !strings.Contains(out.String(), "-F path="+p.Path+" -F perm=rwa -F key="+key(p.ID)) {
		t.Fatal("missing rule for original", err)
	}
	out.Reset()
	if err := os.Rename(p.Path, p.Path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := Rules(db, &out, "b64"); err == nil || out.Len() != 0 {
		t.Fatal("missing file or partial rules")
	}
	if err := os.WriteFile(p.Path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Rules(db, &out, "b32"); err == nil || out.Len() != 0 {
		t.Fatal("replacement or partial rules")
	}
}

func auditRecord(p model.Placement, serial int, name, exe string) string {
	return fmt.Sprintf(`type=SYSCALL msg=audit(1700000000.123:%d): syscall=1 ppid=2 pid=9 uid=101 euid=102 comm=%s exe=%s key="%s"`, serial, name, exe, key(p.ID))
}

func TestAuditOptionalMetadata(t *testing.T) {
	p := model.Placement{ID: model.RandomHex(16), Node: "n1", Kind: "file", Path: "/file", PlacedAt: time.Unix(1600000000, 0).UTC()}
	known := map[string]model.Placement{key(p.ID): p}
	for _, raw := range []string{"610A62", "610962", "610062", "\"bad\xff\"", "FF", `"` + strings.Repeat("n", 257) + `"`} {
		e, ok := parse(auditRecord(p, 1, raw, `"/bin/mv"`), known)
		if !ok || e.Process.Name != "" || e.Process.Exe != "/bin/mv" || e.Process.PID != 9 || *e.Process.UID != 101 {
			t.Error("invalid name should not affect other fields")
		}
	}
	e, ok := parse(auditRecord(p, 2, `"mv"`, strings.Repeat("61", 4097)), known)
	if !ok || e.Process.Name != "mv" || e.Process.Exe != "" {
		t.Error("oversized exe should not affect other fields")
	}
}

func TestAuditOversizedLine(t *testing.T) {
	db, p := auditFixture(t)
	var out bytes.Buffer
	data := auditRecord(p, 1, `"mv"`, `"/bin/mv"`) + "\n" + strings.Repeat("X", 2<<20) + "\n" + auditRecord(p, 2, `"mv"`, `"/bin/mv"`)
	if err := Read(db, strings.NewReader(data), &out); err != nil || bytes.Count(out.Bytes(), []byte("\n")) != 2 {
		t.Fatal("lost surrounding records", err)
	}
}

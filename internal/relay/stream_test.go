package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"canary-guard/internal/model"
)

// More events than the best-effort mirror queue holds (256): the export must keep all.
func TestStreamExportsEveryEventOnce(t *testing.T) {
	db := store(t)
	r, first, _ := seed(t, db)
	want := []string{first.ID}
	for range 300 {
		e := model.NewEvent("edge", "file.read", &r.Placement)
		if err := db.Log(nil, e); err != nil {
			t.Fatal(err)
		}
		want = append(want, e.ID)
	}
	var out bytes.Buffer
	s, err := NewStream(db, &out)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Run(context.Background(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	var got []string
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var e model.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.Kind != "file.read" {
			t.Fatalf("line is not an event: %q %v", sc.Text(), err)
		}
		got = append(got, e.ID)
	}
	if len(got) != len(want) {
		t.Fatalf("exported %d events, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event %d: %s, want %s", i, got[i], want[i])
		}
	}
	out.Reset()
	if err = s.Run(context.Background(), true, io.Discard); err != nil || out.Len() != 0 {
		t.Fatalf("second run repeated %d bytes, %v", out.Len(), err)
	}
	stats, err := db.Stats()
	if err != nil || len(stats.Deliveries) != 1 || stats.Deliveries[0].Pending != 0 || stats.Deliveries[0].Channel != "stdout" {
		t.Fatal("export cursor not reported as delivered", stats, err)
	}
}

type flakyWriter struct {
	buf      bytes.Buffer
	failAt   int
	writes   int
	shortcut bool
}

func (w *flakyWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failAt {
		if w.shortcut {
			return len(p) / 2, nil
		}
		return 0, errors.New("pipe closed")
	}
	return w.buf.Write(p)
}

func TestStreamFailedWriteKeepsCursor(t *testing.T) {
	for _, short := range []bool{false, true} {
		db := store(t)
		r, first, _ := seed(t, db)
		second := model.NewEvent("edge", "file.modify", &r.Placement)
		if err := db.Log(nil, second); err != nil {
			t.Fatal(err)
		}
		w := &flakyWriter{failAt: 2, shortcut: short}
		s, err := NewStream(db, w)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Run(context.Background(), true, io.Discard); err == nil {
			t.Fatal("failed write reported success")
		}
		if !bytes.Contains(w.buf.Bytes(), []byte(first.ID)) {
			t.Fatal("first event not written")
		}
		w.buf.Reset()
		if err = s.Run(context.Background(), true, io.Discard); err != nil {
			t.Fatal(err)
		}
		if got := w.buf.String(); bytes.Contains([]byte(got), []byte(first.ID)) || !bytes.Contains([]byte(got), []byte(second.ID)) {
			t.Fatalf("retry must resume at the unwritten event, got %q", got)
		}
	}
}

func TestStreamSkipsRegistrations(t *testing.T) {
	db := store(t)
	seed(t, db)
	var out bytes.Buffer
	s, err := NewStream(db, &out)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Run(context.Background(), true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte(`"hashes"`)) || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("export must carry events only: %q", out.String())
	}
}

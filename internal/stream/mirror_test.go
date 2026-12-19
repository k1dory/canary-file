package stream

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

type blocked struct{ release chan struct{} }

func (b blocked) Write(data []byte) (int, error) { <-b.release; return len(data), nil }

type broken struct{}

func (broken) Write(data []byte) (int, error) { return 0, io.ErrClosedPipe }

func TestMirrorStalledOutput(t *testing.T) {
	b := blocked{make(chan struct{})}
	var diag bytes.Buffer
	m := New(b, &diag)
	defer close(b.release)
	result := make(chan error, 1)
	go func() {
		for range 4 * capacity {
			_, _ = m.Write([]byte("event\n"))
		}
		result <- m.Close()
	}()
	select {
	case err := <-result:
		if err == nil || m.dropped.Load() == 0 {
			t.Fatal("missing bounded shutdown or drop count")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("output blocked producer")
	}
}
func TestMirrorClosedPipe(t *testing.T) {
	var diag bytes.Buffer
	m := New(broken{}, &diag)
	for range 3 {
		if _, err := io.WriteString(m, "event\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diag.String(), "unavailable") {
		t.Fatal("missing warning")
	}
}
func TestMirrorCopiesAndFlushes(t *testing.T) {
	var out bytes.Buffer
	m := New(&out, io.Discard)
	data := []byte("ab\n")
	_, _ = m.Write(data)
	data[0] = 'c'
	_, _ = m.Write(data)
	if err := m.Close(); err != nil || out.String() != "ab\ncb\n" {
		t.Fatal("lost output on clean shutdown", err)
	}
}

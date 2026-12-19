package privatefile_test

import (
	"os"
	"path/filepath"
	"testing"

	"canary-guard/internal/privatefile"
	"canary-guard/internal/sensor"
)

func TestPublishPreservesFileHandle(t *testing.T) {
	name := filepath.Join(t.TempDir(), "file")
	stage, err := privatefile.Prepare(name, "test fixture", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	before, err := sensor.FileID(int(stage.File.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if published, err := stage.Publish(); !published || err != nil {
		t.Fatal("publish", err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unexpected permissions", err)
	}
	after, err := sensor.FileID(int(f.Fd()))
	if err != nil || before != after {
		t.Fatal("file identity changed when linked", err)
	}
}

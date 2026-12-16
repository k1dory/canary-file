package privatefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNoClobberAtPublication(t *testing.T) {
	for _, kind := range []string{"file", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "file")
			temp, err := Prepare(name, "staged", -1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(name); !os.IsNotExist(err) {
				t.Fatal("visible before publication")
			}
			switch kind {
			case "file":
				err = os.WriteFile(name, []byte("original"), 0600)
			case "symlink":
				err = os.Symlink("other", name)
			case "directory":
				err = os.Mkdir(name, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			linked, err := temp.Publish()
			temp.Close()
			if linked || err == nil {
				t.Fatal("replaced existing destination")
			}
			after, err := os.Lstat(name)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("lost original destination", err)
			}
		})
	}
}
func TestParentChangedBeforePublish(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "test")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	tmp, err := Prepare(filepath.Join(parent, "file"), "test", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	if err = os.Rename(parent, parent+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if ok, err := tmp.Publish(); ok || err == nil {
		t.Fatal("published despite parent change")
	}
}

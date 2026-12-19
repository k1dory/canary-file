package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(args ...string) (string, error) {
	var out bytes.Buffer
	err := run(context.Background(), args, strings.NewReader(""), &out, io.Discard)
	return out.String(), err
}
func TestUnknownStateIsNotCreated(t *testing.T) {
	for _, cmd := range []string{"status", "list", "events", "relay", "retire", "watch", "authlog", "audit", "audit-rules"} {
		t.Run(cmd, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "typo")
			if _, err := invoke(cmd, "-state", state); err == nil {
				t.Error("wrong state reported success")
			}
			if _, err := os.Lstat(state); !os.IsNotExist(err) {
				t.Error("created unexpected state")
			}
		})
	}
}
func TestInvalidCommandDoesNotBindNode(t *testing.T) {
	for _, args := range [][]string{{"relay", "-key-file", "missing"}, {"plant", "-kind", "env"}, {"watch", "-uids", "0"}, {"serve", "-agents-dir", "missing"}} {
		t.Run(args[0], func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "state")
			if _, err := invoke(append(args, "-node", "typo", "-state", state)...); err == nil {
				t.Fatal("expected failure")
			}
			_, err := invoke("plant", "-node", "host", "-state", state, "-path", filepath.Join(root, "file"))
			if err != nil {
				t.Fatalf("invalid command left state unusable: %v", err)
			}
		})
	}
}
func TestRejectMismatchedPlantFlags(t *testing.T) {
	for _, args := range [][]string{{"-url", "https://example.invalid"}, {"-kind", "file", "-postgres", "example.invalid:15432"}, {"-kind", "env", "-url", "https://example.invalid:99999"}, {"-kind", "env", "-url", "https://example.invalid#"}} {
		root := t.TempDir()
		name := filepath.Join(root, ".env")
		if _, err := invoke(append([]string{"plant", "-state", filepath.Join(root, "state"), "-node", "edge", "-path", name}, args...)...); err == nil {
			t.Error("accepted incompatible settings", args)
		}
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Error("created unintended file")
		}
	}
}
func TestEventFilterValidation(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if _, err := invoke("plant", "-node", "host", "-state", state, "-path", filepath.Join(root, "file")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "bad"} {
		if out, err := invoke("events", "-state", state, "-id="+id); err == nil || out != "" {
			t.Error("accepted invalid filter")
		}
	}
	for _, args := range [][]string{nil, {"-id", strings.Repeat("a", 32)}} {
		if out, err := invoke(append([]string{"events", "-state", state}, args...)...); err != nil || out != "" {
			t.Error("valid empty result rejected", err)
		}
	}
}
func TestVersion(t *testing.T) {
	out, err := invoke("version")
	if err != nil || out != version+"\n" {
		t.Fatalf("version printed %q, %v", out, err)
	}
	if _, err := invoke("version", "extra"); err == nil {
		t.Fatal("version accepted an argument")
	}
}
func TestRelayStdout(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if _, err := invoke("plant", "-node", "host", "-state", state, "-path", filepath.Join(root, "file")); err != nil {
		t.Fatal(err)
	}
	if out, err := invoke("relay", "-stdout", "-once", "-node", "host", "-state", state); err != nil || out != "" {
		t.Fatalf("empty export printed %q, %v", out, err)
	}
	for _, extra := range [][]string{{"-hub", "https://hub.example"}, {"-webhook", "https://alerts.example"}, {"-key-file", "k"}} {
		if _, err := invoke(append([]string{"relay", "-stdout", "-once", "-node", "host", "-state", state}, extra...)...); err == nil {
			t.Errorf("-stdout accepted %s", extra[0])
		}
	}
}

package model

import (
	"strings"
	"testing"
	"time"
)

func TestURLValidation(t *testing.T) {
	for _, valid := range []string{
		"https://api-1.example.org/notify", "https://host:1", "https://host:65535/events%23a",
		"https://[2001:db8::1]:443/a/b", "http://[::1]:9559", "http://127.0.0.2/hook",
		"https://[fe80::1%25eth0]/hook", "https://alerts.example.org./events%3Fpart",
	} {
		if err := ValidateURL(valid); err != nil {
			t.Errorf("rejected %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"https://host:0", "https://host:65536", "https://host:", "https://[::1]:",
		"https://host:10:20", "https://::1", "https://[host]", "https://:443",
		"https://.invalid", "https://host..invalid", "https://host:abc",
		"https://host/#", "https://host/?", "https://host/a?x", "https://host/a#x",
		"https://host/a\nb", "https://host/%00", "https://user@host", "https:opaque",
		"http://localhost", "http://192.0.2.1", "ftp://127.0.0.1",
	} {
		if ValidateURL(invalid) == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func testPlacement() Placement {
	return Placement{ID: strings.Repeat("a", 32), Node: "edge", Path: "/demo/.env", Kind: "env", PlacedAt: time.Unix(1, 0).UTC()}
}

func TestEventSignalPolicy(t *testing.T) {
	placement := testPlacement()
	uid, other, root := uint32(101), uint32(102), uint32(0)
	process := &Process{PID: 20, UID: &uid, EUID: &uid}
	for _, action := range []string{"sigkill_sent", "signal_failed", "skipped"} {
		for _, kind := range []string{"file.modify", "file.rename", "file.replace"} {
			e := NewEvent(placement.Node, kind, &placement)
			e.Action, e.Process = action, process
			if action == "skipped" {
				e.Process, e.Reason = nil, "retired"
			}
			if err := e.Validate(); err != nil {
				t.Errorf("%s %s: %v", kind, action, err)
			}
		}
		for _, kind := range []string{"file.read", "file.delete", "audit.rename", "secret.api_token", "sensor.overflow"} {
			e := NewEvent(placement.Node, kind, &placement)
			if kind == "sensor.overflow" {
				e.Placement = nil
			}
			e.Action, e.Process = action, process
			if e.Validate() == nil {
				t.Errorf("accepted %s for %s", action, kind)
			}
		}
		if action == "skipped" {
			continue
		}
		for i, p := range []*Process{
			nil, {PID: 0, UID: &uid, EUID: &uid}, {PID: 1, UID: &uid, EUID: &uid},
			{PID: 20, UID: &uid}, {PID: 20, EUID: &uid},
			{PID: 20, UID: &root, EUID: &root}, {PID: 20, UID: &uid, EUID: &other},
		} {
			e := NewEvent(placement.Node, "file.modify", &placement)
			e.Action, e.Process = action, p
			if e.Validate() == nil {
				t.Errorf("%s accepted invalid process %d", action, i)
			}
		}
	}
}

func TestEventPlacement(t *testing.T) {
	p := testPlacement()
	e := NewEvent("hub", "secret.api_token", &p)
	if err := e.Validate(); err != nil {
		t.Fatalf("valid remote placement: %v", err)
	}
	if (Registration{Placement: p}).Validate() == nil {
		t.Error("env registration accepted without digests")
	}
	p.Kind = "file"
	if e.Validate() == nil {
		t.Error("secret accepted for an ordinary file")
	}
	e.Kind, e.Node = "file.read", p.Node
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Placement){
		func(p *Placement) { p.Path = "/a/../b" },
		func(p *Placement) { p.Node = "bad node" },
		func(p *Placement) { p.Label = "bad\nlabel" },
		func(p *Placement) { p.Kind = "unknown" },
		func(p *Placement) { p.PlacedAt = time.Time{} },
	} {
		original := p
		change(&p)
		if e.Validate() == nil || (Registration{Placement: p}).Validate() == nil {
			t.Errorf("accepted invalid placement %+v", p)
		}
		p = original
	}
}

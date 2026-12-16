package sensor

import (
	"canary-guard/internal/model"
	"testing"
)

func TestUnconfinedProcessOnlyLogged(t *testing.T) {
	uid := uint32(11001)
	p := policy{action: "kill", uids: map[uint32]bool{uid: true}}
	s := snapshot{process: model.Process{PID: 30001, UID: &uid, EUID: &uid}}
	if why := p.skip(s); why == "" {
		t.Fatal("unconfined target eligible on UID alone")
	}
}
func TestScopedIdentity(t *testing.T) {
	uid := uint32(11001)
	p := policy{action: "kill", uids: map[uint32]bool{uid: true}}
	s := snapshot{process: model.Process{PID: 30001, UID: &uid, EUID: &uid}, noNewPrivs: true}
	if why := p.skip(s); why != "" {
		t.Fatal(why)
	}
	s.permitted = 1
	if why := p.skip(s); why != "privileged_process" {
		t.Fatal("permitted capabilities were ignored")
	}
}

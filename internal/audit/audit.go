// Package audit produces optional file-specific Linux Audit rules and
// consumes SYSCALL records. It never signals a process named by a log.
package audit

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"canary-guard/internal/ledger"
	"canary-guard/internal/lines"
	"canary-guard/internal/model"
	"canary-guard/internal/sensor"
)

var (
	pathPattern  = regexp.MustCompile(`^/[a-zA-Z0-9._/+:-]+$`)
	stampPattern = regexp.MustCompile(`^(?:node=[^ ]+ )?type=SYSCALL +msg=audit\(([0-9]{1,11})\.([0-9]{1,9}):([0-9]{1,20})\):`)
	pairPattern  = regexp.MustCompile(`(?:^| )([a-z0-9_]+)=("[^"]*"|[^ ]+)`)
)

func key(id string) string { return "canary_" + id[:24] }

func Rules(db *ledger.DB, out io.Writer, arch string) error {
	if arch != "b64" && arch != "b32" {
		return errors.New("expected b64 or b32")
	}
	rows, err := db.Placements(true)
	if err != nil {
		return err
	}
	var text strings.Builder
	for _, r := range rows {
		if !pathPattern.MatchString(r.Path) {
			return fmt.Errorf("cannot safely encode audit rule for %q", r.Path)
		}
		if state := sensor.FileStatusFor(r.Path, r.Identity); state != "original" {
			return fmt.Errorf("cannot generate audit rule for placement %s (%s)", r.ID, state)
		}
		fmt.Fprintf(&text, "-a always,exit -F arch=%s -F path=%s -F perm=rwa -F key=%s\n", arch, r.Path, key(r.ID))
	}
	_, err = io.WriteString(out, text.String())
	return err
}

func decodeField(raw string, max int) string {
	if strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`) {
		raw = strings.Trim(raw, `"`)
	} else {
		if len(raw) > 2*max {
			return ""
		}
		data, err := hex.DecodeString(raw)
		if err != nil {
			return ""
		}
		raw = string(data)
	}
	if !model.ValidText(raw, max) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return ""
	}
	return raw
}

func parse(line string, known map[string]model.Placement) (model.Event, bool) {
	var zero model.Event
	line, _, _ = strings.Cut(line, "\x1d") // ignore enriched suffix
	h := stampPattern.FindStringSubmatch(line)
	if len(h) != 4 {
		return zero, false
	}
	fields := map[string]string{}
	for _, m := range pairPattern.FindAllStringSubmatch(line, -1) {
		fields[m[1]] = m[2]
	}
	p, ok := known[strings.Trim(fields["key"], `"`)]
	if !ok {
		return zero, false
	}
	pid, err := strconv.ParseUint(fields["pid"], 10, 31)
	if err != nil || pid == 0 {
		return zero, false
	}
	ppid, err := strconv.ParseUint(fields["ppid"], 10, 31)
	if err != nil {
		return zero, false
	}
	uid, err := strconv.ParseUint(fields["uid"], 10, 32)
	if err != nil {
		return zero, false
	}
	euid, err := strconv.ParseUint(fields["euid"], 10, 32)
	if err != nil {
		return zero, false
	}
	call, err := strconv.ParseUint(fields["syscall"], 10, 32)
	if err != nil {
		return zero, false
	}
	seconds, _ := strconv.ParseInt(h[1], 10, 64)
	ns, _ := strconv.ParseInt((h[2] + "000000000")[:9], 10, 64)
	at := time.Unix(seconds, ns).UTC()
	if at.Before(p.PlacedAt.Truncate(time.Millisecond)) {
		return zero, false
	}
	u, v := uint32(uid), uint32(euid)
	e := model.NewEvent(p.Node, "audit.access", &p)
	e.ID = model.Digest("audit/" + p.ID + "/" + h[1] + "." + h[2] + ":" + h[3])[:32]
	e.At = at
	e.Process = &model.Process{PID: int(pid), PPID: int(ppid), UID: &u, EUID: &v, Name: decodeField(fields["comm"], 256), Exe: decodeField(fields["exe"], 4096)}
	e.Evidence = fmt.Sprintf("linux_audit.syscall.%d", call)
	if fields["success"] == "no" {
		e.Reason = "syscall_failed"
	}
	return e, e.Validate() == nil
}

func Read(db *ledger.DB, input io.Reader, out io.Writer) error {
	return ReadWithDiagnostics(db, input, out, nil)
}

func ReadWithDiagnostics(db *ledger.DB, input io.Reader, out, diagnostics io.Writer) error {
	rows, err := db.Placements(true)
	if err != nil {
		return err
	}
	known := map[string]model.Placement{}
	for _, p := range rows {
		known[key(p.ID)] = p.Placement
	}
	return lines.Read(input, 1<<20, diagnostics, func(line []byte) error {
		if e, ok := parse(string(line), known); ok {
			return db.Log(out, e)
		}
		return nil
	})
}

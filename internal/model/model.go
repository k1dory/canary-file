// Package model defines the small, version-independent JSON records shared
// by the local journal, the optional collector, and alert consumers.
package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Register = "register"
	Retire   = "retire"
	Alert    = "event"
)

var (
	nodePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,126}$`)
	idPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func ValidNode(node string) bool { return nodePattern.MatchString(node) }
func ValidID(id string) bool     { return idPattern.MatchString(id) }

func RandomHex(size int) string {
	b := make([]byte, size)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Digest is only for independently generated, high-entropy decoys.
func Digest(value string) string {
	h := sha256.Sum256([]byte(value))
	return hex.EncodeToString(h[:])
}

// ParseURL validates a relay destination or decoy base URL without echoing
// possibly sensitive input in an error.
func ParseURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || strings.ContainsAny(s, "?#") ||
		strings.ContainsFunc(u.Path, unicode.IsControl) {
		return nil, errors.New("expected an absolute URL without credentials, query, fragment or control characters")
	}
	host := u.Hostname()
	ip, _ := netip.ParseAddr(host)
	if host == "" || strings.ContainsFunc(host, unicode.IsControl) || strings.ContainsFunc(host, unicode.IsSpace) {
		return nil, errors.New("invalid URL host")
	}
	if strings.HasPrefix(u.Host, "[") {
		if !ip.Is6() {
			return nil, errors.New("invalid IPv6 literal")
		}
	} else if strings.ContainsAny(host, "[]:") || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return nil, errors.New("invalid URL hostname")
	}
	if port := u.Port(); port != "" || strings.HasSuffix(u.Host, ":") {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errors.New("URL port must be between 1 and 65535")
		}
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, errors.New("HTTPS required outside numeric loopback addresses")
	}
	return u, nil
}

func ValidateURL(s string) error {
	_, err := ParseURL(s)
	return err
}

func ValidText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

type Placement struct {
	ID       string    `json:"id"`
	Node     string    `json:"node"`
	Path     string    `json:"path"`
	Kind     string    `json:"kind"`
	Label    string    `json:"label,omitempty"`
	PlacedAt time.Time `json:"placed_at"`
}

type Registration struct {
	Placement
	Hashes map[string]string `json:"hashes,omitempty"`
}

const (
	Token       = "api_token"
	AppUser     = "app_user"
	AppPassword = "app_password"
	DBUser      = "db_user"
	DBPassword  = "db_password"
)

func (p Placement) validate() error {
	if !ValidID(p.ID) || !ValidNode(p.Node) || (p.Kind != "file" && p.Kind != "env") ||
		!path.IsAbs(p.Path) || path.Clean(p.Path) != p.Path || p.Path == "/" ||
		!ValidText(p.Path, 4096) || !ValidText(p.Label, 160) || p.PlacedAt.IsZero() {
		return errors.New("invalid placement metadata")
	}
	return nil
}

func (r Registration) Validate() error {
	if err := r.Placement.validate(); err != nil {
		return err
	}
	if r.Kind == "file" && len(r.Hashes) == 0 {
		return nil
	}
	required := []string{Token, AppUser, AppPassword, DBUser, DBPassword}
	if r.Kind != "env" || len(r.Hashes) != len(required) {
		return errors.New("invalid decoy kind or number of digests")
	}
	for _, k := range required {
		if !hashPattern.MatchString(r.Hashes[k]) {
			return errors.New("missing or invalid decoy digest")
		}
	}
	return nil
}

type Retirement struct {
	ID          string    `json:"id"`
	Node        string    `json:"node"`
	PlacementID string    `json:"placement_id"`
	At          time.Time `json:"at"`
}

type Process struct {
	PID  int     `json:"pid"`
	PPID int     `json:"ppid,omitempty"`
	UID  *uint32 `json:"uid,omitempty"`
	EUID *uint32 `json:"euid,omitempty"`
	Name string  `json:"name,omitempty"`
	Exe  string  `json:"exe,omitempty"`
}

type Event struct {
	ID        string     `json:"id"`
	At        time.Time  `json:"at"`
	Node      string     `json:"node"`
	Kind      string     `json:"kind"`
	Placement *Placement `json:"placement,omitempty"`
	Process   *Process   `json:"process,omitempty"`
	From      string     `json:"from,omitempty"`
	To        string     `json:"to,omitempty"`
	Action    string     `json:"action"`
	Reason    string     `json:"reason,omitempty"`
	SourceIP  string     `json:"source_ip,omitempty"`
	Evidence  string     `json:"evidence,omitempty"`
}

func NewEvent(node, kind string, p *Placement) Event {
	return Event{ID: RandomHex(16), At: time.Now().UTC(), Node: node, Kind: kind, Placement: p, Action: "logged"}
}

// SignalKind reports whether this event kind can trigger an automatic response.
func SignalKind(kind string) bool {
	return kind == "file.modify" || kind == "file.rename" || kind == "file.replace"
}

func (e Event) validateAction() error {
	switch e.Action {
	case "logged":
		return nil
	case "skipped", "sigkill_sent", "signal_failed":
		if !SignalKind(e.Kind) {
			return errors.New("signal action not allowed for this event kind")
		}
		if e.Action == "skipped" {
			return nil
		}
		p := e.Process
		if p == nil || p.PID <= 1 || p.UID == nil || p.EUID == nil || *p.UID == 0 || *p.UID != *p.EUID {
			return errors.New("invalid process identity for signal action")
		}
		return nil
	default:
		return errors.New("unknown event action")
	}
}

func (e Event) Validate() error {
	if !ValidID(e.ID) || !ValidNode(e.Node) || e.At.IsZero() || !ValidText(e.From, 4096) || !ValidText(e.To, 4096) ||
		!ValidText(e.Reason, 128) || !ValidText(e.Evidence, 128) || (e.SourceIP != "" && net.ParseIP(e.SourceIP) == nil) {
		return errors.New("invalid event fields")
	}
	if p := e.Process; p != nil && (p.PID < 0 || p.PPID < 0 || !ValidText(p.Name, 256) || !ValidText(p.Exe, 4096)) {
		return errors.New("invalid process fields")
	}
	if err := e.validateAction(); err != nil {
		return err
	}
	switch e.Kind {
	case "sensor.overflow", "sensor.stopped":
		if e.Placement != nil {
			return errors.New("unexpected placement on sensor event")
		}
		return nil
	case "secret.api_token", "secret.app_login", "secret.db_login", "secret.db_password":
		if e.Placement == nil || e.Placement.Kind != "env" {
			return errors.New("secret event requires an env placement")
		}
	case "file.open", "file.read", "file.delete", "file.metadata", "file.unavailable", "file.parent_lost",
		"audit.access", "audit.change", "audit.rename", "audit.delete":
	default:
		if !SignalKind(e.Kind) {
			return errors.New("unknown event kind")
		}
	}
	if e.Placement == nil {
		return errors.New("missing placement")
	}
	return e.Placement.validate()
}

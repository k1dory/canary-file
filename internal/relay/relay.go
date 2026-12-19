// Package relay sends journal entries out of process. Receivers cannot
// return commands. A failed transfer never advances the durable cursor.
package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/privatefile"
	"golang.org/x/sys/unix"
)

const (
	IngestPath      = "/_canary/v1/ingest"
	headerNode      = "X-Canary-Node"
	headerTime      = "X-Canary-Timestamp"
	headerKind      = "X-Canary-Type"
	headerID        = "Idempotency-Key"
	headerSignature = "X-Canary-Signature"
)

func CreateKey(path string) error {
	staged, err := privatefile.Prepare(path, model.RandomHex(32)+"\n", -1)
	if err != nil {
		return err
	}
	defer staged.Close()
	_, err = staged.Publish()
	return err
}
func LoadKey(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 80 {
		return nil, errors.New("key must be a private regular file (0600 or 0400)")
	}
	b, err := io.ReadAll(io.LimitReader(file, 81))
	if err != nil {
		return nil, err
	}
	if len(b) > 80 {
		return nil, errors.New("key too large")
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("expected 32-byte hex HMAC key")
	}
	return key, nil
}

func Keys(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	if dir == "" {
		return out, nil
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("agent key directory must not be writable by group or others")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range files {
		node, ok := strings.CutSuffix(entry.Name(), ".key")
		if !ok {
			continue
		}
		if !model.ValidNode(node) {
			return nil, errors.New("invalid node key filename")
		}
		k, err := LoadKey(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		for _, prev := range out {
			if hmac.Equal(k, prev) {
				return nil, errors.New("use a separate key for each agent")
			}
		}
		out[node] = k
	}
	if len(out) == 0 {
		return nil, errors.New("no node keys found")
	}
	return out, nil
}

func signature(key []byte, node, stamp string, i ledger.Item) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "v1\n%s\n%s\n%s\n%s\n", node, stamp, i.Kind, i.ID)
	mac.Write(i.Payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type Sender struct {
	db              *ledger.DB
	dst, sink, node string
	hub             bool
	key             []byte
	client          *http.Client
	out             io.Writer
}

// StreamSink is the cursor of the -stdout export, named like the other sinks
// (channel-digest) so status reports it. One per state directory: two exporters
// on one database would split the events between them.
var StreamSink = "stdout-" + model.Digest("stdout")

// NewStream exports committed events as JSON lines to out, for a log collector
// that reads the container output. The cursor advances only after the whole line
// was written, so a crash can repeat the last event (same "id") but never skip one.
func NewStream(db *ledger.DB, out io.Writer) (*Sender, error) {
	if out == nil {
		return nil, errors.New("missing output")
	}
	if err := db.Track(StreamSink); err != nil {
		return nil, err
	}
	return &Sender{db: db, sink: StreamSink, out: out}, nil
}

func (s *Sender) write(i ledger.Item) error {
	if bytes.ContainsAny(i.Payload, "\r\n") {
		return fmt.Errorf("event %s is not a single line", i.ID)
	}
	line := append(append(make([]byte, 0, len(i.Payload)+1), i.Payload...), '\n')
	n, err := s.out.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write %s to output failed: %w", i.ID, err)
	}
	return nil
}

func New(db *ledger.DB, node, hub, webhook string, key []byte) (*Sender, error) {
	if !model.ValidNode(node) || len(key) != 32 {
		return nil, errors.New("invalid sender identity or HMAC key")
	}
	if (hub == "") == (webhook == "") {
		return nil, errors.New("set exactly one of -hub or -webhook")
	}
	dst, mode := webhook, "webhook"
	if hub != "" {
		base, err := model.ParseURL(hub)
		if err != nil {
			return nil, err
		}
		dst, mode = strings.TrimSuffix(base.String(), "/")+IngestPath, "hub"
	}
	if err := model.ValidateURL(dst); err != nil {
		return nil, err
	}
	c := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sink := mode + "-" + model.Digest(dst)
	if err := db.Track(sink); err != nil {
		return nil, err
	}
	return &Sender{db: db, dst: dst, sink: sink, node: node, hub: hub != "", key: key, client: c}, nil
}

func (s *Sender) SendOne(ctx context.Context) (bool, error) {
	after, through, err := s.db.Window(ctx, s.sink)
	if err != nil {
		return false, err
	}
	seq, err := s.send(ctx, after, through)
	return seq != 0, err
}

func (s *Sender) send(ctx context.Context, after, through int64) (int64, error) {
	i, err := s.db.Next(ctx, s.sink, after, through)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if s.out != nil {
		if err = s.write(i); err != nil {
			return 0, err
		}
		if err = s.db.Ack(ctx, s.sink, i.Seq); err != nil {
			return 0, err
		}
		return i.Seq, nil
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.dst, bytes.NewReader(i.Payload))
	if err != nil {
		return 0, errors.New("invalid relay URL")
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(headerNode, s.node)
	r.Header.Set(headerTime, stamp)
	r.Header.Set(headerKind, i.Kind)
	r.Header.Set(headerID, i.ID)
	r.Header.Set(headerSignature, signature(s.key, s.node, stamp, i))
	resp, err := s.client.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, fmt.Errorf("POST %s failed (check connectivity and TLS)", i.ID)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || (s.hub && resp.StatusCode != http.StatusNoContent) {
		return 0, fmt.Errorf("POST %s returned HTTP %d", i.ID, resp.StatusCode)
	}
	if s.hub {
		ids := resp.Header.Values(headerID)
		if len(ids) != 1 || ids[0] != i.ID {
			return 0, fmt.Errorf("POST %s missing or invalid receipt (check hub version)", i.ID)
		}
	}
	if err = s.db.Ack(ctx, s.sink, i.Seq); err != nil {
		return 0, err
	}
	return i.Seq, nil
}

func (s *Sender) Run(ctx context.Context, once bool, diagnostics io.Writer) error {
	if once {
		return s.drain(ctx, false)
	}
	backoff := time.Second
	for ctx.Err() == nil {
		sent, err := s.SendOne(ctx)
		if ctx.Err() != nil {
			return nil
		}

		delay := time.Second
		if err != nil {
			fmt.Fprintf(diagnostics, "%v, retry in %s\n", err, backoff)
			delay = backoff
			backoff = min(backoff*2, time.Minute)
		} else {
			backoff = time.Second
			if sent {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

// Replay resends the existing records and IDs to a restored hub without
// moving any live delivery cursor backwards. Webhooks are deliberately excluded.
func (s *Sender) Replay(ctx context.Context) error {
	if !s.hub {
		return errors.New("replay requires -hub")
	}
	return s.drain(ctx, true)
}

func (s *Sender) drain(ctx context.Context, replay bool) error {
	after, through, err := s.db.Window(ctx, s.sink)
	if err != nil {
		return err
	}
	if replay {
		after = 0
	}
	for after < through {
		next, err := s.send(ctx, after, through)
		if err != nil {
			return err
		}
		if next == 0 {
			break
		}
		after = next
	}
	return ctx.Err()
}

// Ingest is the only collector endpoint accepting registrations. It is
// disabled when there are no keys. The key is bound to the reporting node.
func Ingest(db *ledger.DB, keys map[string][]byte, events io.Writer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != IngestPath || len(keys) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		h := r.Header
		node, stamp := h.Get(headerNode), h.Get(headerTime)
		key, known := keys[node]
		ts, err := strconv.ParseInt(stamp, 10, 64)
		now := time.Now().Unix()
		if !known || len(key) != 32 || err != nil || ts < now-300 || ts > now+300 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ids := h.Values(headerID)
		if len(ids) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
		if err != nil {
			var large *http.MaxBytesError
			if errors.As(err, &large) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		item := ledger.Item{ID: ids[0], Kind: h.Get(headerKind), Payload: b}
		want := signature(key, node, stamp, item)
		if !hmac.Equal([]byte(want), []byte(h.Get(headerSignature))) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		event, err := db.Receive(r.Context(), node, item)
		if err != nil {
			switch {
			case errors.Is(err, ledger.ErrInvalid):
				w.WriteHeader(http.StatusBadRequest)
			case errors.Is(err, ledger.ErrConflict):
				w.WriteHeader(http.StatusConflict)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		if event != nil {
			ledger.Mirror(events, *event)
		}
		// Receive validated the ID and committed the record or verified an exact replay.
		w.Header().Set(headerID, item.ID)
		w.WriteHeader(http.StatusNoContent)
	})
}

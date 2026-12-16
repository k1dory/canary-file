package decoy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/lines"
	"canary-guard/internal/model"
	"canary-guard/internal/relay"
)

type Service struct {
	DB                  *ledger.DB
	Node                string
	Events, Diagnostics io.Writer
	Keys                map[string][]byte
}

func clientIP(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if ip := net.ParseIP(remote); ip != nil {
		return ip.String()
	}
	return ""
}

type credential struct{ source, value string }

func detectionKind(source, field string) string {
	switch source {
	case "postgres_startup", "postgres_log":
		if field != model.DBUser {
			return ""
		}
	case "app_log":
		if field != model.AppUser {
			return ""
		}
	}
	switch field {
	case model.Token:
		return "secret.api_token"
	case model.AppUser, model.AppPassword:
		return "secret.app_login"
	case model.DBUser:
		return "secret.db_login"
	case model.DBPassword:
		return "secret.db_password"
	}
	return ""
}

// Only exact decoy matches can leave this function. Do not retain candidate
// credentials, raw URLs, headers, application names or log messages.
func (s Service) observe(ctx context.Context, remote string, at time.Time, values ...credential) error {
	if len(values) == 0 {
		return nil
	}
	events, err := s.DB.Observe(ctx, func(match ledger.Lookup) ([]model.Event, error) {
		type group struct{ source, id, kind string }
		indices := make(map[group]int)
		var events []model.Event
		for _, v := range values {
			p, field, err := match(v.value)
			if err != nil {
				return nil, err
			}
			if p == nil {
				continue
			}
			kind := detectionKind(v.source, field)
			if kind == "" {
				continue
			}
			key := group{v.source, p.ID, kind}
			if i, ok := indices[key]; ok {
				if !strings.Contains(events[i].Evidence, field) {
					events[i].Evidence += "+" + field
				}
				continue
			}
			e := model.NewEvent(s.Node, kind, p)
			if !at.IsZero() {
				e.At = at.UTC()
			}
			e.Evidence = v.source + "." + field
			e.SourceIP = clientIP(remote)
			indices[key] = len(events)
			events = append(events, e)
		}
		return events, nil
	})
	if err == nil {
		ledger.Mirror(s.Events, events...)
	}
	return err
}

func candidates(w http.ResponseWriter, r *http.Request) []credential {
	var values []credential
	add := func(source string, fields ...string) {
		for _, field := range fields {
			if field != "" && len(field) <= 512 {
				values = append(values, credential{source, field})
			}
		}
	}
	if prefix, token, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(prefix, "Bearer") {
		add("http", strings.TrimSpace(token))
	}
	add("http", r.Header.Get("X-API-Key"))
	if user, password, ok := r.BasicAuth(); ok {
		add("http_basic", user, password)
	}
	if r.Method == http.MethodPost && r.URL.Path == "/login" {
		var login struct{ Username, Password string }
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err == nil && json.Unmarshal(b, &login) == nil {
			add("http_login", login.Username, login.Password)
		}
	}
	return values
}

func (s Service) Handler() http.Handler {
	return s.handler(context.Background())
}

func (s Service) handler(lifetime context.Context) http.Handler {
	ingest := relay.Ingest(s.DB, s.Keys, s.Events)
	slots := make(chan struct{}, 64)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == relay.IngestPath {
			ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
			defer cancel()
			ingest.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		// Do not let a client disconnect retract credentials that have
		// already reached us. Only server shutdown or our own deadline can
		// interrupt persistence of the collected evidence.
		values := candidates(w, r)
		ctx, cancel := context.WithTimeout(lifetime, 4*time.Second)
		defer cancel()
		if err := s.observe(ctx, r.RemoteAddr, time.Time{}, values...); err != nil && s.Diagnostics != nil {
			fmt.Fprintln(s.Diagnostics, "could not persist HTTP detection")
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
}

func sourceTime(raw json.RawMessage) time.Time {
	var stamp string
	if json.Unmarshal(raw, &stamp) == nil {
		for _, format := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 UTC", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999 -0700"} {
			if at, err := time.Parse(format, stamp); err == nil {
				return at
			}
		}
	}
	return time.Time{}
}

// AuthLog consumes denial metadata only. Passwords, statements and messages
// are deliberately absent from the fields read from each input row.
func (s Service) AuthLog(input io.Reader) error {
	return lines.Read(input, 4<<20, s.Diagnostics, func(line []byte) error {
		var row struct {
			User      string          `json:"user"`
			Remote    string          `json:"remote_host"`
			Code      string          `json:"state_code"`
			Status    string          `json:"status"`
			Timestamp json.RawMessage `json:"timestamp"`
		}
		if json.Unmarshal(line, &row) != nil || row.User == "" {
			return nil
		}
		source := ""
		switch {
		case row.Code == "28P01" || row.Code == "28000":
			source = "postgres_log"
		case row.Status == "denied":
			source = "app_log"
		default:
			return nil
		}
		return s.observe(context.Background(), row.Remote, sourceTime(row.Timestamp), credential{source, row.User})
	})
}

type Listen struct {
	HTTP, PostgreSQL, CertFile, KeyFile string
}

func listen(addr string, secure bool) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !secure && !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("configure TLS when listening outside numeric loopback addresses")
	}
	return net.Listen("tcp", addr)
}

func (s Service) Serve(ctx context.Context, o Listen) error {
	if !model.ValidNode(s.Node) {
		return errors.New("invalid service node")
	}
	var tc *tls.Config
	if o.CertFile != "" || o.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return err
		}
		tc = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	api, err := listen(o.HTTP, tc != nil)
	if err != nil {
		return err
	}
	defer api.Close()
	if tc != nil {
		api = tls.NewListener(api, tc)
	}
	var pg net.Listener
	if o.PostgreSQL != "" {
		pg, err = listen(o.PostgreSQL, tc != nil)
		if err != nil {
			return err
		}
		defer pg.Close()
	}
	if err = s.DB.BindNode(s.Node); err != nil {
		return err
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	server := &http.Server{BaseContext: func(net.Listener) context.Context { return runCtx }, Handler: s.handler(runCtx), ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	failures := make(chan error, 2)
	var running sync.WaitGroup
	running.Go(func() { failures <- server.Serve(api) })
	fmt.Fprintf(s.Diagnostics, "HTTP ready on %s (TLS=%t)\n", api.Addr(), tc != nil)
	if pg != nil {
		running.Go(func() { failures <- s.servePostgres(runCtx, pg, tc) })
		fmt.Fprintf(s.Diagnostics, "PostgreSQL decoy ready on %s (TLS=%t)\n", pg.Addr(), tc != nil)
	}
	select {
	case <-ctx.Done():
	case err = <-failures:
	}
	stop()
	if pg != nil {
		pg.Close()
	}
	timeout, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if shutdownErr := server.Shutdown(timeout); shutdownErr != nil {
		server.Close()
		err = errors.Join(err, shutdownErr)
	}
	running.Wait()
	return err
}

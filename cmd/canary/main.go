// Command canary separates privileged file monitoring from network services.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"canary-guard/internal/audit"
	"canary-guard/internal/decoy"
	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/relay"
	"canary-guard/internal/sensor"
	"canary-guard/internal/stream"
)

const usage = `canary <command> [options]
  plant         Create a new decoy and register its placement
  list          Show placement history, without secrets or digests
  status        Check file identities, watcher lock and pending deliveries
  watch         Linux sensor, default action kill requires -uids
  events        Read persisted events as JSON lines
  serve         Deny-only HTTP and PostgreSQL listeners, optional collector
  relay         Deliver events to a webhook or stdout, or sync this node to a collector
  keygen        Create a new 256-bit HMAC key file
  retire        Deactivate a local placement by ID, keeping file and history
  audit-rules   Print optional Linux Audit rules for local decoys
  audit         Read Linux Audit SYSCALL records from stdin, log only
  authlog       Read PostgreSQL jsonlog or app denials from stdin, log only
  version       Print the release version
Run canary <command> -h for the options of a command.`

// version is set at release time with -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

func streaming(cmd string) bool {
	switch cmd {
	case "watch", "serve", "authlog", "audit":
		return true
	}
	return false
}

func main() {
	if len(os.Args) > 1 && streaming(os.Args[1]) {
		signal.Ignore(syscall.SIGPIPE)
	}
	ctx := context.Background()
	if len(os.Args) > 1 && (os.Args[1] == "watch" || os.Args[1] == "serve" || os.Args[1] == "relay") {
		var cancel context.CancelFunc
		ctx, cancel = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer cancel()
	}
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "canary:", err)
		os.Exit(1)
	}
}

type command struct {
	name                                                       string
	options                                                    decoy.Options
	listen                                                     decoy.Listen
	id, mode, uids, hub, webhook, key, keys, arch, state, node string
	limit                                                      int
	once, replay, stdout                                       bool
	hasNode                                                    bool
}

func (c *command) parse(args []string, diagnostics io.Writer) error {
	fs := flag.NewFlagSet("canary "+c.name, flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	if c.name != "keygen" {
		fs.StringVar(&c.state, "state", "/var/lib/canary-guard", "private state directory, mode 0700")
	}
	switch c.name {
	case "plant", "retire", "watch", "relay", "serve", "authlog":
		host, _ := os.Hostname()
		fs.StringVar(&c.node, "node", host, "stable node name, defaults to hostname")
	}
	switch c.name {
	case "plant":
		fs.StringVar(&c.options.Kind, "kind", "file", "file or env")
		fs.StringVar(&c.options.Path, "path", "", "new file, parent directory must exist")
		fs.StringVar(&c.options.Label, "label", "", "optional operator label")
		fs.StringVar(&c.options.BaseURL, "url", "", "controlled HTTP decoy base URL, required for env")
		fs.StringVar(&c.options.PostgreSQL, "postgres", "", "controlled database host:port, defaults to URL host:15432")
		fs.IntVar(&c.options.Owner, "owner", -1, "owner UID for the new mode 0600 file, default current user")
	case "list", "audit", "authlog", "status":
	case "watch":
		fs.StringVar(&c.mode, "action", "kill", "kill on modification, rename or replacement, or log")
		fs.StringVar(&c.uids, "uids", "", "allowed non-root process UIDs for kill, comma separated")
	case "events":
		fs.IntVar(&c.limit, "limit", 100, "last N events, oldest first")
		fs.StringVar(&c.id, "id", "", "filter by placement ID")
	case "serve":
		fs.StringVar(&c.listen.HTTP, "listen", "127.0.0.1:9559", "HTTP listener, TLS required outside loopback")
		fs.StringVar(&c.listen.PostgreSQL, "pg-listen", "127.0.0.1:15432", "PostgreSQL decoy listener, empty disables")
		fs.StringVar(&c.listen.CertFile, "tls-cert", "", "PEM server certificate for both listeners")
		fs.StringVar(&c.listen.KeyFile, "tls-key", "", "PEM server key")
		fs.StringVar(&c.keys, "agents-dir", "", "directory of node.key files to enable signed ingestion")
	case "keygen":
		fs.StringVar(&c.key, "out", "", "path to a new key file")
	case "relay":
		fs.StringVar(&c.key, "key-file", "", "private HMAC key file")
		fs.StringVar(&c.hub, "hub", "", "collector base URL for placements and local events")
		fs.StringVar(&c.webhook, "webhook", "", "webhook URL for events only")
		fs.BoolVar(&c.once, "once", false, "send the current backlog, stop on first failure")
		fs.BoolVar(&c.replay, "replay", false, "with -hub -once, replay local history to a restored collector")
		fs.BoolVar(&c.stdout, "stdout", false, "export events as JSON lines to stdout for a log collector, no key")
	case "retire":
		fs.StringVar(&c.id, "id", "", "placement ID")
	case "audit-rules":
		fs.StringVar(&c.arch, "arch", "b64", "b64 or b32")
	default:
		return errors.New("unknown command, run canary help")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if c.replay && (!c.once || c.hub == "" || c.webhook != "") {
		return errors.New("-replay requires -hub and -once")
	}
	if c.stdout && (c.hub != "" || c.webhook != "" || c.key != "") {
		return errors.New("-stdout excludes -hub, -webhook and -key-file")
	}
	c.hasNode = fs.Lookup("node") != nil
	if c.hasNode && !model.ValidNode(c.node) {
		return errors.New("invalid -node")
	}
	if c.name == "events" {
		supplied := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "id" {
				supplied = true
			}
		})
		if supplied && !model.ValidID(c.id) {
			return errors.New("invalid placement ID")
		}
	}
	return nil
}

func run(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(out, usage)
		return nil
	}
	if args[0] == "version" {
		if len(args) != 1 {
			return errors.New("version takes no arguments")
		}
		fmt.Fprintln(out, version)
		return nil
	}
	c := command{name: args[0]}
	if err := c.parse(args[1:], diagnostics); err != nil {
		return err
	}
	if c.name == "keygen" {
		return relay.CreateKey(c.key)
	}
	var db *ledger.DB
	var err error
	if c.name == "plant" || c.name == "serve" {
		db, err = ledger.Open(c.state)
	} else {
		db, err = ledger.OpenExisting(c.state)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	// Only a successful registration or a ready listener binds new state.
	if c.hasNode && c.name != "plant" && c.name != "serve" {
		if err = db.CheckNode(c.node); err != nil {
			return err
		}
	}
	if streaming(c.name) {
		m := stream.New(out, diagnostics)
		defer func() {
			if err := m.Close(); err != nil {
				fmt.Fprintln(diagnostics, err)
			}
		}()
		out = m
	}
	return c.execute(ctx, db, in, out, diagnostics)
}

func (c command) execute(ctx context.Context, db *ledger.DB, in io.Reader, out, diagnostics io.Writer) error {
	service := decoy.Service{DB: db, Node: c.node, Events: out, Diagnostics: diagnostics}
	enc := json.NewEncoder(out)
	switch c.name {
	case "plant":
		c.options.Node = c.node
		p, err := decoy.Plant(db, c.options)
		if err != nil {
			return err
		}
		return enc.Encode(p)
	case "list":
		rows, err := db.Placements(false)
		if err != nil {
			return err
		}
		for _, p := range rows {
			if err := enc.Encode(p); err != nil {
				return err
			}
		}
		return nil
	case "status":
		report, err := sensor.Status(db)
		if err != nil {
			return err
		}
		return enc.Encode(report)
	case "events":
		return db.Events(out, c.limit, c.id)
	case "watch":
		allow, err := sensor.UIDs(c.uids)
		if err != nil {
			return err
		}
		return sensor.Run(ctx, db, sensor.Config{Node: c.node, Action: c.mode, UIDs: allow,
			Emit: func(e model.Event) error { ledger.Mirror(out, e); return nil },
			Ready: func(n int, action string) {
				if n == 0 {
					fmt.Fprintln(diagnostics, "watch waiting, armed=0")
					return
				}
				fmt.Fprintf(diagnostics, "watch ready, armed=%d action=%s\n", n, action)
			}})
	case "relay":
		if c.stdout {
			s, err := relay.NewStream(db, out)
			if err != nil {
				return err
			}
			return s.Run(ctx, c.once, diagnostics)
		}
		secret, err := relay.LoadKey(c.key)
		if err != nil {
			return err
		}
		s, err := relay.New(db, c.node, c.hub, c.webhook, secret)
		if err != nil {
			return err
		}
		if c.replay {
			return s.Replay(ctx)
		}
		return s.Run(ctx, c.once, diagnostics)
	case "serve":
		keys, err := relay.Keys(c.keys)
		if err != nil {
			return err
		}
		service.Keys = keys
		return service.Serve(ctx, c.listen)
	case "retire":
		r := model.Retirement{ID: model.RandomHex(16), Node: c.node, PlacementID: c.id, At: time.Now().UTC()}
		if _, err := db.Retire(r, true); err != nil {
			return err
		}
		return enc.Encode(r)
	case "authlog":
		return service.AuthLog(in)
	case "audit-rules":
		return audit.Rules(db, out, c.arch)
	case "audit":
		return audit.ReadWithDiagnostics(db, in, out, diagnostics)
	}
	return errors.New("missing command")
}

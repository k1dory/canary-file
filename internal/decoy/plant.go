package decoy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"canary-guard/internal/ledger"
	"canary-guard/internal/model"
	"canary-guard/internal/privatefile"
	"canary-guard/internal/sensor"
)

type Options struct {
	Path, Node, Label, Kind, BaseURL, PostgreSQL string
	Owner                                        int
}

var addressPattern = regexp.MustCompile(`^[a-zA-Z0-9._:\[\]-]+$`)

func content(r *model.Registration, o Options) (string, error) {
	if o.Kind == "file" {
		if o.BaseURL != "" || o.PostgreSQL != "" {
			return "", errors.New("-url and -postgres require -kind env")
		}
		return "Backup manifest\nReference: " + model.RandomHex(16) + "\n", nil
	}
	if o.Kind != "env" {
		return "", errors.New("kind must be file or env")
	}
	u, err := model.ParseURL(o.BaseURL)
	if err != nil {
		return "", err
	}

	if (u.Path != "" && u.Path != "/") || !addressPattern.MatchString(u.Host) {
		return "", errors.New("use a base URL with a DNS name or IP and optional port only")
	}
	addr := o.PostgreSQL
	if addr == "" {
		addr = net.JoinHostPort(u.Hostname(), "15432")
	}
	host, port, err := net.SplitHostPort(addr)
	n, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || !addressPattern.MatchString(host) || perr != nil || n == 0 {
		return "", errors.New("invalid PostgreSQL host:port")
	}
	token := model.RandomHex(32)
	appUser := "svc_" + model.RandomHex(12)
	appPass := model.RandomHex(32)
	dbUser := "report_" + model.RandomHex(12)
	dbPass := model.RandomHex(32)
	r.Hashes = map[string]string{
		model.Token: model.Digest(token), model.AppUser: model.Digest(appUser), model.AppPassword: model.Digest(appPass),
		model.DBUser: model.Digest(dbUser), model.DBPassword: model.Digest(dbPass),
	}
	base := strings.TrimSuffix(u.String(), "/")
	return fmt.Sprintf("API_BASE_URL=%s/v1\nAPI_TOKEN=%s\nAPP_URL=%s/login\nAPP_USERNAME=%s\nAPP_PASSWORD=%s\nDB_HOST=%s\nDB_PORT=%d\nDB_NAME=reports\nDB_USER=%s\nDB_PASSWORD=%s\n",
		base, token, base, appUser, appPass, host, n, dbUser, dbPass), nil
}

// Plant never reads an existing .env and never replaces an existing entry.
func Plant(db *ledger.DB, o Options) (model.Placement, error) {
	var zero model.Placement
	if o.Path == "" || o.Owner < -1 || int64(o.Owner) >= (1<<32)-1 {
		return zero, errors.New("invalid path or owner UID")
	}
	name, err := filepath.Abs(o.Path)
	if err != nil {
		return zero, err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(name))
	if err != nil {
		return zero, err
	}
	base := filepath.Base(name)
	name = filepath.Join(dir, base)
	state, err := filepath.EvalSymlinks(db.Dir)
	if err != nil {
		return zero, err
	}
	if name == state || strings.HasPrefix(name, state+string(os.PathSeparator)) {
		return zero, errors.New("keep decoys outside the private state directory")
	}
	r := model.Registration{Placement: model.Placement{ID: model.RandomHex(16), Node: o.Node, Path: name, Label: o.Label, Kind: o.Kind, PlacedAt: time.Now().UTC()}}
	data, err := content(&r, o)
	if err != nil {
		return zero, err
	}
	if err = r.Validate(); err != nil {
		return zero, err
	}
	// Keep the destination absent until the complete file is ready and
	// its registration has committed, even if the process exits early.
	staged, err := privatefile.Prepare(name, data, o.Owner)
	if err != nil {
		return zero, err
	}
	defer staged.Close()
	p, err := registerStaged(db, r, staged)
	if err != nil {
		return zero, err
	}
	if err = publishRegistered(db, p, staged.Publish); err != nil {
		return zero, err
	}
	return p, nil
}

func registerStaged(db *ledger.DB, r model.Registration, staged *privatefile.Staged) (model.Placement, error) {
	identity, err := sensor.FileID(int(staged.File.Fd()))
	if err != nil {
		return model.Placement{}, err
	}
	r.PlacedAt = time.Now().UTC()
	fresh, err := db.Register(r, identity, true)
	if err == nil && !fresh {
		err = ledger.ErrConflict
	}
	if err != nil {
		return model.Placement{}, fmt.Errorf("cannot confirm registration of placement %s: %w", r.ID, err)
	}
	return r.Placement, nil
}

func publishRegistered(db *ledger.DB, p model.Placement, publish func() (bool, error)) error {
	var linked bool
	active, err := db.WhileActive(context.Background(), p.ID, func() error {
		var linkErr error
		linked, linkErr = publish()
		return linkErr
	})
	if err == nil {
		if !active {
			return fmt.Errorf("placement %s retired before publication", p.ID)
		}
		return nil
	}
	// A directory sync, verification or commit can fail after linkat. Keep
	// that registration active and never remove the destination by name.
	if linked || !active {
		return fmt.Errorf("placement %s requires inspection, check status: %w", p.ID, err)
	}
	// The guarded operation ran and failed before linking. Its transaction
	// is now closed, so retirement can acquire the SQLite writer lock.
	r := model.Retirement{ID: model.RandomHex(16), Node: p.Node, PlacementID: p.ID, At: time.Now().UTC()}
	if _, retireErr := db.Retire(r, true); retireErr != nil {
		return fmt.Errorf("placement %s not published, check retirement status: %w", p.ID, errors.Join(err, retireErr))
	}
	return fmt.Errorf("placement %s not published, registration retired: %w", p.ID, err)
}

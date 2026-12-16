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
	// Keep the existing file-first contract and never expose even a partial
	// secret before the corresponding registration is durable. A crash before
	// commit can leave only an empty, mode-0000 placeholder, never a credential.
	staged, err := privatefile.Prepare(name, "", -1)
	if err != nil {
		return zero, err
	}
	defer staged.Close()
	if err = staged.File.Chmod(0); err != nil {
		return zero, err
	}
	if err = staged.File.Sync(); err != nil {
		return zero, err
	}
	id, err := sensor.FileID(int(staged.File.Fd()))
	if err != nil {
		return zero, err
	}
	r.PlacedAt = time.Now().UTC()
	var linked bool
	err = db.RegisterEmpty(r, id, func() error {
		var linkErr error
		linked, linkErr = staged.Publish()
		return linkErr
	})
	if err != nil {
		if linked {
			return zero, fmt.Errorf("empty placement %s needs inspection, check list before retry: %w", r.ID, err)
		}
		return zero, err
	}
	active, err := db.WhileActive(context.Background(), r.ID, func() error {
		return fill(staged, data, o.Owner)
	})
	if err != nil {
		return zero, fmt.Errorf("placement %s requires inspection: %w", r.ID, err)
	}
	if !active {
		return zero, fmt.Errorf("placement %s retired during setup", r.ID)
	}
	return r.Placement, nil
}

// Use the original descriptor throughout. An entry substituted at the
// destination is never opened for writing, chmod, chown or cleanup.
func fill(staged *privatefile.Staged, data string, owner int) error {
	if err := staged.Verify(); err != nil {
		return err
	}
	f := staged.File
	if _, err := f.WriteString(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := staged.Verify(); err != nil {
		return err
	}
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if owner >= 0 {
		if err := f.Chown(owner, -1); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return staged.Verify()
}

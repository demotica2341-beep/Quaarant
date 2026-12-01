package remote

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Remote is a qtd that qt can reach (`qt remote add`).
type Remote struct {
	Name        string `json:"name"`
	Addr        string `json:"addr"`        // host:port
	Fingerprint string `json:"fingerprint"` // the server's pinned key
}

// Config is qt's client-side state: its identity and its remotes, in Dir (by default
// $XDG_CONFIG_HOME/qt or the OS equivalent).
type Config struct{ Dir string }

// DefaultConfig is the per-user config directory.
func DefaultConfig() (Config, error) {
	if d := os.Getenv("QT_CONFIG_DIR"); d != "" {
		return Config{Dir: d}, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return Config{}, fmt.Errorf("config directory: %w", err)
	}
	return Config{Dir: filepath.Join(base, "qt")}, nil
}

// Identity is this client's key and certificate, created on first use.
func (c Config) Identity() (tls.Certificate, error) {
	name := "qt"
	if u := os.Getenv("USER"); u != "" {
		name = u
	} else if u := os.Getenv("USERNAME"); u != "" {
		name = u
	}
	if h, err := os.Hostname(); err == nil {
		name += "@" + h
	}
	return LoadOrCreate(filepath.Join(c.Dir, "identity"), name)
}

func (c Config) remotesPath() string { return filepath.Join(c.Dir, "remotes.json") }

// Remotes lists the configured remotes.
func (c Config) Remotes() ([]Remote, error) {
	raw, err := os.ReadFile(c.remotesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read remotes: %w", err)
	}
	var rs []Remote
	if err := json.Unmarshal(raw, &rs); err != nil {
		return nil, fmt.Errorf("read %s: %w", c.remotesPath(), err)
	}
	slices.SortFunc(rs, func(a, b Remote) int { return strings.Compare(a.Name, b.Name) })
	return rs, nil
}

// Get returns the remote called name.
func (c Config) Get(name string) (Remote, error) {
	rs, err := c.Remotes()
	if err != nil {
		return Remote{}, err
	}
	for _, r := range rs {
		if r.Name == name {
			return r, nil
		}
	}
	return Remote{}, fmt.Errorf("no remote called %q (see `qt remote ls`, add one with `qt remote add`)", name)
}

// Add saves (or replaces) a remote.
func (c Config) Add(r Remote) error {
	if err := ValidName(r.Name); err != nil {
		return err
	}
	if r.Name == "local" {
		return errors.New(`"local" means this machine's qtd; pick another name`)
	}
	if _, _, err := net.SplitHostPort(r.Addr); err != nil {
		return fmt.Errorf("address %q: want host:port", r.Addr)
	}
	fp, err := ParseFingerprint(r.Fingerprint)
	if err != nil {
		return err
	}
	r.Fingerprint = fp
	rs, err := c.Remotes()
	if err != nil {
		return err
	}
	rs = slices.DeleteFunc(rs, func(x Remote) bool { return x.Name == r.Name })
	return c.save(append(rs, r))
}

// Remove deletes a remote; it reports whether there was one.
func (c Config) Remove(name string) (bool, error) {
	rs, err := c.Remotes()
	if err != nil {
		return false, err
	}
	n := len(rs)
	rs = slices.DeleteFunc(rs, func(x Remote) bool { return x.Name == name })
	if len(rs) == n {
		return false, nil
	}
	return true, c.save(rs)
}

func (c Config) save(rs []Remote) error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return fmt.Errorf("write remotes: %w", err)
	}
	raw, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(c.remotesPath(), append(raw, '\n'), 0o600)
}

// DefaultPort is qtd's --listen port when an address has none.
const DefaultPort = "7443"

// NormalizeAddr adds the default port to a bare host.
func NormalizeAddr(a string) string {
	if _, _, err := net.SplitHostPort(a); err == nil {
		return a
	}
	return net.JoinHostPort(strings.Trim(a, "[]"), DefaultPort)
}

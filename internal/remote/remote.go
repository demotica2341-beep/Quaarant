// Package remote lets qt reach a qtd on another machine: TLS 1.3 with a client certificate
// on both ends, and no certificate authority. Each end has its own self-signed identity and
// trusts the other by the SHA-256 of its public key, pinned once: the client pins the server
// at `qt remote add`, the server lists allowed clients (`qtd remote allow`, like SSH's
// authorized_keys).
package remote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Fingerprint identifies a certificate by its public key: "sha256:<64 hex>". Renewing a
// certificate with the same key keeps it.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

var fingerprintRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ParseFingerprint normalizes a fingerprint (case, the optional "sha256:" prefix, colons).
func ParseFingerprint(s string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(s))
	f = strings.TrimPrefix(f, "sha256:")
	f = "sha256:" + strings.ReplaceAll(f, ":", "")
	if !fingerprintRe.MatchString(f) {
		return "", fmt.Errorf("fingerprint %.80q: want sha256:<64 hex digits>", s)
	}
	return f, nil
}

// LoadOrCreate returns the identity in dir (key.pem, cert.pem), creating it the first time.
func LoadOrCreate(dir, name string) (tls.Certificate, error) {
	keyPath, certPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return c, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, fmt.Errorf("load identity from %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0), // trust is the pinned key, not the dates
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"qtd"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: %w", err)
	}
	if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}

// IdentityFingerprint is the fingerprint of a loaded identity.
func IdentityFingerprint(c tls.Certificate) (string, error) {
	if len(c.Certificate) == 0 {
		return "", errors.New("identity has no certificate")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return "", fmt.Errorf("identity: %w", err)
	}
	return Fingerprint(leaf), nil
}

// writeFile replaces path atomically.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// leafFingerprint is the fingerprint and name of the peer's certificate. Nothing is verified
// here but the pin: TLS itself checks the peer's CertificateVerify against this key, so a
// matching fingerprint means the peer holds the pinned key.
func leafFingerprint(certs []*x509.Certificate) (string, string, error) {
	if len(certs) == 0 {
		return "", "", errors.New("no certificate")
	}
	return Fingerprint(certs[0]), certs[0].Subject.CommonName, nil
}

// --- server side ----------------------------------------------------------------------------

// Client is a client allowed to use qtd remotely.
type Client struct {
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	Added       time.Time `json:"added"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,62}$`)

// ValidName reports whether s can name a client or a remote.
func ValidName(s string) error {
	if !nameRe.MatchString(s) {
		return fmt.Errorf("name %.70q: use letters, digits, . _ @ - (up to 63)", s)
	}
	return nil
}

// Clients is the server's list of allowed clients, a JSON file (0600, root's).
type Clients struct {
	path string
	mu   sync.Mutex
	mod  time.Time
	byFP map[string]Client
}

// OpenClients uses path (it need not exist yet: then nobody is allowed).
func OpenClients(path string) *Clients { return &Clients{path: path} }

// List returns the allowed clients, sorted by name.
func (c *Clients) List() ([]Client, error) {
	raw, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	var list []Client
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	slices.SortFunc(list, func(a, b Client) int { return strings.Compare(a.Name, b.Name) })
	return list, nil
}

func (c *Clients) save(list []Client) error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return fmt.Errorf("write %s: %w", c.path, err)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(c.path, append(raw, '\n'), 0o600)
}

// Allow adds (or renames) a client.
func (c *Clients) Allow(name, fingerprint string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	fp, err := ParseFingerprint(fingerprint)
	if err != nil {
		return err
	}
	list, err := c.List()
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(x Client) bool { return x.Fingerprint == fp || x.Name == name })
	return c.save(append(list, Client{Name: name, Fingerprint: fp, Added: time.Now().UTC().Truncate(time.Second)}))
}

// Revoke removes the client with this name or fingerprint; it reports whether one was there.
// Connections already open keep going until they close; new ones are refused at once.
func (c *Clients) Revoke(nameOrFP string) (bool, error) {
	list, err := c.List()
	if err != nil {
		return false, err
	}
	fp, _ := ParseFingerprint(nameOrFP)
	n := len(list)
	list = slices.DeleteFunc(list, func(x Client) bool { return x.Name == nameOrFP || (fp != "" && x.Fingerprint == fp) })
	if len(list) == n {
		return false, nil
	}
	return true, c.save(list)
}

// lookup finds an allowed client by fingerprint, re-reading the file when it changed.
func (c *Clients) lookup(fp string) (Client, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fi, err := os.Stat(c.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		c.byFP, c.mod = nil, time.Time{}
	case err != nil:
		return Client{}, false, fmt.Errorf("allowed clients: %w", err)
	case c.byFP == nil || !fi.ModTime().Equal(c.mod):
		list, err := c.List()
		if err != nil {
			return Client{}, false, err
		}
		c.byFP = map[string]Client{}
		for _, x := range list {
			c.byFP[x.Fingerprint] = x
		}
		c.mod = fi.ModTime()
	}
	x, ok := c.byFP[fp]
	return x, ok, nil
}

// ServerConfig is qtd's TLS config: TLS 1.3, a client certificate required, and admitted only
// if its key is in clients. onClient (if set) hears every admitted client.
//
// The check is VerifyConnection, which runs on every handshake, resumed ones included (a
// VerifyPeerCertificate check would be skipped on resumption, letting a revoked client back
// in with an old session ticket); session tickets are off as well.
func ServerConfig(id tls.Certificate, clients *Clients, onClient func(Client)) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{id},
		ClientAuth:             tls.RequireAnyClientCert, // self-signed: VerifyConnection decides
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			fp, cn, err := leafFingerprint(cs.PeerCertificates)
			if err != nil {
				return err
			}
			cl, ok, err := clients.lookup(fp)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("client %.64q (%s) is not allowed: on this machine run `sudo qtd remote allow %s --name NAME`", cn, fp, fp)
			}
			if onClient != nil {
				onClient(cl)
			}
			return nil
		},
		NextProtos: []string{"h2"},
	}
}

// ClientFromState is the fingerprint of the client on a server-side TLS connection.
func ClientFromState(st tls.ConnectionState) string {
	if len(st.PeerCertificates) == 0 {
		return ""
	}
	return Fingerprint(st.PeerCertificates[0])
}

// --- client side ----------------------------------------------------------------------------

// ErrServerMismatch means the server's key is not the pinned one.
var ErrServerMismatch = errors.New("server certificate does not match the pinned fingerprint")

// ClientConfig is qt's TLS config for one remote: this client's identity, and the server
// accepted only with the pinned key.
func ClientConfig(id tls.Certificate, serverFP string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{id},
		InsecureSkipVerify: true, //nolint:gosec // G402: no CA; VerifyConnection checks the pinned key instead (every handshake)
		VerifyConnection: func(cs tls.ConnectionState) error {
			fp, _, err := leafFingerprint(cs.PeerCertificates)
			if err != nil {
				return err
			}
			if fp != serverFP {
				return fmt.Errorf("%w: got %s, pinned %s", ErrServerMismatch, fp, serverFP)
			}
			return nil
		},
		NextProtos: []string{"h2"},
	}
}

// Probe connects to addr and returns the server's fingerprint without trusting it (for the
// user to compare with `qtd remote fingerprint` on the server). The server may then refuse
// this client; that is expected before it is allowed.
func Probe(addr string, id tls.Certificate, timeout time.Duration) (string, error) {
	var got string
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{id},
		InsecureSkipVerify: true, //nolint:gosec // G402: only reads the server's key, sends nothing
		VerifyConnection: func(cs tls.ConnectionState) error {
			fp, _, err := leafFingerprint(cs.PeerCertificates)
			got = fp
			return err
		},
		NextProtos: []string{"h2"},
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, cfg)
	if conn != nil {
		_ = conn.Close()
	}
	if got != "" {
		return got, nil
	}
	if err != nil {
		return "", fmt.Errorf("connect to %s: %w", addr, err)
	}
	return "", fmt.Errorf("connect to %s: no certificate", addr)
}

// IdentityName is a name for this identity that ValidName accepts (from its certificate's
// common name, e.g. alice@laptop), for `qtd remote allow --name`.
func IdentityName(c tls.Certificate) string {
	cn := "client"
	if len(c.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && leaf.Subject.CommonName != "" {
			cn = leaf.Subject.CommonName
		}
	}
	b := []byte(cn)
	for i, ch := range b {
		ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '@' || ch == '-'
		if !ok {
			b[i] = '-'
		}
	}
	name := strings.TrimLeft(string(b), "._@-")
	if len(name) > 63 {
		name = name[:63]
	}
	if ValidName(name) != nil {
		return "client"
	}
	return name
}

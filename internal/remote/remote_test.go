package remote

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// server runs a TLS echo server on loopback with ServerConfig and returns its address.
func server(t *testing.T, id tls.Certificate, clients *Clients) (string, *[]string) {
	t.Helper()
	var admitted []string
	lis, err := tls.Listen("tcp", "127.0.0.1:0", ServerConfig(id, clients, func(c Client) { admitted = append(admitted, c.Name) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if err := c.(*tls.Conn).Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return lis.Addr().String(), &admitted
}

// roundTrip connects with cfg and echoes a line; the error is what a client would see.
func roundTrip(addr string, cfg *tls.Config) error {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return err
	}
	buf := make([]byte, 5)
	_, err = io.ReadFull(c, buf) // TLS 1.3: a refused client certificate shows up on the first read
	return err
}

func TestIdentity(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreate(dir, "me@pc")
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(dir, "ignored: already exists")
	if err != nil {
		t.Fatal(err)
	}
	fa, _ := IdentityFingerprint(a)
	fb, _ := IdentityFingerprint(b)
	if fa != fb || !fingerprintRe.MatchString(fa) {
		t.Errorf("reloaded identity changed: %s %s", fa, fb)
	}
	if fi, err := os.Stat(filepath.Join(dir, "key.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode: %v %v", fi.Mode(), err)
	}
	other, _ := LoadOrCreate(t.TempDir(), "x")
	if fo, _ := IdentityFingerprint(other); fo == fa {
		t.Error("two identities share a fingerprint")
	}
}

func TestParseFingerprint(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	for in, want := range map[string]string{
		"sha256:" + hex:                          "sha256:" + hex,
		strings.ToUpper("SHA256:" + hex):         "sha256:" + hex,
		hex:                                      "sha256:" + hex,
		"AB:" + strings.Repeat("ab:", 30) + "ab": "sha256:" + hex,
		"sha256:" + hex[:62]:                     "",
		"md5:" + hex:                             "",
	} {
		got, err := ParseFingerprint(in)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("ParseFingerprint(%q) = %q, %v", in, got, err)
		}
	}
}

func TestMutualPinning(t *testing.T) {
	srvID, _ := LoadOrCreate(t.TempDir(), "qtd")
	srvFP, _ := IdentityFingerprint(srvID)
	cliID, _ := LoadOrCreate(t.TempDir(), "alice@laptop")
	cliFP, _ := IdentityFingerprint(cliID)
	clients := OpenClients(filepath.Join(t.TempDir(), "clients.json"))
	addr, admitted := server(t, srvID, clients)

	// Probe reads the server's key even though this client is not allowed yet.
	if got, err := Probe(addr, cliID, 5*time.Second); err != nil || got != srvFP {
		t.Fatalf("probe = %s, %v; want %s", got, err, srvFP)
	}
	if err := roundTrip(addr, ClientConfig(cliID, srvFP)); err == nil {
		t.Fatal("a client that is not allowed got through")
	}

	if err := clients.Allow("alice", cliFP); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(addr, ClientConfig(cliID, srvFP)); err != nil {
		t.Fatalf("allowed client: %v", err)
	}
	if len(*admitted) != 1 || (*admitted)[0] != "alice" {
		t.Errorf("admitted: %v", *admitted)
	}

	// A server with another key (a man in the middle) is refused by the client.
	impostor, _ := LoadOrCreate(t.TempDir(), "qtd")
	addr2, _ := server(t, impostor, clients)
	if err := roundTrip(addr2, ClientConfig(cliID, srvFP)); !errors.Is(err, ErrServerMismatch) {
		t.Errorf("impostor server: %v", err)
	}
	// A client with no certificate is refused.
	if err := roundTrip(addr, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}); err == nil {
		t.Error("a client without a certificate got through")
	}
	// TLS 1.2 is refused.
	if err := roundTrip(addr, &tls.Config{MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cliID}, InsecureSkipVerify: true}); err == nil {
		t.Error("TLS 1.2 accepted")
	}

	// Revoking takes effect for the next connection (the file is re-read when it changes).
	time.Sleep(10 * time.Millisecond) // a distinct mtime
	if ok, err := clients.Revoke("alice"); !ok || err != nil {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if err := roundTrip(addr, ClientConfig(cliID, srvFP)); err == nil {
		t.Error("revoked client got through")
	}
}

func TestClientsFile(t *testing.T) {
	c := OpenClients(filepath.Join(t.TempDir(), "sub", "clients.json"))
	fp1, fp2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	if err := c.Allow("a", fp1); err != nil {
		t.Fatal(err)
	}
	if err := c.Allow("b", fp2); err != nil {
		t.Fatal(err)
	}
	if err := c.Allow("a2", fp1); err != nil { // same key, new name: replaces
		t.Fatal(err)
	}
	list, _ := c.List()
	if len(list) != 2 || list[0].Name != "a2" || list[1].Name != "b" {
		t.Errorf("list: %+v", list)
	}
	for _, bad := range [][2]string{{"", fp1}, {"x y", fp1}, {"ok", "nope"}} {
		if err := c.Allow(bad[0], bad[1]); err == nil {
			t.Errorf("allowed %q %q", bad[0], bad[1])
		}
	}
	if ok, _ := c.Revoke(fp2); !ok {
		t.Error("revoke by fingerprint")
	}
	if ok, _ := c.Revoke("nobody"); ok {
		t.Error("revoked nobody")
	}
}

func TestConfig(t *testing.T) {
	c := Config{Dir: t.TempDir()}
	fp := "sha256:" + strings.Repeat("c", 64)
	if err := c.Add(Remote{Name: "home-pc", Addr: "10.0.0.5:7443", Fingerprint: strings.ToUpper(fp)}); err != nil {
		t.Fatal(err)
	}
	r, err := c.Get("home-pc")
	if err != nil || r.Fingerprint != fp {
		t.Errorf("get: %+v %v", r, err)
	}
	for _, bad := range []Remote{{Name: "local", Addr: "a:1", Fingerprint: fp}, {Name: "x", Addr: "nohostport", Fingerprint: fp}, {Name: "x", Addr: "a:1", Fingerprint: "bad"}} {
		if err := c.Add(bad); err == nil {
			t.Errorf("added %+v", bad)
		}
	}
	if _, err := c.Get("nope"); err == nil {
		t.Error("got a missing remote")
	}
	if ok, _ := c.Remove("home-pc"); !ok {
		t.Error("remove")
	}
	if NormalizeAddr("pc") != "pc:7443" || NormalizeAddr("pc:1") != "pc:1" || NormalizeAddr("[::1]") != "[::1]:7443" {
		t.Error("NormalizeAddr")
	}
}

// A revoked client can't come back by resuming an earlier TLS session.
func TestRevokedClientCannotResume(t *testing.T) {
	srvID, _ := LoadOrCreate(t.TempDir(), "qtd")
	srvFP, _ := IdentityFingerprint(srvID)
	cliID, _ := LoadOrCreate(t.TempDir(), "bob")
	cliFP, _ := IdentityFingerprint(cliID)
	clients := OpenClients(filepath.Join(t.TempDir(), "clients.json"))
	addr, _ := server(t, srvID, clients)
	if err := clients.Allow("bob", cliFP); err != nil {
		t.Fatal(err)
	}
	cfg := ClientConfig(cliID, srvFP)
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4) // would resume if the server allowed it
	for range 2 {
		if err := roundTrip(addr, cfg); err != nil {
			t.Fatalf("allowed: %v", err)
		}
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := clients.Revoke("bob"); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(addr, cfg); err == nil {
		t.Error("revoked client got back in with its session cache")
	}
}

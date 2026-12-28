package fileserver

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ripnet/clabgen/internal/leasebook"
)

func testServer() *server {
	return &server{failed: map[string]uint32{}, counters: map[string]uint64{}, hashes: map[string]hashEntry{}}
}

func testClient() client {
	return client{proto: "http", addr: netip.MustParseAddr("192.0.2.100"), local: netip.MustParseAddrPort("192.0.2.1:80"),
		lease: leasebook.Client{ClientID: "SRSIM", MAC: "1c:ff:01:00:00:00", VendorClass: "NOKIA:7750 SR-1"}, leased: true}
}

// Placeholders are filled in; a config's own braces and unknown names
// stay as they are.
func TestRender(t *testing.T) {
	s := testServer()
	cfg := &Config{HTTPPort: 80, FTPPort: 21, Vars: map[string]string{"site": "lab"},
		Clients: []Client{{ClientID: "SRSIM", Vars: map[string]string{"site": "east", "system_ip": "192.0.2.11"}}},
		Files:   []File{{Path: "/c/{client_id}.cfg", Content: "x"}}}
	c := testClient()
	in := "configure {\n    system {\n        name \"{client_id}-{site}\"\n    }\n}\n{unknown} {system_ip} {server}:{http_port} {mac} {sha256:/c/{client_id}.cfg} {size:/missing}"
	want := "configure {\n    system {\n        name \"SRSIM-east\"\n    }\n}\n{unknown} 192.0.2.11 192.0.2.1:80 1c:ff:01:00:00:00 " +
		"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 {size:/missing}"
	if got := s.render(cfg, c, cfg.vars(c), in, 0); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// IPv6: {server} is bracketed for URLs.
	c.local = netip.MustParseAddrPort("[2001:db8::1]:80")
	if got := s.render(cfg, c, cfg.vars(c), "http://{server}/x", 0); got != "http://[2001:db8::1]/x" {
		t.Fatal(got)
	}
	// Without a lease: the address stands in for the ID.
	c.leased = false
	if got := s.render(cfg, c, cfg.vars(c), "{client_id}", 0); got != "192.0.2.100" {
		t.Fatal(got)
	}
}

// Nothing outside dir is served.
func TestDirPaths(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(filepath.Dir(dir), "secret"), []byte("s"), 0o644)
	s := testServer()
	cfg := &Config{Dir: dir}
	for _, p := range []string{"/a.txt", "a.txt", "./a.txt", "/x/../a.txt"} {
		if it, err := s.resolve(cfg, testClient(), p, 0); err != nil || it.size != 1 {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/../secret", "../secret", "/", "/missing"} {
		if _, err := s.resolve(cfg, testClient(), p, 0); err == nil {
			t.Errorf("%s served", p)
		}
	}
}

// A client ID from a lease can't take a source or path out of its folder.
func TestLeaseValuesInPaths(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "ztp")
	os.Mkdir(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "SRSIM.cfg"), []byte("ok"), 0o644)
	os.WriteFile(filepath.Join(root, "secret.cfg"), []byte("s"), 0o644)
	s := testServer()
	cfg := &Config{Files: []File{{Path: "/configs/{client_id}.cfg", Source: dir + "/{client_id}.cfg"}}}
	if it, err := s.resolve(cfg, testClient(), "/configs/SRSIM.cfg", 0); err != nil || it.size != 2 {
		t.Fatalf("own config: %v", err)
	}
	c := testClient()
	c.lease.ClientID = "../secret"
	for _, p := range []string{"/secret.cfg", "/configs/../secret.cfg", "/configs/secret.cfg"} {
		if _, err := s.resolve(cfg, c, p, 0); err == nil {
			t.Errorf("%s served to client ID %q", p, c.lease.ClientID)
		}
	}
}

// dir / serves its files (the root's prefix isn't //).
func TestDirRoot(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x")
	os.WriteFile(f, []byte("x"), 0o644)
	if p, ok := inDir("/", f); !ok || p != f {
		t.Fatal(p, ok)
	}
}

// fail_first counts per client and path; clear starts over.
func TestFailFirst(t *testing.T) {
	s := testServer()
	it := &item{path: "/p", faults: Faults{FailFirst: 2, Fail: "error"}}
	c := testClient()
	for i, want := range []string{"error", "error", "", ""} {
		if got := s.failure(c, it); got != want {
			t.Fatalf("request %d: %q", i, got)
		}
	}
	other := c
	other.lease.ClientID = "OTHER"
	if s.failure(other, it) != "error" {
		t.Fatal("another client shares the count")
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []Config{
		{},
		{HTTP: true, HTTPPort: 80, FTP: true, FTPPort: 80},
		{HTTP: true, HTTPPort: 80, Files: []File{{Path: "/a"}}},
		{HTTP: true, HTTPPort: 80, Files: []File{{Path: "/a", Content: "x"}, {Path: "a", Content: "y"}}},
		{HTTP: true, HTTPPort: 80, Files: []File{{Path: "/a", Content: "x", Source: "/b"}}},
		{HTTP: true, HTTPPort: 80, Files: []File{{Path: "/a", Content: "x", Faults: Faults{Fail: "maybe"}}}},
		{HTTP: true, HTTPPort: 80, Dir: "relative"},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	ok := Config{HTTP: true, HTTPPort: 80, Files: []File{{Path: "/a", Content: "x"}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

// A CA kept in files is made once, then loaded: the same CA after a
// restart. Templates get it as {ca_pem}.
func TestKeptCA(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{HTTPS: true, CACert: filepath.Join(dir, "ca", "ca.pem"), CAKey: filepath.Join(dir, "ca", "ca.key")}
	a, err := newTLS(cfg, "files")
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(cfg.CAKey); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key not saved privately: %v %v", fi, err)
	}
	b, err := newTLS(cfg, "files")
	if err != nil || b.caSHA256() != a.caSHA256() {
		t.Fatalf("not the same CA after a restart: %v", err)
	}
	s := testServer()
	s.tls = b
	v := s.varsFor(cfg, testClient())
	if !strings.HasPrefix(v["ca_pem"], "-----BEGIN CERTIFICATE-----") || v["ca_sha256"] != a.caSHA256() || v["ca_file"] != "/ca.pem" {
		t.Fatalf("vars %v", v)
	}
	// One file without the other is an error, not a new CA.
	os.Remove(cfg.CAKey)
	if _, err := newTLS(cfg, "files"); err == nil {
		t.Fatal("a CA without its key was replaced")
	}
}

// The CA's CRL is signed by it and names the certificate the revoked fault
// gives out, and no other.
func TestCRL(t *testing.T) {
	ts, err := newTLS(&Config{HTTPS: true}, "files")
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(ts.crlDER)
	if err != nil || crl.CheckSignatureFrom(ts.ca) != nil || crl.NextUpdate.Year() != 2099 {
		t.Fatalf("crl %v %v", crl, err)
	}
	revoked := func(fault string) bool {
		c, err := ts.certificate(netip.MustParseAddr("192.0.2.1"), nil, fault)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		if err := leaf.CheckSignatureFrom(ts.ca); err != nil || leaf.PublicKeyAlgorithm != x509.RSA {
			t.Fatalf("%s: not an RSA certificate from the CA: %v", fault, err)
		}
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				return true
			}
		}
		return false
	}
	if revoked("") || !revoked("revoked") {
		t.Fatal("the CRL revokes the wrong certificate")
	}
}

// A provisioning file's files, in order: the trust anchor's cert and crl,
// then the downloads, each with its URLs; anything else isn't one.
func TestParseProvisioning(t *testing.T) {
	prov := `# a comment
set { timeout { minutes 30 } }
import {
    trust-anchor CLABGEN {
        cert "cf3:/ca.pem" {
            format pem
            primary-url "http://192.0.2.1/ca.pem"
        }
        crl "cf3:/ca.crl" { format der; primary-url http://192.0.2.1/ca.crl }
    }
}
download {
    config "cf3:/ztp.cfg" {
        primary-url "https://192.0.2.1/configs/SRSIM.cfg"
        secondary-url "ftp://ztp:ztp@192.0.2.1/./configs/SRSIM.cfg"
        primary-trust-anchor CLABGEN
        verification { hash-algorithm sha256; hash-value "ab{c}d" }
    }
    image "cf3:/both.tim" {
        primary-url "http://198.51.100.9/both.tim"
    }
}
bof { primary-config cf3:/ztp.cfg }
`
	got := parseProvisioning([]byte(prov))
	want := []ztpEntry{
		{"cert", "cf3:/ca.pem", []string{"http://192.0.2.1/ca.pem"}},
		{"crl", "cf3:/ca.crl", []string{"http://192.0.2.1/ca.crl"}},
		{"config", "cf3:/ztp.cfg", []string{"https://192.0.2.1/configs/SRSIM.cfg", "ftp://ztp:ztp@192.0.2.1/./configs/SRSIM.cfg"}},
		{"image", "cf3:/both.tim", []string{"http://198.51.100.9/both.tim"}},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got\n%v\nwant\n%v", got, want)
	}
	for _, not := range []string{"configure { system { name x } }", "hello", `config "cf3:/x" { primary-url "http://a/b" }`} {
		if parseProvisioning([]byte(not)) != nil {
			t.Errorf("%q taken for a provisioning file", not)
		}
	}
	local := map[string]bool{"192.0.2.1": true}
	for u, want := range map[string]string{"ftp://ztp:ztp@192.0.2.1/./configs/SRSIM.cfg": "/configs/SRSIM.cfg", "https://192.0.2.1:8443/x": "/x", "http://198.51.100.9/both.tim": ""} {
		if p, _ := urlPath(u, local); p != want {
			t.Errorf("%s: %q", u, p)
		}
	}
}

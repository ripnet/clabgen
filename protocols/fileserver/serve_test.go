package fileserver

import (
	"net/netip"
	"os"
	"path/filepath"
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

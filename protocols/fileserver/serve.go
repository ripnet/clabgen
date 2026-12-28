package fileserver

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ripnet/clabgen/internal/leasebook"
)

// What the protocols share: finding the file a client asks for, filling
// it in for that client, and sending it with the file's faults.

// cleanPath makes a request path absolute and clean ("./a/../b" → "/b").
func cleanPath(p string) string { return path.Clean("/" + strings.TrimSpace(p)) }

// client is who a request comes from.
type client struct {
	proto  string
	addr   netip.Addr     // the client's address
	local  netip.AddrPort // the server's end
	lease  leasebook.Client
	leased bool
}

// id is how the client is known in logs and fail_first counts: its ID
// from the lease, else its address.
func (c client) id() string {
	if c.leased && c.lease.ClientID != "" {
		return c.lease.ClientID
	}
	return c.addr.String()
}

func (s *server) clientOf(proto string, remote, local netip.AddrPort) client {
	c := client{proto: proto, addr: remote.Addr().Unmap(), local: netip.AddrPortFrom(local.Addr().Unmap(), local.Port())}
	c.lease, c.leased = leasebook.Lookup(s.env.IP(), c.addr)
	return c
}

// vars are the placeholders' values for a client: the built-in ones, then
// the config's variables, then the client's own.
func (cfg *Config) vars(c client) map[string]string {
	host := c.local.Addr().String()
	if c.local.Addr().Is6() {
		host = "[" + host + "]"
	}
	v := map[string]string{
		"client_ip":  c.addr.String(),
		"client_id":  c.id(),
		"server_ip":  c.local.Addr().String(),
		"server":     host,
		"http_port":  strconv.Itoa(int(cfg.HTTPPort)),
		"ftp_port":   strconv.Itoa(int(cfg.FTPPort)),
		"https_port": strconv.Itoa(int(cfg.httpsPort())),
		"tftp_port":  strconv.Itoa(int(cfg.tftpPort())),
	}
	if c.leased {
		v["mac"], v["hostname"], v["vendor_class"], v["user_class"] = c.lease.MAC, c.lease.Hostname, c.lease.VendorClass, c.lease.UserClass
	}
	for k, x := range cfg.Vars {
		v[k] = x
	}
	for _, cl := range cfg.Clients {
		if cl.ClientID == v["client_id"] || cl.ClientID == v["client_ip"] {
			for k, x := range cl.Vars {
				v[k] = x
			}
		}
	}
	return v
}

// A placeholder is {name}, or {sha256:/path}, {md5:/path} or {size:/path}
// of another served file (its path may hold {name}s); anything else in
// braces (a config's own blocks) is left alone, as are unknown names.
var (
	placeholder = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)
	fileFunc    = regexp.MustCompile(`\{(sha256|md5|size):((?:[^\s{}]|\{[a-z][a-z0-9_]*\})+)\}`)
)

// item is a file found for a request.
type item struct {
	path   string // as requested, clean
	data   []byte // the content, when it's in memory
	file   string // else the file to stream
	size   int64
	faults Faults
}

func (it *item) open() (io.ReadCloser, error) {
	if it.file == "" {
		return io.NopCloser(bytes.NewReader(it.data)), nil
	}
	return os.Open(it.file)
}

var errNotFound = errors.New("not found")

// resolve finds what to send for req. depth counts {sha256:…} lookups
// inside templates.
func (s *server) resolve(cfg *Config, c client, req string, depth int) (*item, error) {
	req = cleanPath(req)
	vars := s.varsFor(cfg, c)
	for _, f := range cfg.Files {
		fp, ok := s.renderPath(cfg, c, vars, f.Path, depth)
		if !ok || cleanPath(fp) != req {
			continue
		}
		it := &item{path: req, faults: cfg.Faults}
		if f.Faults.any() {
			it.faults = f.Faults
		}
		switch {
		case f.Content != "":
			it.data = []byte(f.Content)
		case f.Source != "":
			src, ok := s.renderPath(cfg, c, vars, f.Source, depth)
			if !ok {
				return nil, errNotFound
			}
			it.file = src
		default:
			p, ok := inDir(cfg.Dir, req)
			if !ok {
				return nil, errNotFound
			}
			it.file = p
		}
		if f.Template {
			if it.file != "" {
				b, err := os.ReadFile(it.file)
				if err != nil {
					return nil, notFound(err)
				}
				it.data, it.file = b, ""
			}
			it.data = []byte(s.render(cfg, c, vars, string(it.data), depth))
		}
		return it, it.stat()
	}
	if ca := s.caPEM(); ca != nil {
		switch req {
		case cfg.caFile():
			return &item{path: req, data: ca, size: int64(len(ca)), faults: cfg.Faults}, nil
		case cfg.crlFile():
			crl := s.tls.crlDER
			return &item{path: req, data: crl, size: int64(len(crl)), faults: cfg.Faults}, nil
		}
	}
	p, ok := inDir(cfg.Dir, req)
	if !ok {
		return nil, errNotFound
	}
	it := &item{path: req, file: p, faults: cfg.Faults}
	return it, it.stat()
}

// varsFor is cfg.vars with the CA's: {ca_pem} (its certificate, to put in
// a config as a trust anchor), {ca_sha256} and {ca_file}.
func (s *server) varsFor(cfg *Config, c client) map[string]string {
	v := cfg.vars(c)
	if ca := s.caPEM(); ca != nil {
		v["ca_pem"] = strings.TrimRight(string(ca), "\n")
		v["ca_sha256"] = s.tls.caSHA256()
		v["ca_file"] = cfg.caFile()
		v["crl_file"] = cfg.crlFile()
	}
	return v
}

// caPEM is the CA's certificate, nil without one.
func (s *server) caPEM() []byte {
	if s.tls == nil || s.tls.own != nil {
		return nil
	}
	return s.tls.caPEM
}

func notFound(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return errNotFound
	}
	return err
}

// stat sets the size (and checks the file is there and a file).
func (it *item) stat() error {
	if it.file == "" {
		it.size = int64(len(it.data))
		return nil
	}
	fi, err := os.Stat(it.file)
	if err != nil {
		return notFound(err)
	}
	if !fi.Mode().IsRegular() {
		return errNotFound
	}
	it.size = fi.Size()
	return nil
}

// inDir is req's file in dir, never outside it.
func inDir(dir, req string) (string, bool) {
	if dir == "" {
		return "", false
	}
	p := filepath.Join(dir, filepath.FromSlash(cleanPath(req)))
	root := strings.TrimSuffix(filepath.Clean(dir), string(filepath.Separator)) + string(filepath.Separator)
	if p != filepath.Clean(dir) && !strings.HasPrefix(p, root) {
		return "", false
	}
	return p, true
}

// renderPath is render for a path or a file name: false when a value put
// into it could leave its folder (a client ID or host name from a lease is
// the client's to choose).
func (s *server) renderPath(cfg *Config, c client, vars map[string]string, text string, depth int) (string, bool) {
	for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
		if v, ok := vars[m[1]]; ok && (v == "" || strings.ContainsAny(v, "/\\\x00") || strings.Contains(v, "..")) {
			return "", false
		}
	}
	return s.render(cfg, c, vars, text, depth), true
}

// render fills in text's placeholders for c.
func (s *server) render(cfg *Config, c client, vars map[string]string, text string, depth int) string {
	names := func(t string) string {
		return placeholder.ReplaceAllStringFunc(t, func(m string) string {
			if v, ok := vars[m[1:len(m)-1]]; ok {
				return v
			}
			return m
		})
	}
	text = fileFunc.ReplaceAllStringFunc(text, func(m string) string {
		sub := fileFunc.FindStringSubmatch(m)
		if depth >= 3 {
			return m
		}
		it, err := s.resolve(cfg, c, names(sub[2]), depth+1)
		if err != nil {
			return m
		}
		if sub[1] == "size" {
			return strconv.FormatInt(it.size, 10)
		}
		sum, err := s.digest(it, sub[1])
		if err != nil {
			return m
		}
		return sum
	})
	return names(text)
}

// hashEntry caches a file's digests by its size and modification time.
type hashEntry struct {
	size    int64
	mod     time.Time
	sha, md string
}

// digest is the hex sha256 or md5 of an item.
func (s *server) digest(it *item, alg string) (string, error) {
	if it.file == "" {
		if alg == "md5" {
			x := md5.Sum(it.data)
			return hex.EncodeToString(x[:]), nil
		}
		x := sha256.Sum256(it.data)
		return hex.EncodeToString(x[:]), nil
	}
	sha, md, err := s.fileDigests(it.file)
	if alg == "md5" {
		return md, err
	}
	return sha, err
}

func (s *server) fileDigests(name string) (sha, md string, err error) {
	fi, err := os.Stat(name)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	h, ok := s.hashes[name]
	s.mu.Unlock()
	if ok && h.size == fi.Size() && h.mod.Equal(fi.ModTime()) {
		return h.sha, h.md, nil
	}
	f, err := os.Open(name)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	hs, hm := sha256.New(), md5.New()
	if _, err := io.Copy(io.MultiWriter(hs, hm), f); err != nil {
		return "", "", err
	}
	h = hashEntry{size: fi.Size(), mod: fi.ModTime(), sha: hexSum(hs), md: hexSum(hm)}
	s.mu.Lock()
	s.hashes[name] = h
	s.mu.Unlock()
	return h.sha, h.md, nil
}

func hexSum(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

// failure says whether this request fails, and how: "" serves it.
func (s *server) failure(c client, it *item) string {
	f := it.faults
	if f.FailFirst > 0 {
		key := c.id() + "|" + it.path
		s.mu.Lock()
		s.failed[key]++
		n := s.failed[key]
		s.mu.Unlock()
		if n > f.FailFirst {
			return ""
		}
		if f.Fail == "" {
			return "not-found"
		}
		return f.Fail
	}
	return f.Fail
}

// wait sleeps for the item's delay; false when the server stops.
func (s *server) wait(f Faults) bool {
	if f.DelayMS == 0 {
		return true
	}
	t := time.NewTimer(time.Duration(f.DelayMS) * time.Millisecond)
	defer t.Stop()
	select {
	case <-s.stop:
		return false
	case <-t.C:
		return true
	}
}

// send writes the item to w with its faults: rate, truncation, a changed
// byte. It returns the bytes written.
func (s *server) send(w io.Writer, it *item) (int64, error) {
	r, err := it.open()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	f := it.faults
	var src io.Reader = r
	if f.Corrupt && it.size > 0 {
		src = &corrupter{r: src, at: it.size / 2}
	}
	if f.Truncate > 0 {
		src = io.LimitReader(src, f.Truncate)
	}
	if f.RateKbps == 0 {
		return io.Copy(w, src)
	}
	// Paced: chunks of a tenth of a second's worth.
	rate := float64(f.RateKbps) * 1000 / 8 // bytes per second
	chunk := max(512, int(rate/10))
	buf := make([]byte, min(chunk, 64*1024))
	start := time.Now()
	var n int64
	for {
		k, rerr := src.Read(buf)
		if k > 0 {
			m, werr := w.Write(buf[:k])
			n += int64(m)
			if werr != nil {
				return n, werr
			}
			due := start.Add(time.Duration(float64(n) / rate * float64(time.Second)))
			if d := time.Until(due); d > 0 {
				select {
				case <-s.stop:
					return n, errors.New("server stopped")
				case <-time.After(d):
				}
			}
		}
		if rerr == io.EOF {
			return n, nil
		}
		if rerr != nil {
			return n, rerr
		}
	}
}

// corrupter flips the bits of the byte at offset at.
type corrupter struct {
	r   io.Reader
	at  int64
	off int64
}

func (c *corrupter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.at >= c.off && c.at < c.off+int64(n) {
		p[c.at-c.off] ^= 0xff
	}
	c.off += int64(n)
	return n, err
}

// faultNote names the faults that changed a transfer, for the log.
func faultNote(f Faults, fail string) string {
	var p []string
	if fail != "" {
		p = append(p, fail)
	}
	if f.DelayMS > 0 {
		p = append(p, fmt.Sprintf("delay %d ms", f.DelayMS))
	}
	if fail == "" {
		if f.RateKbps > 0 {
			p = append(p, fmt.Sprintf("%d kbit/s", f.RateKbps))
		}
		if f.Truncate > 0 {
			p = append(p, fmt.Sprintf("truncated at %d", f.Truncate))
		}
		if f.Corrupt {
			p = append(p, "corrupt")
		}
	}
	return strings.Join(p, ", ")
}

// maxListed caps how many of dir's files the status lists.
const maxListed = 500

// files lists what is served, for the status: the configured files (a
// template or a per-client path as written), then dir's files.
func (s *server) files(cfg Config) []FileStatus {
	var out []FileStatus
	listed := map[string]bool{}
	for _, f := range cfg.Files {
		fs := FileStatus{Path: f.Path, Template: f.Template, Faults: faultText(f.Faults)}
		perClient := placeholder.MatchString(f.Path) || placeholder.MatchString(f.Source)
		switch {
		case f.Content != "":
			fs.Source = "inline"
			fs.Size = int64(len(f.Content))
		case f.Source != "":
			fs.Source = f.Source
		default:
			fs.Source = "dir"
		}
		if !perClient {
			listed[cleanPath(f.Path)] = true
		}
		switch {
		case f.Template || perClient:
			// Its content is the client's.
			fs.Sized = f.Content != "" && !f.Template
		case f.Content != "":
			fs.Sized = true
			fs.SHA256, _ = s.digest(&item{data: []byte(f.Content)}, "sha256")
			fs.MD5, _ = s.digest(&item{data: []byte(f.Content)}, "md5")
		default:
			name := f.Source
			if name == "" {
				name, _ = inDir(cfg.Dir, f.Path)
			}
			if fi, err := os.Stat(name); err != nil {
				fs.Error = "not found"
			} else {
				fs.Size, fs.Sized = fi.Size(), true
				fs.SHA256, fs.MD5, _ = s.fileDigests(name)
			}
		}
		out = append(out, fs)
	}
	if ca := s.caPEM(); ca != nil {
		for _, g := range []struct {
			path, source string
			data         []byte
		}{{cfg.caFile(), "generated CA", ca}, {cfg.crlFile(), "generated CRL", s.tls.crlDER}} {
			if listed[g.path] {
				continue
			}
			fs := FileStatus{Path: g.path, Source: g.source, Size: int64(len(g.data)), Sized: true}
			fs.SHA256, _ = s.digest(&item{data: g.data}, "sha256")
			fs.MD5, _ = s.digest(&item{data: g.data}, "md5")
			out = append(out, fs)
		}
	}
	if cfg.Dir == "" {
		return out
	}
	var dirFiles []FileStatus
	filepath.WalkDir(cfg.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || len(dirFiles) >= maxListed {
			return nil
		}
		if d.IsDir() {
			if p != cfg.Dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(cfg.Dir, p)
		web := "/" + filepath.ToSlash(rel)
		if listed[web] {
			return nil
		}
		fs := FileStatus{Path: web, Source: "dir", Faults: faultText(cfg.Faults)}
		if fi, err := d.Info(); err == nil {
			fs.Size = fi.Size()
		}
		fs.SHA256, fs.MD5, _ = s.fileDigests(p)
		dirFiles = append(dirFiles, fs)
		return nil
	})
	sort.Slice(dirFiles, func(i, j int) bool { return dirFiles[i].Path < dirFiles[j].Path })
	return append(out, dirFiles...)
}

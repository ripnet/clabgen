package fileserver

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ripnet/clabgen/internal/leasebook"
)

// Zero touch provisioning, as the server sees it: per router, its lease,
// the provisioning file it fetched, then each file that file names (read
// from the provisioning file as served to it), until it has them all. A
// router fetching its provisioning file again starts a new attempt. What
// happens inside the router (a config it won't load) isn't seen, only
// that it does or doesn't come back.

// ztpEntry is a file a provisioning file names: in its download block
// (config, image, file) or as a trust anchor's cert or crl.
type ztpEntry struct {
	kind, dest string
	urls       []string
}

var ztpURLKey = map[string]bool{"primary-url": true, "secondary-url": true, "tertiary-url": true}
var ztpFileKind = map[string]bool{"config": true, "image": true, "file": true, "cert": true, "crl": true}

// parseProvisioning reads the files an SR OS provisioning file names; nil
// when it isn't one (no download or import block).
func parseProvisioning(b []byte) []ztpEntry {
	if len(b) > 1<<20 {
		return nil
	}
	var (
		stack   [][]string // the headers of the blocks we're in
		stmt    []string
		entries []ztpEntry
		isProv  bool
		at      = map[string]int{} // kind|dest → index in entries
	)
	end := func() {
		if len(stmt) >= 2 && ztpURLKey[stmt[0]] {
			for i := len(stack) - 1; i >= 0; i-- {
				h := stack[i]
				if len(h) >= 2 && ztpFileKind[h[0]] {
					key := h[0] + "|" + h[1]
					n, ok := at[key]
					if !ok {
						n = len(entries)
						at[key] = n
						entries = append(entries, ztpEntry{kind: h[0], dest: h[1]})
					}
					entries[n].urls = append(entries[n].urls, stmt[1])
					break
				}
			}
		}
		stmt = nil
	}
	s := string(b)
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n' || c == ';':
			end()
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '{':
			if len(stack) == 0 && len(stmt) > 0 && (stmt[0] == "download" || stmt[0] == "import") {
				isProv = true
			}
			stack = append(stack, stmt)
			stmt = nil
			i++
		case c == '}':
			end()
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			i++
		case c == '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				return nil
			}
			stmt = append(stmt, s[i+1:i+1+j])
			i += j + 2
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\r\n;{}\"", rune(s[j])) {
				j++
			}
			stmt = append(stmt, s[i:j])
			i = j
		}
	}
	end()
	if !isProv {
		return nil
	}
	return entries
}

// ztpStep is one step's progress in an attempt.
type ztpStep struct {
	entry    ztpEntry
	paths    []string // its URLs' paths on this server (none: fetched elsewhere)
	state    string   // waiting, ok, failed, elsewhere
	result   string
	protocol string
	path     string
	at       time.Time
}

// ztpProgress is one router's provisioning.
type ztpProgress struct {
	id, addr       string
	attempt        int
	prov           string // the provisioning file's path
	provProto      string
	started        time.Time // provisioning file fetched
	leased         time.Time // the lease it started from, if it has one
	done           time.Time
	failed         string
	last           time.Time
	steps          []*ztpStep
	previous       string // how the last attempt ended
	completedTotal int
}

// ztpTrack follows a transfer into its client's progress. Caller holds mu.
func (s *server) ztpTrack(t Transfer) []ztpEvent {
	id := t.ClientID
	if id == "" {
		id = t.Client
	}
	p := s.ztp[id]
	if t.prov != nil {
		if p == nil {
			p = &ztpProgress{id: id}
			s.ztp[id] = p
		}
		if p.attempt > 0 {
			p.previous = p.outcome()
		}
		p.attempt++
		p.addr, p.prov, p.provProto, p.started, p.done, p.failed = t.Client, t.Path, t.Protocol, t.Time, time.Time{}, ""
		p.leased = time.Time{}
		if a, err := netip.ParseAddr(t.Client); err == nil {
			if l, ok := leasebook.Lookup(s.env.IP(), a); ok && !l.Bound.IsZero() && !l.Bound.After(t.Time) {
				p.leased = l.Bound
			}
		}
		p.steps = nil
		local := s.localHosts()
		for _, e := range t.prov {
			st := &ztpStep{entry: e, state: "waiting"}
			for _, u := range e.urls {
				if path, ok := urlPath(u, local); ok {
					st.paths = append(st.paths, path)
				}
			}
			if len(st.paths) == 0 {
				st.state = "elsewhere"
			}
			p.steps = append(p.steps, st)
		}
		p.last = t.Time
		return p.check(t.Time)
	}
	if p == nil || p.started.IsZero() || !p.done.IsZero() {
		return nil
	}
	p.last = t.Time
	if t.Path == "" && strings.HasPrefix(t.Result, "tls") {
		// A handshake the client gave up on: the next HTTPS file it was to fetch.
		for _, st := range p.steps {
			if st.state == "waiting" && st.https() {
				st.state, st.result, st.protocol, st.at = "failed", t.Result, t.Protocol, t.Time
				return p.fail(st, t.Time)
			}
		}
		return nil
	}
	if t.Method == "HEAD" {
		return nil
	}
	for _, st := range p.steps {
		if st.state == "ok" || !st.matches(t.Path) {
			continue
		}
		st.protocol, st.path, st.at = t.Protocol, t.Path, t.Time
		if t.Result == "ok" {
			st.state, st.result = "ok", ""
			return p.check(t.Time)
		}
		st.state, st.result = "failed", t.Result
		return p.fail(st, t.Time)
	}
	return nil
}

func (st *ztpStep) matches(path string) bool {
	for _, p := range st.paths {
		if p == path {
			return true
		}
	}
	return false
}

func (st *ztpStep) https() bool {
	for _, u := range st.entry.urls {
		if strings.HasPrefix(strings.ToLower(u), "https:") {
			return true
		}
	}
	return false
}

type ztpEvent struct {
	kind, msg string
	data      map[string]any
}

func (p *ztpProgress) fail(st *ztpStep, now time.Time) []ztpEvent {
	if p.failed != "" {
		return nil
	}
	p.failed = fmt.Sprintf("%s %s: %s", st.entry.kind, st.entry.dest, st.result)
	return []ztpEvent{{"ztp-failed", fmt.Sprintf("%s: attempt %d failed at %s", p.id, p.attempt, p.failed),
		map[string]any{"client_id": p.id, "client": p.addr, "attempt": p.attempt, "step": st.entry.dest, "result": st.result}}}
}

// check marks the attempt done once every file it can see is fetched.
func (p *ztpProgress) check(now time.Time) []ztpEvent {
	for _, st := range p.steps {
		if st.state == "waiting" || st.state == "failed" {
			return nil
		}
	}
	p.done, p.failed = now, ""
	p.completedTotal++
	from := p.started
	if !p.leased.IsZero() {
		from = p.leased
	}
	took := now.Sub(from)
	return []ztpEvent{{"ztp-complete", fmt.Sprintf("%s: provisioned in %.1f s (attempt %d): it reboots into its config next", p.id, took.Seconds(), p.attempt),
		map[string]any{"client_id": p.id, "client": p.addr, "attempt": p.attempt, "seconds": took.Seconds()}}}
}

func (p *ztpProgress) outcome() string {
	switch {
	case !p.done.IsZero():
		return "done"
	case p.failed != "":
		return "failed at " + p.failed
	}
	return "stopped before it finished"
}

// localHosts are the hosts in URLs that mean this server: its addresses.
func (s *server) localHosts() map[string]bool {
	m := map[string]bool{}
	for _, a := range s.env.IP().Addresses() {
		m[a.Addr().String()] = true
	}
	return m
}

var sftpLike = regexp.MustCompile(`^(?i)(https?|ftp|tftp)$`)

// urlPath is a URL's path on this server, if it's one of ours.
func urlPath(raw string, local map[string]bool) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !sftpLike.MatchString(u.Scheme) {
		return "", false
	}
	h := u.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		h = a.Unmap().String()
	}
	if !local[h] {
		return "", false
	}
	return cleanPath(u.Path), true
}

// ZTPStep is one step of a router's provisioning.
type ZTPStep struct {
	Step     string     `json:"step"`           // lease, provisioning, or what the file is (config, image, file, cert, crl)
	Dest     string     `json:"dest,omitempty"` // where the router keeps it, e.g. cf3:/ztp.cfg
	Path     string     `json:"path,omitempty"` // what it fetched, or is to fetch
	State    string     `json:"state"`          // waiting, ok, failed, elsewhere (from another server: not seen here)
	Result   string     `json:"result,omitempty"`
	Protocol string     `json:"protocol,omitempty"`
	Time     *time.Time `json:"time,omitempty"`
}

// ZTPClient is one router's provisioning, as the server sees it.
type ZTPClient struct {
	ClientID    string     `json:"client_id"`
	Client      string     `json:"client,omitempty"`
	VendorClass string     `json:"vendor_class,omitempty"`
	UserClass   string     `json:"user_class,omitempty"`
	State       string     `json:"state"` // leased, provisioning, failed, done
	Attempt     int        `json:"attempt"`
	Previous    string     `json:"previous,omitempty"` // how the last attempt ended
	Completed   int        `json:"completed,omitempty"`
	Started     *time.Time `json:"started,omitempty"` // the lease (or the provisioning file)
	Done        *time.Time `json:"done,omitempty"`
	DurationS   float64    `json:"duration_s,omitempty"` // lease (or provisioning file) to done
	Last        *time.Time `json:"last,omitempty"`       // the last thing it did
	LeaseState  string     `json:"lease_state,omitempty"`
	Note        string     `json:"note,omitempty"`
	Steps       []ZTPStep  `json:"steps"`
}

func isZTPClass(user string) bool { return strings.HasSuffix(strings.ToUpper(user), ";ZTP") }

// ztpStatus joins the leases of routers in ZTP with their progress.
func (s *server) ztpStatus() []ZTPClient {
	leases := map[string]leasebook.Client{}
	for _, l := range leasebook.List(s.env.IP()) {
		if old, ok := leases[l.ClientID]; !ok || l.Bound.After(old.Bound) {
			leases[l.ClientID] = l
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := map[string]bool{}
	for id := range s.ztp {
		ids[id] = true
	}
	for id, l := range leases {
		if isZTPClass(l.UserClass) {
			ids[id] = true
		}
	}
	var out []ZTPClient
	for id := range ids {
		p, l := s.ztp[id], leases[id]
		_, leased := leases[id]
		c := ZTPClient{ClientID: id, VendorClass: l.VendorClass, UserClass: l.UserClass, LeaseState: l.State}
		if leased {
			c.Client = l.Address.String()
		}
		lease := ZTPStep{Step: "lease", State: "waiting"}
		if leased && !l.Bound.IsZero() {
			lease.State, lease.Time, lease.Path = "ok", tp(l.Bound), l.Address.String()
		}
		prov := ZTPStep{Step: "provisioning", State: "waiting"}
		if l.BootFile != "" {
			if u, err := url.Parse(l.BootFile); err == nil {
				prov.Path = cleanPath(u.Path)
			}
		}
		// A lease newer than the attempt: the router started over, and
		// hasn't fetched its provisioning file again yet.
		fresh := p == nil || leased && !l.Bound.IsZero() && l.Bound.After(p.started)
		if fresh {
			c.State, c.Started, c.Last = "leased", tp(l.Bound), tp(l.Bound)
			if p != nil {
				c.Attempt, c.Previous, c.Completed = p.attempt+1, p.outcome(), p.completedTotal
				if c.Client == "" {
					c.Client = p.addr
				}
			} else {
				c.Attempt = 1
			}
			c.Note = "waiting for it to fetch its provisioning file (SR OS waits for the time first when it fetches over HTTPS)"
			c.Steps = []ZTPStep{lease, prov}
			out = append(out, c)
			continue
		}
		c.Attempt, c.Previous, c.Completed, c.Last = p.attempt, p.previous, p.completedTotal, tp(p.last)
		if c.Client == "" {
			c.Client = p.addr
		}
		started := p.started
		if leased && !l.Bound.IsZero() && !l.Bound.After(p.started) {
			started = l.Bound
		}
		c.Started = tp(started)
		prov.State, prov.Path, prov.Protocol, prov.Time = "ok", p.prov, p.provProto, tp(p.started)
		c.Steps = []ZTPStep{lease, prov}
		for _, st := range p.steps {
			step := ZTPStep{Step: st.entry.kind, Dest: st.entry.dest, State: st.state, Result: st.result, Protocol: st.protocol, Time: tp(st.at), Path: st.path}
			if step.Path == "" && len(st.paths) > 0 {
				step.Path = st.paths[0]
			}
			if st.state == "elsewhere" && len(st.entry.urls) > 0 {
				step.Path = st.entry.urls[0]
			}
			c.Steps = append(c.Steps, step)
		}
		switch {
		case !p.done.IsZero():
			c.State, c.Done = "done", tp(p.done)
			c.DurationS = p.done.Sub(started).Seconds()
			c.Note = "has every file: it reboots into its config"
			if l.State == "released" {
				c.Note = "has every file, and released its lease: rebooting into its config"
			}
		case p.failed != "":
			c.State = "failed"
			c.Note = "failed at " + p.failed + ": SR OS starts ZTP over a minute or so later"
		default:
			c.State = "provisioning"
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ClientID < out[j].ClientID })
	return out
}

// tp is t, or nil when it's zero (for JSON).
func tp(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// provisioningOf is the files a served item names, when it's a
// provisioning file.
func provisioningOf(it *item) []ztpEntry {
	if it.data != nil {
		return parseProvisioning(it.data)
	}
	if it.size > 0 && it.size < 1<<20 {
		if b, err := os.ReadFile(it.file); err == nil {
			return parseProvisioning(b)
		}
	}
	return nil
}

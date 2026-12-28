// Package fileserver serves files from a device over HTTP, HTTPS, FTP and
// TFTP: what a
// router fetches in zero touch provisioning (a provisioning file, its
// config, images) or any other transfer a lab needs. Files are written in
// the scenario or read from a folder in the container; placeholders fill
// them in per client (its serial number from the DHCP lease, variables per
// client). Faults (delay, slow transfers, errors, the first requests
// failing, truncated or corrupted files) test what the client does about
// them.
package fileserver

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ripnet/clabgen/internal/pkt"
	"github.com/ripnet/clabgen/internal/protocol"
)

const TypeName = "file-server"

func init() { protocol.Register(serverType{}) }

// Faults change how a file is served.
type Faults struct {
	DelayMS   uint32 `json:"delay_ms,omitempty" jsonschema:"maximum=600000,description=Wait this long before answering a request for it" jsonschema_extras:"x-group=Faults"`
	RateKbps  uint32 `json:"rate_kbps,omitempty" jsonschema:"description=Send it at most this fast (kbit/s; 0: as fast as possible): a slow server" jsonschema_extras:"x-group=Faults"`
	Fail      string `json:"fail,omitempty" jsonschema:"enum=,enum=not-found,enum=error,enum=unavailable,enum=drop" jsonschema_description:"Refuse every request for it: not-found (HTTP 404, FTP 550), error (HTTP 500, FTP 451), unavailable (HTTP 503, FTP 421), drop (close the connection without an answer)" jsonschema_extras:"x-group=Faults"`
	FailFirst uint32 `json:"fail_first,omitempty" jsonschema_description:"Refuse only each client's first N requests for it (as fail says; default not-found), then serve it: a client should move on to its next URL or retry" jsonschema_extras:"x-group=Faults"`
	Truncate  int64  `json:"truncate_at,omitempty" jsonschema:"minimum=0,description=Stop sending after this many bytes and close (the client was promised the whole file)" jsonschema_extras:"x-group=Faults"`
	Corrupt   bool   `json:"corrupt,omitempty" jsonschema_description:"Change one byte in the middle: the size is right, the checksum isn't" jsonschema_extras:"x-group=Faults"`
}

func (f *Faults) validate(where string) error {
	switch f.Fail {
	case "", "not-found", "error", "unavailable", "drop":
	default:
		return fmt.Errorf("%s: fail must be not-found, error, unavailable or drop", where)
	}
	if f.Truncate < 0 {
		return fmt.Errorf("%s: truncate_at must be 0 or more", where)
	}
	return nil
}

func (f Faults) any() bool { return f != Faults{} }

// File is a file the server serves.
type File struct {
	Path     string `json:"path" jsonschema:"required" jsonschema_description:"Where it's served, e.g. /ztp/provision.txt (URL path; FTP path from the root). Placeholders such as {client_id} make it per client"`
	Content  string `json:"content,omitempty" jsonschema:"description=Its content" jsonschema_extras:"x-multiline=true"`
	Source   string `json:"source,omitempty" jsonschema_description:"Or a file in the agent's container to serve, e.g. /clab/ztp/sr1.cfg (bind-mount it); placeholders allowed. Without content and source: the file at path in dir"`
	Template bool   `json:"template,omitempty" jsonschema_description:"Fill in placeholders in its content per client: {client_id}, {client_ip}, {mac}, {hostname}, {vendor_class}, {user_class}, {server_ip}, {server}, {http_port}, {https_port}, {ftp_port}, {tftp_port}, {ca_pem}, {ca_sha256}, {ca_file}, {crl_file}, variables, and {sha256:/path}, {md5:/path}, {size:/path} of another served file"`
	Faults
}

// Client is variables for one client, for templates.
type Client struct {
	ClientID string            `json:"client_id" jsonschema:"required" jsonschema_description:"The client's ID as its DHCP lease shows it (an SR OS router: its serial number), or its address"`
	Vars     map[string]string `json:"vars,omitempty" jsonschema_description:"Its variables, e.g. {system_ip: 192.0.2.11}: {system_ip} in a template"`
}

// User is an FTP login.
type User struct {
	Name     string `json:"name" jsonschema:"required"`
	Password string `json:"password,omitempty"`
}

// Config is a file server's config.
type Config struct {
	HTTP     bool   `json:"http" jsonschema:"description=Serve over HTTP"`
	HTTPPort uint16 `json:"http_port,omitempty" jsonschema:"minimum=1,description=HTTP port" jsonschema_extras:"x-show-if=http=true"`
	FTP      bool   `json:"ftp" jsonschema:"description=Serve over FTP (passive and active mode; read only)"`
	FTPPort  uint16 `json:"ftp_port,omitempty" jsonschema:"minimum=1,description=FTP control port" jsonschema_extras:"x-show-if=ftp=true"`
	Users    []User `json:"users,omitempty" jsonschema_description:"FTP logins. Default: any user name and password is accepted" jsonschema_extras:"x-show-if=ftp=true,x-advanced=true"`

	HTTPS     bool     `json:"https,omitempty" jsonschema_description:"Serve over HTTPS too. Without cert and key: from a CA the server makes when it starts (fetch it from ca_file to trust it)"`
	HTTPSPort uint16   `json:"https_port,omitempty" jsonschema:"minimum=1,description=HTTPS port. Default 443" jsonschema_extras:"x-show-if=https=true"`
	CAFile    string   `json:"ca_file,omitempty" jsonschema_description:"Where the generated CA's certificate (PEM) is served, over every protocol: what a client fetches to trust the server. Default /ca.pem" jsonschema_extras:"x-show-if=https=true"`
	CRLFile   string   `json:"crl_file,omitempty" jsonschema_description:"Where the generated CA's CRL (DER) is served: SR OS wants it with the trust anchor. Default /ca.crl" jsonschema_extras:"x-show-if=https=true"`
	CACert    string   `json:"ca_cert,omitempty" jsonschema_description:"Keep the CA in this PEM file (with ca_key), e.g. /clab/ztp/ca.pem: used if it's there, else made and saved there. Without it a new CA is made each time the server starts, and a router that trusts the old one won't trust the new" jsonschema_extras:"x-show-if=https=true"`
	CAKey     string   `json:"ca_key,omitempty" jsonschema:"description=The CA's private key (PEM file)" jsonschema_extras:"x-show-if=https=true"`
	Cert      string   `json:"cert,omitempty" jsonschema_description:"Or a certificate of your own: a PEM file in the agent's container (chain included); with key" jsonschema_extras:"x-show-if=https=true,x-advanced=true"`
	Key       string   `json:"key,omitempty" jsonschema:"description=Its private key (PEM file)" jsonschema_extras:"x-show-if=https=true,x-advanced=true"`
	TLSNames  []string `json:"tls_names,omitempty" jsonschema_description:"Host names to put in the generated certificate as well as the address connected to (for URLs by name)" jsonschema_extras:"x-show-if=https=true,x-advanced=true"`
	TLSFault  string   `json:"tls_fault,omitempty" jsonschema:"enum=,enum=expired,enum=wrong-name,enum=untrusted,enum=revoked" jsonschema_description:"Show clients a bad certificate: expired (valid in 2000 only), wrong-name (for another name), untrusted (self-signed, not from the CA), revoked (on the CA's CRL). The client should refuse it" jsonschema_extras:"x-show-if=https=true,x-group=Faults"`

	TFTP     bool   `json:"tftp,omitempty" jsonschema_description:"Serve over TFTP too (read only; blksize, tsize and timeout options)"`
	TFTPPort uint16 `json:"tftp_port,omitempty" jsonschema:"minimum=1,description=TFTP port. Default 69" jsonschema_extras:"x-show-if=tftp=true"`

	Dir     string            `json:"dir,omitempty" jsonschema_description:"Serve the files in this folder of the agent's container (e.g. /clab/ztp: the topology folder is mounted at /clab), under the root"`
	Files   []File            `json:"files,omitempty" jsonschema_description:"Files written here or from elsewhere in the container, and per-file faults (an entry with only a path and faults changes how that file of dir is served)" jsonschema_extras:"x-summary={path}[ · {source}]"`
	Vars    map[string]string `json:"vars,omitempty" jsonschema_description:"Variables for templates, for every client" jsonschema_extras:"x-advanced=true"`
	Clients []Client          `json:"clients,omitempty" jsonschema_description:"Variables per client, for templates" jsonschema_extras:"x-advanced=true"`
	Faults
}

func (c *Config) Validate() error {
	if !c.HTTP && !c.FTP && !c.HTTPS && !c.TFTP {
		return errors.New("serve over http, https, ftp or tftp")
	}
	if c.HTTP && c.HTTPPort == 0 || c.FTP && c.FTPPort == 0 {
		return errors.New("ports must be 1-65535")
	}
	tcp := map[uint16]string{}
	for _, p := range []struct {
		on   bool
		port uint16
		name string
	}{{c.HTTP, c.HTTPPort, "http_port"}, {c.FTP, c.FTPPort, "ftp_port"}, {c.HTTPS, c.httpsPort(), "https_port"}} {
		if !p.on {
			continue
		}
		if other, ok := tcp[p.port]; ok {
			return fmt.Errorf("%s and %s are the same", other, p.name)
		}
		tcp[p.port] = p.name
	}
	if (c.Cert == "") != (c.Key == "") {
		return errors.New("give cert and key together")
	}
	if (c.CACert == "") != (c.CAKey == "") {
		return errors.New("give ca_cert and ca_key together")
	}
	if c.CACert != "" && c.Cert != "" {
		return errors.New("give a CA (ca_cert, ca_key) or a certificate (cert, key), not both")
	}
	for _, f := range []string{c.CACert, c.CAKey, c.Cert, c.Key} {
		if f != "" && !path.IsAbs(f) {
			return fmt.Errorf("%s: must be an absolute path", f)
		}
	}
	switch c.TLSFault {
	case "", tlsExpired, tlsWrongName, tlsUntrusted, tlsRevoked:
	default:
		return errors.New("tls_fault must be expired, wrong-name, untrusted or revoked")
	}
	if c.TLSFault != "" && c.Cert != "" {
		return errors.New("tls_fault needs the generated certificate (no cert and key)")
	}
	if c.CAFile != "" && !strings.HasPrefix(c.CAFile, "/") || c.CRLFile != "" && !strings.HasPrefix(c.CRLFile, "/") {
		return errors.New("ca_file and crl_file must start with /")
	}
	if c.Dir != "" && !path.IsAbs(c.Dir) {
		return errors.New("dir must be an absolute path")
	}
	if err := c.Faults.validate("faults"); err != nil {
		return err
	}
	seen := map[string]bool{}
	for i, f := range c.Files {
		where := fmt.Sprintf("file %d (%s)", i+1, f.Path)
		if f.Path == "" {
			return fmt.Errorf("file %d: path is required", i+1)
		}
		p := cleanPath(f.Path)
		if seen[p] {
			return fmt.Errorf("%s: served twice", where)
		}
		seen[p] = true
		if f.Content != "" && f.Source != "" {
			return fmt.Errorf("%s: give content or source, not both", where)
		}
		if f.Content == "" && f.Source == "" && c.Dir == "" && !f.Template {
			return fmt.Errorf("%s: give content or source (or set dir)", where)
		}
		if f.Source != "" && !path.IsAbs(f.Source) {
			return fmt.Errorf("%s: source must be an absolute path", where)
		}
		if err := f.Faults.validate(where); err != nil {
			return err
		}
	}
	ids := map[string]bool{}
	for _, cl := range c.Clients {
		if cl.ClientID == "" {
			return errors.New("clients: client_id is required")
		}
		if ids[cl.ClientID] {
			return fmt.Errorf("clients: %s twice", cl.ClientID)
		}
		ids[cl.ClientID] = true
	}
	return nil
}

type PauseArgs struct {
	Seconds uint32 `json:"seconds" jsonschema_description:"How long to refuse every request (HTTP 503, FTP 421; 0: until resume)"`
}

type serverType struct{}

func (serverType) Name() string { return TypeName }
func (serverType) Description() string {
	return "File server (HTTP, HTTPS, FTP, TFTP): provisioning files, configs and images for zero touch provisioning, per client, with faults"
}
func (serverType) NewConfig() any {
	return &Config{HTTP: true, HTTPPort: 80, FTP: true, FTPPort: 21}
}
func (serverType) EtherTypes() []uint16 { return []uint16{pkt.EtherTypeIPv4, pkt.EtherTypeIPv6} }

func (c *Config) httpsPort() uint16 { return cmp.Or(c.HTTPSPort, 443) }
func (c *Config) tftpPort() uint16  { return cmp.Or(c.TFTPPort, 69) }
func (c *Config) caFile() string    { return cleanPath(cmp.Or(c.CAFile, "/ca.pem")) }
func (c *Config) crlFile() string   { return cleanPath(cmp.Or(c.CRLFile, "/ca.crl")) }
func (serverType) Actions() []protocol.Action {
	return []protocol.Action{
		{Name: "pause", Description: "Refuse every request (a server in trouble) until resume", NewArgs: func() any { return &PauseArgs{} }},
		{Name: "resume", Description: "Serve again"},
		{Name: "clear", Description: "Forget the transfers, the counters, the provisioning progress and how often each file failed (fail_first starts over)"},
	}
}

const maxTransfers = 200

// Transfer is one request.
type Transfer struct {
	Time       time.Time `json:"time"`
	Protocol   string    `json:"protocol"`
	Client     string    `json:"client"`
	ClientID   string    `json:"client_id,omitempty"`
	Path       string    `json:"path"`
	Method     string    `json:"method,omitempty"` // HEAD: the size asked for, nothing sent
	Result     string    `json:"result"`           // ok, or what went wrong
	Code       int       `json:"code"`             // HTTP status or FTP reply code
	Bytes      int64     `json:"bytes"`
	Size       int64     `json:"size"`
	DurationMS float64   `json:"duration_ms"`
	Fault      string    `json:"fault,omitempty"`
	Error      string    `json:"error,omitempty"`

	prov []ztpEntry // a provisioning file sent: the files it names
}

type server struct {
	env  protocol.Env
	stop chan struct{}
	wg   sync.WaitGroup

	mu          sync.Mutex
	cfg         Config
	listeners   []net.Listener
	conns       map[net.Conn]struct{}
	transfers   []Transfer // newest last
	failed      map[string]uint32
	counters    map[string]uint64
	pausedUntil time.Time
	hashes      map[string]hashEntry

	tls   *tlsState            // with https
	tftpX map[uint16]*tftpXfer // transfers by the server's port

	ztp map[string]*ztpProgress // by client ID (or address)
}

func (serverType) Start(env protocol.Env, c any) (protocol.Session, error) {
	cfg := *c.(*Config)
	if env.IP() == nil {
		return nil, errors.New("the device has no IP stack")
	}
	s := &server{env: env, stop: make(chan struct{}), cfg: cfg, conns: map[net.Conn]struct{}{}, failed: map[string]uint32{},
		counters: map[string]uint64{}, hashes: map[string]hashEntry{}, tftpX: map[uint16]*tftpXfer{},
		ztp: map[string]*ztpProgress{}}
	if cfg.HTTPS {
		t, err := newTLS(&cfg, env.InstanceName())
		if err != nil {
			return nil, err
		}
		s.tls = t
	}
	listen := func(port uint16, serve func(net.Listener)) error {
		for _, v6 := range []bool{false, true} {
			l, err := env.IP().ListenTCP(netip.Addr{}, port, v6, 64)
			if err != nil {
				return fmt.Errorf("listen on port %d: %w", port, err)
			}
			s.listeners = append(s.listeners, l)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				serve(l)
			}()
		}
		return nil
	}
	var err error
	if cfg.HTTP {
		err = listen(cfg.HTTPPort, s.serveHTTP)
	}
	if err == nil && cfg.FTP {
		err = listen(cfg.FTPPort, s.serveFTP)
	}
	if err == nil && cfg.HTTPS {
		tc := s.tlsConfig()
		err = listen(cfg.httpsPort(), func(l net.Listener) { s.serveHTTP(tls.NewListener(l, tc)) })
	}
	if err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

// Reconfigure applies files, variables and faults in place; other changes
// (protocols, ports) restart the server.
func (s *server) Reconfigure(c any) bool {
	cfg := *c.(*Config)
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cfg
	if cfg.HTTP != old.HTTP || cfg.HTTPPort != old.HTTPPort || cfg.FTP != old.FTP || cfg.FTPPort != old.FTPPort ||
		cfg.HTTPS != old.HTTPS || cfg.httpsPort() != old.httpsPort() || cfg.Cert != old.Cert || cfg.Key != old.Key || cfg.CACert != old.CACert || cfg.CAKey != old.CAKey ||
		cfg.TFTP != old.TFTP || cfg.tftpPort() != old.tftpPort() {
		return false
	}
	s.cfg = cfg
	return true
}

func (s *server) Stop() {
	select {
	case <-s.stop:
		return
	default:
		close(s.stop)
	}
	s.mu.Lock()
	for _, l := range s.listeners {
		l.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// track keeps c to close on Stop; untrack when it's done.
func (s *server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.stop:
		return false
	default:
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *server) count(k string) {
	s.mu.Lock()
	s.counters[k]++
	s.mu.Unlock()
}

func (s *server) paused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.pausedUntil.IsZero() && time.Now().Before(s.pausedUntil)
}

// record logs a transfer and emits its event.
func (s *server) record(t Transfer) {
	s.mu.Lock()
	s.transfers = append(s.transfers, t)
	if len(s.transfers) > maxTransfers {
		s.transfers = s.transfers[len(s.transfers)-maxTransfers:]
	}
	s.counters[t.Protocol+"_requests"]++
	head := t.Method == "HEAD" && t.Result == "ok"
	switch {
	case head:
		s.counters["head"]++
	case t.Result == "ok":
		s.counters["sent"]++
		s.counters["bytes_sent"] += uint64(t.Bytes)
	default:
		s.counters["failed"]++
	}
	events := s.ztpTrack(t)
	s.mu.Unlock()
	for _, e := range events {
		s.env.Emit(e.kind, e.msg, e.data)
	}
	if head {
		return
	}
	who := t.Client
	if t.ClientID != "" {
		who = t.ClientID + " (" + t.Client + ")"
	}
	data := map[string]any{"path": t.Path, "client": t.Client, "client_id": t.ClientID, "protocol": t.Protocol, "bytes": t.Bytes, "code": t.Code}
	if t.Result == "ok" {
		s.env.Emit("transfer", fmt.Sprintf("%s fetched %s over %s (%d bytes, %.0f ms)", who, t.Path, t.Protocol, t.Bytes, t.DurationMS), data)
	} else {
		data["result"] = t.Result
		s.env.Emit("transfer-failed", fmt.Sprintf("%s: %s over %s: %s", who, t.Path, t.Protocol, t.Result), data)
	}
}

func (s *server) Action(_ context.Context, name string, args any) (any, error) {
	switch name {
	case "pause":
		a := args.(*PauseArgs)
		s.mu.Lock()
		if a.Seconds == 0 {
			s.pausedUntil = time.Now().Add(100 * 365 * 24 * time.Hour)
		} else {
			s.pausedUntil = time.Now().Add(time.Duration(a.Seconds) * time.Second)
		}
		s.mu.Unlock()
		s.env.Emit("paused", "refusing every request", nil)
	case "resume":
		s.mu.Lock()
		s.pausedUntil = time.Time{}
		s.mu.Unlock()
		s.env.Emit("resumed", "serving again", nil)
	case "clear":
		s.mu.Lock()
		s.transfers, s.failed, s.counters, s.ztp = nil, map[string]uint32{}, map[string]uint64{}, map[string]*ztpProgress{}
		s.mu.Unlock()
	default:
		return nil, fmt.Errorf("unknown action %q", name)
	}
	return s.Brief(), nil
}

// FileStatus is one served file.
type FileStatus struct {
	Path     string `json:"path"`
	Source   string `json:"source"` // inline, the container file, or dir
	Size     int64  `json:"size"`
	Sized    bool   `json:"sized"` // false: the size is each client's (a template, a per-client source)
	SHA256   string `json:"sha256,omitempty"`
	MD5      string `json:"md5,omitempty"`
	Template bool   `json:"template,omitempty"`
	Faults   string `json:"faults,omitempty"`
	Error    string `json:"error,omitempty"`
}

// ClientStatus sums up one client's requests.
type ClientStatus struct {
	Client   string    `json:"client"`
	ClientID string    `json:"client_id,omitempty"`
	Requests int       `json:"requests"`
	Sent     int       `json:"sent"`
	Failed   int       `json:"failed"`
	Bytes    int64     `json:"bytes"`
	Last     time.Time `json:"last"`
	LastPath string    `json:"last_path"`
	Result   string    `json:"last_result"`
}

// Status is a file server's status.
type Status struct {
	Listening []string          `json:"listening"`
	ZTP       []ZTPClient       `json:"ztp,omitempty"` // routers in zero touch provisioning
	TLS       *CAStatus         `json:"tls,omitempty"`
	Paused    bool              `json:"paused,omitempty"`
	PausedS   float64           `json:"paused_for_s,omitempty"`
	Files     []FileStatus      `json:"files,omitempty"`
	Clients   []ClientStatus    `json:"clients,omitempty"`
	Transfers []Transfer        `json:"transfers,omitempty"` // newest first
	Counters  map[string]uint64 `json:"counters"`
}

func (s *server) status(full bool) Status {
	s.mu.Lock()
	cfg := s.cfg
	st := Status{Counters: make(map[string]uint64, len(s.counters))}
	for k, v := range s.counters {
		st.Counters[k] = v
	}
	if !s.pausedUntil.IsZero() && time.Now().Before(s.pausedUntil) {
		st.Paused = true
		if left := time.Until(s.pausedUntil).Seconds(); left < 365*24*3600 {
			st.PausedS = left
		}
	}
	transfers := append([]Transfer(nil), s.transfers...)
	s.mu.Unlock()
	if cfg.HTTP {
		st.Listening = append(st.Listening, fmt.Sprintf("http %d", cfg.HTTPPort))
	}
	if cfg.HTTPS {
		st.Listening = append(st.Listening, fmt.Sprintf("https %d", cfg.httpsPort()))
		if s.tls != nil {
			st.TLS = s.tls.status(&cfg)

		}
	}
	if cfg.FTP {
		st.Listening = append(st.Listening, fmt.Sprintf("ftp %d", cfg.FTPPort))
	}
	if cfg.TFTP {
		st.Listening = append(st.Listening, fmt.Sprintf("tftp %d", cfg.tftpPort()))
	}
	byClient := map[string]*ClientStatus{}
	for _, t := range transfers {
		c := byClient[t.Client]
		if c == nil {
			c = &ClientStatus{Client: t.Client}
			byClient[t.Client] = c
		}
		if t.ClientID != "" {
			c.ClientID = t.ClientID
		}
		c.Requests++
		switch {
		case t.Method == "HEAD" && t.Result == "ok":
		case t.Result == "ok":
			c.Sent++
		default:
			c.Failed++
		}
		c.Bytes += t.Bytes
		c.Last, c.LastPath, c.Result = t.Time, t.Path, t.Result
	}
	for _, c := range byClient {
		st.Clients = append(st.Clients, *c)
	}
	sort.Slice(st.Clients, func(i, j int) bool { return st.Clients[i].Last.After(st.Clients[j].Last) })
	st.ZTP = s.ztpStatus()
	if !full {
		return st
	}
	for i := len(transfers) - 1; i >= 0; i-- {
		st.Transfers = append(st.Transfers, transfers[i])
	}
	st.Files = s.files(cfg)
	return st
}

func (s *server) Status() any { return s.status(true) }

// Brief implements protocol.Briefer: without the file list and the log.
func (s *server) Brief() any { return s.status(false) }

func (s *server) Health() string {
	if s.paused() {
		return "paused"
	}
	return "serving"
}

// faultText sums up faults for the file list.
func faultText(f Faults) string {
	var p []string
	if f.DelayMS > 0 {
		p = append(p, fmt.Sprintf("delay %d ms", f.DelayMS))
	}
	if f.RateKbps > 0 {
		p = append(p, fmt.Sprintf("%d kbit/s", f.RateKbps))
	}
	if f.Fail != "" && f.FailFirst == 0 {
		p = append(p, f.Fail)
	}
	if f.FailFirst > 0 {
		how := f.Fail
		if how == "" {
			how = "not-found"
		}
		p = append(p, fmt.Sprintf("first %d %s", f.FailFirst, how))
	}
	if f.Truncate > 0 {
		p = append(p, fmt.Sprintf("truncated at %d", f.Truncate))
	}
	if f.Corrupt {
		p = append(p, "corrupt")
	}
	return strings.Join(p, ", ")
}

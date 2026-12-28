package core_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ripnet/clabgen/internal/core"
	"github.com/ripnet/clabgen/internal/ipstack"
	"github.com/ripnet/clabgen/internal/pkt"
	"github.com/ripnet/clabgen/internal/protocol"
	_ "github.com/ripnet/clabgen/protocols/fileserver"
	_ "github.com/ripnet/clabgen/protocols/ntp"
)

// A client that fetches files from its device over HTTP and FTP, as a
// router in zero touch provisioning does.
func init() { protocol.Register(testFetch{}) }

type fetchArgs struct {
	URL      string `json:"url"`
	User     string `json:"user"`
	Password string `json:"password"`
	Active   bool   `json:"active"`
	CA       string `json:"ca"`       // https: the CA to trust (PEM)
	RSAOnly  bool   `json:"rsa_only"` // https: offer only what SR OS in ZTP does (RSA key exchange, AES-CBC, TLS 1.2)
	HangUp   bool   `json:"hang_up"`  // https: refuse the certificate by closing the connection, without an alert, as SR OS does
	DropACK  int    `json:"drop_ack"` // tftp: don't ACK this block the first time
}

type testFetch struct{}

func (testFetch) Name() string         { return "test-fetch" }
func (testFetch) Description() string  { return "test file client" }
func (testFetch) NewConfig() any       { return &struct{}{} }
func (testFetch) EtherTypes() []uint16 { return []uint16{pkt.EtherTypeIPv4} }
func (testFetch) Actions() []protocol.Action {
	return []protocol.Action{{Name: "get", NewArgs: func() any { return &fetchArgs{} }}}
}
func (testFetch) Start(env protocol.Env, _ any) (protocol.Session, error) {
	return &fetcher{env: env, udp: make(chan udpIn, 64)}, nil
}

type fetcher struct {
	env protocol.Env
	udp chan udpIn
}

type udpIn struct {
	sport, dport uint16
	data         []byte
}

// HandleRx takes UDP for the TFTP client.
func (f *fetcher) HandleRx(fr *pkt.Frame) {
	h, err := pkt.DecodeIPv4(fr.Payload)
	if err != nil || h.Protocol != pkt.ProtoUDP || len(h.Payload) < 8 || !f.env.IP().IsLocal(h.Dst) {
		return
	}
	b := h.Payload
	select {
	case f.udp <- udpIn{binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), append([]byte(nil), b[8:]...)}:
	default:
	}
}
func (*fetcher) Status() any { return nil }
func (*fetcher) Stop()       {}

// fetchResult is what a get returns: the body, or the error.
type fetchResult struct {
	Code  int    `json:"code"`
	Body  string `json:"body"`
	Error string `json:"error,omitempty"`
}

func (f *fetcher) Action(ctx context.Context, _ string, a any) (any, error) {
	args := a.(*fetchArgs)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if strings.HasPrefix(args.URL, "ntp://") {
		code, body, err := f.ntp(ctx, args)
		r := fetchResult{Code: code, Body: body}
		if err != nil {
			r.Error = err.Error()
		}
		return r, nil
	}
	if strings.HasPrefix(args.URL, "tftp://") {
		code, body, err := f.tftp(ctx, args)
		r := fetchResult{Code: code, Body: body}
		if err != nil {
			r.Error = err.Error()
		}
		return r, nil
	}
	if strings.HasPrefix(args.URL, "ftp://") {
		code, body, err := f.ftp(ctx, args)
		r := fetchResult{Code: code, Body: body}
		if err != nil {
			r.Error = err.Error()
		}
		return r, nil
	}
	if args.HangUp {
		u, _ := url.Parse(args.URL)
		c, err := f.env.IP().DialTCP(ctx, netip.AddrPortFrom(netip.MustParseAddr(u.Hostname()), 443), netip.Addr{}, 0)
		if err != nil {
			return fetchResult{Error: err.Error()}, nil
		}
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			c.Close() // no alert: the connection just ends
			return errors.New("refused")
		}})
		return fetchResult{Error: fmt.Sprint(tc.HandshakeContext(ctx))}, nil
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return f.env.IP().DialTCP(ctx, netip.MustParseAddrPort(addr), netip.Addr{}, 0)
	}}
	if args.CA != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(args.CA))
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		if args.RSAOnly {
			tr.TLSClientConfig.MaxVersion = tls.VersionTLS12
			tr.TLSClientConfig.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA}
		}
	}
	c := &http.Client{Transport: tr}
	resp, err := c.Get(args.URL)
	if err != nil {
		return fetchResult{Error: err.Error()}, nil
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	r := fetchResult{Code: resp.StatusCode, Body: string(b)}
	if err != nil {
		r.Error = err.Error()
	}
	return r, nil
}

var tftpPort uint16 = 40000

// sendUDP sends a datagram from the device to dst.
func (f *fetcher) sendUDP(ctx context.Context, sport uint16, dst netip.AddrPort, data []byte) error {
	ip := f.env.IP()
	src, _ := ip.Source(dst.Addr())
	_, mac, err := ip.ResolveNextHop(ctx, dst.Addr())
	if err != nil {
		return err
	}
	et, b := pkt.EncodeUDP(src, dst, sport, 64, data)
	return f.env.Send(mac, et, b, protocol.SendOpts{})
}

// ntp asks ntp://host for the time: the code is the stratum, the body the
// server's transmit time (RFC 3339) and its leap indicator.
func (f *fetcher) ntp(ctx context.Context, a *fetchArgs) (int, string, error) {
	server := netip.AddrPortFrom(netip.MustParseAddr(strings.TrimPrefix(a.URL, "ntp://")), 123)
	tftpPort++
	me := tftpPort
	req := make([]byte, 48)
	req[0] = 4<<3 | 3
	binary.BigEndian.PutUint64(req[40:], 0x0123456789abcdef)
	if err := f.sendUDP(ctx, me, server, req); err != nil {
		return 0, "", err
	}
	for {
		select {
		case <-ctx.Done():
			return 0, "", ctx.Err()
		case in := <-f.udp:
			if in.dport != me || len(in.data) < 48 {
				continue
			}
			r := in.data
			if r[0]&7 != 4 || binary.BigEndian.Uint64(r[24:]) != 0x0123456789abcdef {
				return 0, "", errors.New("not an answer to the request")
			}
			ts := binary.BigEndian.Uint64(r[40:])
			t := time.Unix(int64(ts>>32)-2208988800, int64((ts&0xffffffff)*1e9>>32))
			return int(r[1]), fmt.Sprintf("%s li=%d", t.UTC().Format(time.RFC3339Nano), r[0]>>6), nil
		}
	}
}

// tftp fetches tftp://host/path?blksize=N (blksize and tsize asked for when
// given; the size the server gives is returned as the code).
func (f *fetcher) tftp(ctx context.Context, a *fetchArgs) (int, string, error) {
	rest := strings.TrimPrefix(a.URL, "tftp://")
	host, p, _ := strings.Cut(rest, "/")
	p, query, _ := strings.Cut(p, "?")
	server := netip.AddrPortFrom(netip.MustParseAddr(host), 69)
	ip := f.env.IP()
	src, _ := ip.Source(server.Addr())
	tftpPort++ // a port of its own per transfer, as clients do
	me := tftpPort
	send := func(to netip.AddrPort, data []byte) error {
		_, mac, err := ip.ResolveNextHop(ctx, to.Addr())
		if err != nil {
			return err
		}
		u := make([]byte, 8+len(data))
		binary.BigEndian.PutUint16(u[0:], me)
		binary.BigEndian.PutUint16(u[2:], to.Port())
		binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
		copy(u[8:], data)
		binary.BigEndian.PutUint16(u[6:], pkt.Checksum(u, pkt.PseudoSum(src, to.Addr(), pkt.ProtoUDP, len(u))))
		h := pkt.IPv4{TTL: 64, Protocol: pkt.ProtoUDP, Src: src, Dst: to.Addr(), Payload: u}
		return f.env.Send(mac, pkt.EtherTypeIPv4, h.Encode(), protocol.SendOpts{})
	}
	rrq := append(append([]byte{0, 1}, p...), 0)
	rrq = append(append(rrq, "octet"...), 0)
	blk := 512
	if strings.HasPrefix(query, "blksize=") {
		blk, _ = strconv.Atoi(strings.TrimPrefix(query, "blksize="))
		for _, o := range []string{"blksize", strconv.Itoa(blk), "tsize", "0"} {
			rrq = append(append(rrq, o...), 0)
		}
	}
	if err := send(server, rrq); err != nil {
		return 0, "", err
	}
	var body []byte
	var peer netip.AddrPort
	size, next, dropped := 0, uint16(1), false
	for {
		var in udpIn
		select {
		case <-ctx.Done():
			return size, string(body), ctx.Err()
		case in = <-f.udp:
		}
		if in.dport != me || len(in.data) < 4 {
			continue
		}
		if !peer.IsValid() {
			peer = netip.AddrPortFrom(server.Addr(), in.sport)
		}
		ack := func(n uint16) error { return send(peer, []byte{0, 4, byte(n >> 8), byte(n)}) }
		switch binary.BigEndian.Uint16(in.data) {
		case 5:
			return int(binary.BigEndian.Uint16(in.data[2:])), string(body), errors.New(string(bytes.TrimRight(in.data[4:], "\x00")))
		case 6: // OACK
			opts := strings.Split(string(bytes.TrimRight(in.data[2:], "\x00")), "\x00")
			for i := 0; i+1 < len(opts); i += 2 {
				switch opts[i] {
				case "blksize":
					blk, _ = strconv.Atoi(opts[i+1])
				case "tsize":
					size, _ = strconv.Atoi(opts[i+1])
				}
			}
			ack(0)
		case 3:
			n := binary.BigEndian.Uint16(in.data[2:])
			if n != next {
				ack(n) // a retransmission of one we have
				continue
			}
			if int(n) == a.DropACK && !dropped {
				dropped = true
				continue
			}
			body = append(body, in.data[4:]...)
			ack(n)
			next++
			if len(in.data)-4 < blk {
				return size, string(body), nil
			}
		}
	}
}

// ftp fetches ftp://host/path (passive, or active).
func (f *fetcher) ftp(ctx context.Context, a *fetchArgs) (int, string, error) {
	rest := strings.TrimPrefix(a.URL, "ftp://")
	host, p, _ := strings.Cut(rest, "/")
	ap, err := netip.ParseAddrPort(host)
	if err != nil {
		ap = netip.AddrPortFrom(netip.MustParseAddr(strings.Trim(host, "[]")), 21)
	}
	c, err := f.env.IP().DialTCP(ctx, ap, netip.Addr{}, 0)
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	r := bufio.NewReader(c)
	read := func() (int, string, error) {
		line := ""
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return 0, "", err
			}
			line = strings.TrimRight(l, "\r\n")
			if len(line) >= 4 && line[3] == ' ' {
				break
			}
		}
		code, _ := strconv.Atoi(line[:3])
		return code, line, nil
	}
	cmd := func(s string) (int, string, error) {
		if _, err := io.WriteString(c, s+"\r\n"); err != nil {
			return 0, "", err
		}
		return read()
	}
	if code, _, err := read(); err != nil || code != 220 {
		return code, "", fmt.Errorf("greeting %d %v", code, err)
	}
	user := a.User
	if user == "" {
		user = "anonymous"
	}
	cmd("USER " + user)
	if code, line, _ := cmd("PASS " + a.Password); code != 230 {
		return code, "", errors.New(line)
	}
	cmd("TYPE I")
	var dc net.Conn
	var l net.Listener
	if a.Active {
		local := ipstack.AddrPortOf(c.LocalAddr()).Addr()
		l, err = f.env.IP().ListenTCP(local, 0, local.Is6(), 0)
		if err != nil {
			return 0, "", err
		}
		defer l.Close()
		port := ipstack.AddrPortOf(l.Addr()).Port()
		if code, line, _ := cmd(fmt.Sprintf("EPRT |%d|%s|%d|", map[bool]int{false: 1, true: 2}[local.Is6()], local, port)); code != 200 {
			return code, "", errors.New(line)
		}
	} else {
		code, line, _ := cmd("EPSV")
		if code != 229 {
			return code, "", errors.New(line)
		}
		i := strings.Index(line, "(|||")
		port, _ := strconv.Atoi(strings.TrimSuffix(line[i+4:], "|)"))
		dc, err = f.env.IP().DialTCP(ctx, netip.AddrPortFrom(ap.Addr(), uint16(port)), netip.Addr{}, 0)
		if err != nil {
			return 0, "", err
		}
		defer dc.Close()
	}
	code, line, _ := cmd("RETR /" + p)
	if code != 150 {
		return code, "", errors.New(line)
	}
	if l != nil {
		dc, err = l.Accept()
		if err != nil {
			return 0, "", err
		}
		defer dc.Close()
	}
	b, _ := io.ReadAll(dc)
	code, line, _ = read()
	if code != 226 {
		return code, string(b), errors.New(line)
	}
	return code, string(b), nil
}

func fetch(t *testing.T, e *core.Engine, name string, args string) fetchResult {
	t.Helper()
	v, err := e.RunAction(context.Background(), name, "get", json.RawMessage(args))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	var r fetchResult
	json.Unmarshal(b, &r)
	return r
}

func sha(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }

// Zero touch provisioning against clabgen: a client identified as a router
// (a serial number as its client ID) leases an address with the boot file
// URL, then fetches a provisioning file filled in for it, its own config by
// the checksum the provisioning file gives, and an image from a folder;
// over HTTP and FTP, with faults.
func TestFileServer(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "images"), 0o755); err != nil {
		t.Fatal(err)
	}
	image := strings.Repeat("0123456789abcdef", 4096) // 64 KiB
	if err := os.WriteFile(filepath.Join(dir, "images", "both.tim"), []byte(image), 0o644); err != nil {
		t.Fatal(err)
	}
	a, b, _, _ := newPair()
	if _, err := b.CreateDevice(core.DeviceSpec{Name: "srv", Port: "eth1", MAC: "02:00:00:00:0b:01", Addresses: []string{"10.0.0.1/24", "2001:db8::1/64"}}); err != nil {
		t.Fatal(err)
	}
	mkProto(t, b, "dhcp4", "dhcp-server", "srv", `{"lease_time": 4294967295, "pools": [{"subnet": "10.0.0.0/24", "start": "10.0.0.100", "end": "10.0.0.199",
		"router": "10.0.0.1", "boot_file": "http://10.0.0.1/ztp/provision.txt"}]}`)
	cfg := map[string]any{
		"dir": dir,
		"files": []map[string]any{
			{"path": "/ztp/provision.txt", "template": true, "content": "download {\n    config \"cf3:/ztp.cfg\" {\n        primary-url \"http://{server}/configs/{client_id}.cfg\"\n" +
				"        verification { hash-algorithm sha256; hash-value \"{sha256:/configs/{client_id}.cfg}\" }\n    }\n" +
				"    image \"cf3:/both.tim\" { primary-url \"ftp://{server}/images/both.tim\" size {size:/images/both.tim} }\n}\n"},
			{"path": "/configs/{client_id}.cfg", "template": true, "content": "configure { system { name \"{hostname}-{client_id}\" } } # {system_ip} {vendor_class}\n"},
			{"path": "/flaky.txt", "content": "finally", "fail_first": 2},
			{"path": "/short.txt", "content": "0123456789", "truncate_at": 4},
			{"path": "/bad.txt", "content": "0123456789", "corrupt": true},
		},
		"clients": []map[string]any{{"client_id": "SRSIM", "vars": map[string]string{"system_ip": "192.0.2.11"}}},
		"users":   []map[string]any{{"name": "ztp", "password": "secret"}},
	}
	raw, _ := json.Marshal(cfg)
	mkProto(t, b, "files", "file-server", "srv", string(raw))

	if _, err := a.CreateDevice(core.DeviceSpec{Name: "sr", Port: "eth1", MAC: "02:00:00:00:0a:01"}); err != nil {
		t.Fatal(err)
	}
	// As SR OS sends it: a type-0 client identifier, the serial.
	mkProto(t, a, "sr-v4", "dhcp", "sr", `{"client_id": "0x00535253494d", "hostname": "sr1", "vendor_class": "NOKIA:7750 SR-1"}`)
	mkProto(t, a, "get", "test-fetch", "sr", `{}`)
	defer func() {
		if t.Failed() {
			t.Logf("files %v", flowStatus(t, b, "files"))
		}
	}()
	eventually(t, "bound", func() bool { return flowStatus(t, a, "sr-v4")["state"] == "bound" })

	// The server knows the client by its serial.
	l := flowStatus(t, b, "dhcp4")["leases"].([]any)[0].(map[string]any)
	if l["identity"] != "SRSIM" || l["vendor_class"] != "NOKIA:7750 SR-1" {
		t.Fatalf("lease %v", l)
	}

	conf := "configure { system { name \"sr1-SRSIM\" } } # 192.0.2.11 NOKIA:7750 SR-1\n"
	r := fetch(t, a, "get", `{"url": "http://10.0.0.1/ztp/provision.txt"}`)
	if r.Code != 200 || !strings.Contains(r.Body, `primary-url "http://10.0.0.1/configs/SRSIM.cfg"`) ||
		!strings.Contains(r.Body, `hash-value "`+sha(conf)+`"`) || !strings.Contains(r.Body, "size 65536") ||
		!strings.Contains(r.Body, `ftp://10.0.0.1/images/both.tim`) {
		t.Fatalf("provisioning file: %+v", r)
	}
	if r := fetch(t, a, "get", `{"url": "http://10.0.0.1/configs/SRSIM.cfg"}`); r.Body != conf {
		t.Fatalf("config: %+v", r)
	}
	if r := fetch(t, a, "get", `{"url": "http://10.0.0.1/configs/OTHER.cfg"}`); r.Code != 404 {
		t.Fatalf("another router's config: %+v", r)
	}

	// Provisioning: the router (by its serial) has its provisioning file,
	// and is waiting for the config and image it names.
	ztp := func() map[string]any {
		z, _ := flowStatus(t, b, "files")["ztp"].([]any)
		if len(z) != 1 {
			t.Fatalf("ztp %v", z)
		}
		return z[0].(map[string]any)
	}
	if z := ztp(); z["client_id"] != "SRSIM" || z["state"] != "provisioning" || len(z["steps"].([]any)) != 4 {
		t.Fatalf("ztp after the provisioning file: %v", z)
	}

	// FTP, passive and active; logins checked; paths as SR OS writes them.
	for _, active := range []bool{false, true} {
		r := fetch(t, a, "get", fmt.Sprintf(`{"url": "ftp://10.0.0.1/./images/both.tim", "user": "ztp", "password": "secret", "active": %v}`, active))
		if r.Error != "" || r.Body != image {
			t.Fatalf("ftp active=%v: %d bytes, %s", active, len(r.Body), r.Error)
		}
	}
	// It has the config and the image now: done, steps all ok.
	z := ztp()
	if z["state"] != "done" || z["attempt"] != 1.0 || z["duration_s"] == nil {
		t.Fatalf("ztp done: %v", z)
	}
	for _, st := range z["steps"].([]any) {
		if st := st.(map[string]any); st["state"] != "ok" {
			t.Fatalf("step %v", st)
		}
	}
	if r := fetch(t, a, "get", `{"url": "ftp://10.0.0.1/images/both.tim", "user": "ztp", "password": "wrong"}`); r.Code != 530 {
		t.Fatalf("wrong password: %+v", r)
	}

	// Faults: the first two requests fail, then it's served; a truncated
	// file; a corrupted one keeps its size.
	for i, want := range []int{404, 404, 200} {
		if r := fetch(t, a, "get", `{"url": "http://10.0.0.1/flaky.txt"}`); r.Code != want {
			t.Fatalf("flaky %d: %+v", i, r)
		}
	}
	if r := fetch(t, a, "get", `{"url": "http://10.0.0.1/short.txt"}`); r.Error == "" || r.Body != "0123" {
		t.Fatalf("truncated: %+v", r)
	}
	if r := fetch(t, a, "get", `{"url": "http://10.0.0.1/bad.txt"}`); r.Code != 200 || !strings.HasPrefix(r.Body, "01234") || !strings.HasSuffix(r.Body, "6789") || r.Body == "0123456789" {
		t.Fatalf("corrupt: %+v", r)
	}
	// Paused: refused.
	if _, err := b.RunAction(context.Background(), "files", "pause", nil); err != nil {
		t.Fatal(err)
	}
	if r := fetch(t, a, "get", `{"url": "http://10.0.0.1/ztp/provision.txt"}`); r.Code != 503 {
		t.Fatalf("paused: %+v", r)
	}
	b.RunAction(context.Background(), "files", "resume", nil)

	// The log knows who fetched what; the file list has the image's hash.
	st := flowStatus(t, b, "files")
	tr := st["transfers"].([]any)
	last := tr[0].(map[string]any)
	if last["result"] != "paused" || last["client_id"] != "SRSIM" || last["client"] != "10.0.0.100" {
		t.Fatalf("last transfer %v", last)
	}
	var img map[string]any
	for _, f := range st["files"].([]any) {
		if f.(map[string]any)["path"] == "/images/both.tim" {
			img = f.(map[string]any)
		}
	}
	if img == nil || img["sha256"] != sha(image) || img["size"] != 65536.0 {
		t.Fatalf("files %v", st["files"])
	}
	c := st["clients"].([]any)[0].(map[string]any)
	if c["client_id"] != "SRSIM" || c["failed"].(float64) < 4 {
		t.Fatalf("clients %v", st["clients"])
	}
}

// HTTPS from the generated CA (fetched over HTTP to trust it), its
// certificate faults, and TFTP with options, a lost ACK and faults.
func TestFileServerHTTPSAndTFTP(t *testing.T) {
	a, b, _, _ := newPair()
	if _, err := b.CreateDevice(core.DeviceSpec{Name: "srv", Port: "eth1", MAC: "02:00:00:00:0b:01", Addresses: []string{"10.0.0.1/24"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CreateDevice(core.DeviceSpec{Name: "sr", Port: "eth1", MAC: "02:00:00:00:0a:01", Addresses: []string{"10.0.0.2/24"}}); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("abcdefghijklmnopqrstuvwxyz012345", 200) // 6400 bytes
	base := `"http": true, "http_port": 80, "https": true, "tftp": true, "files": [
		{"path": "/cfg.txt", "content": "hello {client_ip}", "template": true},
		{"path": "/big.bin", "content": "` + big + `"},
		{"path": "/exact.bin", "content": "` + big[:1024] + `"},
		{"path": "/short.bin", "content": "` + big + `", "truncate_at": 1000},
		{"path": "/flaky.bin", "content": "x", "fail_first": 1},
		{"path": "/prov.txt", "content": "download {\n    config \"cf3:/cfg.txt\" {\n        primary-url \"https://10.0.0.1/cfg.txt\"\n    }\n}\n"}]`
	mkProto(t, b, "files", "file-server", "srv", `{`+base+`}`)
	mkProto(t, a, "get", "test-fetch", "sr", `{}`)
	defer func() {
		if t.Failed() {
			t.Logf("files %v", flowStatus(t, b, "files"))
		}
	}()

	ca := fetch(t, a, "get", `{"url": "http://10.0.0.1/ca.pem"}`)
	if ca.Code != 200 || !strings.Contains(ca.Body, "BEGIN CERTIFICATE") {
		t.Fatalf("ca: %+v", ca)
	}
	caArg, _ := json.Marshal(ca.Body)
	get := func(url string) fetchResult {
		return fetch(t, a, "get", `{"url": "`+url+`", "ca": `+string(caArg)+`}`)
	}
	if r := get("https://10.0.0.1/cfg.txt"); r.Code != 200 || r.Body != "hello 10.0.0.2" {
		t.Fatalf("https: %+v", r)
	}
	// What SR OS in ZTP offers: RSA key exchange, AES-CBC, TLS 1.2.
	if r := fetch(t, a, "get", `{"url": "https://10.0.0.1/cfg.txt", "rsa_only": true, "ca": `+string(caArg)+`}`); r.Code != 200 {
		t.Fatalf("https, as SR OS asks: %+v", r)
	}
	if st := flowStatus(t, b, "files"); st["tls"].(map[string]any)["file"] != "/ca.pem" || st["transfers"].([]any)[0].(map[string]any)["protocol"] != "https" {
		t.Fatalf("status %v", st)
	}
	// A provisioning file naming an HTTPS download: a refused certificate
	// fails that step, and fetching the provisioning file again starts over.
	if r := get("http://10.0.0.1/prov.txt"); r.Code != 200 {
		t.Fatalf("prov: %+v", r)
	}
	b.UpdateProtocol("files", json.RawMessage(`{`+base+`, "tls_fault": "expired"}`))
	get("https://10.0.0.1/cfg.txt")
	zt := func() map[string]any { return flowStatus(t, b, "files")["ztp"].([]any)[0].(map[string]any) }
	eventually(t, "ztp failed", func() bool { return zt()["state"] == "failed" })
	if st := zt()["steps"].([]any)[2].(map[string]any); st["state"] != "failed" || st["result"] != "tls: the client refused the certificate" {
		t.Fatalf("failed step %v", st)
	}
	// Hanging up after the server's certificate, without an alert, fails it too.
	get("http://10.0.0.1/prov.txt")
	fetch(t, a, "get", `{"url": "https://10.0.0.1/cfg.txt", "hang_up": true}`)
	eventually(t, "ztp failed by a hang-up", func() bool { return zt()["state"] == "failed" && zt()["attempt"] == 2.0 })
	if st := zt()["steps"].([]any)[2].(map[string]any); !strings.Contains(st["result"].(string), "hung up") {
		t.Fatalf("hang-up step %v", st)
	}
	b.UpdateProtocol("files", json.RawMessage(`{`+base+`}`))
	get("http://10.0.0.1/prov.txt")
	get("https://10.0.0.1/cfg.txt")
	if z := zt(); z["state"] != "done" || z["attempt"] != 3.0 || !strings.HasPrefix(z["previous"].(string), "failed at config cf3:/cfg.txt") {
		t.Fatalf("second attempt %v", z)
	}

	// Each bad certificate is refused, in place.
	for fault, want := range map[string]string{"expired": "expired", "wrong-name": "10.0.0.1", "untrusted": "unknown authority"} {
		if _, err := b.UpdateProtocol("files", json.RawMessage(`{`+base+`, "tls_fault": "`+fault+`"}`)); err != nil {
			t.Fatal(err)
		}
		if r := get("https://10.0.0.1/cfg.txt"); r.Error == "" || !strings.Contains(r.Error, want) {
			t.Fatalf("%s: %+v", fault, r)
		}
	}
	if _, err := b.UpdateProtocol("files", json.RawMessage(`{`+base+`}`)); err != nil {
		t.Fatal(err)
	}

	// TFTP: plain and with options; a file of whole blocks ends with an
	// empty one; a lost ACK is made up for.
	if r := get("tftp://10.0.0.1/cfg.txt"); r.Error != "" || r.Body != "hello 10.0.0.2" {
		t.Fatalf("tftp: %+v", r)
	}
	if r := get("tftp://10.0.0.1/big.bin?blksize=1024"); r.Error != "" || r.Body != big || r.Code != len(big) {
		t.Fatalf("tftp blksize: %d bytes, size %d, %s", len(r.Body), r.Code, r.Error)
	}
	if r := get("tftp://10.0.0.1/exact.bin?blksize=512"); r.Error != "" || r.Body != big[:1024] {
		t.Fatalf("tftp whole blocks: %d bytes, %s", len(r.Body), r.Error)
	}
	if r := fetch(t, a, "get", `{"url": "tftp://10.0.0.1/big.bin", "drop_ack": 3}`); r.Error != "" || r.Body != big {
		t.Fatalf("tftp lost ack: %d bytes, %s", len(r.Body), r.Error)
	}
	if c := flowStatus(t, b, "files")["counters"].(map[string]any); num(c, "tftp_retransmits") == 0 {
		t.Fatalf("no retransmit: %v", c)
	}
	// Faults: truncated (a short block ends it early), not found, the first refused.
	if r := get("tftp://10.0.0.1/short.bin"); r.Error != "" || r.Body != big[:1000] {
		t.Fatalf("tftp truncated: %d bytes, %s", len(r.Body), r.Error)
	}
	if r := get("tftp://10.0.0.1/missing"); r.Code != 1 {
		t.Fatalf("tftp missing: %+v", r)
	}
	for i, want := range []int{1, 0} {
		if r := get("tftp://10.0.0.1/flaky.bin"); r.Code != want {
			t.Fatalf("tftp flaky %d: %+v", i, r)
		}
	}
	// Logged once the last block's ACK is in.
	eventually(t, "tftp logged", func() bool {
		tr := flowStatus(t, b, "files")["transfers"].([]any)[0].(map[string]any)
		return tr["protocol"] == "tftp" && tr["result"] == "ok" && tr["path"] == "/flaky.bin"
	})
}

// The NTP server answers with the time, off by its offset, or says it
// isn't synchronized; paused, it doesn't answer.
func TestNTPServer(t *testing.T) {
	a, b, _, _ := newPair()
	if _, err := b.CreateDevice(core.DeviceSpec{Name: "srv", Port: "eth1", MAC: "02:00:00:00:0b:01", Addresses: []string{"10.0.0.1/24"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CreateDevice(core.DeviceSpec{Name: "sr", Port: "eth1", MAC: "02:00:00:00:0a:01", Addresses: []string{"10.0.0.2/24"}}); err != nil {
		t.Fatal(err)
	}
	mkProto(t, b, "ntp", "ntp-server", "srv", `{}`)
	mkProto(t, a, "get", "test-fetch", "sr", `{}`)
	when := func(r fetchResult) time.Time {
		ts, err := time.Parse(time.RFC3339Nano, strings.Fields(r.Body)[0])
		if err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		return ts
	}
	r := fetch(t, a, "get", `{"url": "ntp://10.0.0.1"}`)
	if r.Error != "" || r.Code != 1 || !strings.HasSuffix(r.Body, "li=0") || time.Since(when(r)).Abs() > 2*time.Second {
		t.Fatalf("time: %+v", r)
	}
	b.UpdateProtocol("ntp", json.RawMessage(`{"offset_ms": -3600000, "stratum": 3}`))
	r = fetch(t, a, "get", `{"url": "ntp://10.0.0.1"}`)
	if r.Code != 3 || (time.Since(when(r))-time.Hour).Abs() > 2*time.Second {
		t.Fatalf("an hour behind: %+v", r)
	}
	b.UpdateProtocol("ntp", json.RawMessage(`{"unsynchronized": true}`))
	if r := fetch(t, a, "get", `{"url": "ntp://10.0.0.1"}`); r.Code != 16 || !strings.HasSuffix(r.Body, "li=3") {
		t.Fatalf("unsynchronized: %+v", r)
	}
	b.RunAction(context.Background(), "ntp", "pause", nil)
	if r := fetch(t, a, "get", `{"url": "ntp://10.0.0.1"}`); r.Error == "" {
		t.Fatalf("paused, answered: %+v", r)
	}
	st := flowStatus(t, b, "ntp")
	if c := st["clients"].([]any)[0].(map[string]any); c["client"] != "10.0.0.2" || c["requests"] != 4.0 || c["answered"] != 3.0 {
		t.Fatalf("clients %v", st["clients"])
	}
}

// The DHCPv6 server's router advertisements give a client its default
// route, and option 59 the boot file URL.
func TestDHCPv6ServerRA(t *testing.T) {
	a, b, _, _ := newPair()
	if _, err := b.CreateDevice(core.DeviceSpec{Name: "srv", Port: "eth1", MAC: "02:00:00:00:0b:01", Addresses: []string{"2001:db8::1/64"}}); err != nil {
		t.Fatal(err)
	}
	mkProto(t, b, "dhcp6", "dhcpv6-server", "srv", `{"router_advertisements": true, "pools": [{"link": "2001:db8::/64", "start": "2001:db8::100", "end": "2001:db8::1ff",
		"boot_file_url": "http://[2001:db8::1]/ztp/provision.txt"}]}`)
	if _, err := a.CreateDevice(core.DeviceSpec{Name: "sr", Port: "eth1", MAC: "02:00:00:00:0a:01"}); err != nil {
		t.Fatal(err)
	}
	mkProto(t, a, "sr-v6", "dhcpv6", "sr", `{"ia_na": true, "ra": true}`)
	defer func() {
		if t.Failed() {
			t.Logf("client %v", flowStatus(t, a, "sr-v6"))
			t.Logf("server %v", flowStatus(t, b, "dhcp6"))
		}
	}()
	eventuallyLong(t, "bound", func() bool { st := flowStatus(t, a, "sr-v6"); return st["state"] == "bound" && st["gateway"] != nil })
	st := flowStatus(t, a, "sr-v6")
	if st["gateway"] != pkt.LinkLocal(pkt.MAC{2, 0, 0, 0, 0x0b, 1}).String() {
		t.Fatalf("no gateway from the RA: %v", st)
	}
	if c := flowStatus(t, b, "dhcp6")["counters"].(map[string]any); num(c, "tx_router_advertisement") == 0 {
		t.Fatalf("counters %v", c)
	}
}

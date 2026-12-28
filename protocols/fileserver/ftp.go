package fileserver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ripnet/clabgen/internal/ipstack"
)

// A read-only FTP server (RFC 959, EPSV/EPRT from RFC 2428, SIZE from RFC
// 3659): enough for routers fetching files, passive or active.

const (
	ftpIdle      = 5 * time.Minute
	ftpDataWait  = 30 * time.Second
	ftpMaxLine   = 4096
	ftpGreeting  = "220 clabgen file server"
	ftpReadOnly  = "550 Read-only server"
	ftpNeedLogin = "530 Please log in with USER and PASS"
)

func (s *server) serveFTP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if !s.track(c) {
			c.Close()
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(c)
			defer c.Close()
			f := &ftpSess{s: s, c: c, r: bufio.NewReaderSize(c, ftpMaxLine), cwd: "/",
				cl: s.clientOf("ftp", ipstack.AddrPortOf(c.RemoteAddr()), ipstack.AddrPortOf(c.LocalAddr()))}
			defer f.closeData()
			f.run()
		}()
	}
}

type ftpSess struct {
	s      *server
	c      net.Conn
	r      *bufio.Reader
	cl     client
	user   string
	authed bool
	cwd    string
	pasv   net.Listener
	active netip.AddrPort
}

func (f *ftpSess) reply(line string) error {
	f.c.SetWriteDeadline(time.Now().Add(time.Minute))
	_, err := io.WriteString(f.c, line+"\r\n")
	return err
}

func (f *ftpSess) run() {
	if f.s.paused() {
		f.reply("421 Service not available")
		return
	}
	if f.reply(ftpGreeting) != nil {
		return
	}
	for {
		f.c.SetReadDeadline(time.Now().Add(ftpIdle))
		line, err := f.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)
		if !f.command(cmd, strings.TrimSpace(arg)) {
			return
		}
	}
}

// command runs one command; false ends the session.
func (f *ftpSess) command(cmd, arg string) bool {
	switch cmd {
	case "USER":
		f.user, f.authed = arg, false
		return f.reply("331 Password required") == nil
	case "PASS":
		if f.user == "" {
			return f.reply("503 Send USER first") == nil
		}
		if !f.login(f.user, arg) {
			return f.reply("530 Login incorrect") == nil
		}
		f.authed = true
		return f.reply("230 Logged in") == nil
	case "QUIT":
		f.reply("221 Bye")
		return false
	case "SYST":
		return f.reply("215 UNIX Type: L8") == nil
	case "FEAT":
		return f.reply("211-Features:\r\n EPSV\r\n EPRT\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End") == nil
	case "OPTS":
		return f.reply("200 OK") == nil
	case "NOOP":
		return f.reply("200 OK") == nil
	case "AUTH", "PBSZ", "PROT":
		return f.reply("502 TLS not supported") == nil
	}
	if !f.authed {
		return f.reply(ftpNeedLogin) == nil
	}
	switch cmd {
	case "TYPE", "MODE", "STRU":
		return f.reply("200 OK") == nil
	case "PWD", "XPWD":
		return f.reply(fmt.Sprintf("257 %q is the current directory", f.cwd)) == nil
	case "CWD", "XCWD":
		f.cwd = f.abs(arg)
		return f.reply("250 OK") == nil
	case "CDUP", "XCUP":
		f.cwd = path.Dir(f.cwd)
		return f.reply("250 OK") == nil
	case "REST":
		if arg != "0" {
			return f.reply("504 Only REST 0") == nil
		}
		return f.reply("350 OK") == nil
	case "PASV", "EPSV":
		return f.passive(cmd == "EPSV")
	case "PORT", "EPRT":
		return f.port(cmd, arg)
	case "SIZE":
		cfg := f.s.config()
		it, err := f.s.resolve(&cfg, f.cl, f.abs(arg), 0)
		if err != nil {
			return f.reply("550 Not found") == nil
		}
		return f.reply("213 "+strconv.FormatInt(it.size, 10)) == nil
	case "RETR":
		return f.retr(f.abs(arg))
	case "LIST", "NLST":
		return f.list(cmd == "NLST", arg)
	case "STOR", "STOU", "APPE", "DELE", "MKD", "XMKD", "RMD", "XRMD", "RNFR", "RNTO", "SITE":
		return f.reply(ftpReadOnly) == nil
	case "ABOR":
		return f.reply("226 Nothing to abort") == nil
	}
	return f.reply("502 Command not implemented") == nil
}

func (f *ftpSess) login(user, pass string) bool {
	cfg := f.s.config()
	if len(cfg.Users) == 0 {
		return true
	}
	for _, u := range cfg.Users {
		if u.Name == user && u.Password == pass {
			return true
		}
	}
	return false
}

// abs resolves p against the current directory ("./a" and "a" alike).
func (f *ftpSess) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return cleanPath(p)
	}
	return cleanPath(path.Join(f.cwd, p))
}

func (s *server) config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func (f *ftpSess) closeData() {
	if f.pasv != nil {
		f.pasv.Close()
		f.pasv = nil
	}
}

// passive opens a data listener on the control connection's address.
func (f *ftpSess) passive(ext bool) bool {
	f.closeData()
	f.active = netip.AddrPort{}
	local := f.cl.local.Addr()
	if !ext && !local.Is4() {
		return f.reply("522 Use EPSV over IPv6") == nil
	}
	l, err := f.s.env.IP().ListenTCP(local, 0, local.Is6(), 64)
	if err != nil {
		return f.reply("425 Can't open a data connection") == nil
	}
	f.pasv = l
	port := ipstack.AddrPortOf(l.Addr()).Port()
	if ext {
		return f.reply(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", port)) == nil
	}
	a := local.As4()
	return f.reply(fmt.Sprintf("227 Entering Passive Mode (%d,%d,%d,%d,%d,%d)", a[0], a[1], a[2], a[3], port>>8, port&0xff)) == nil
}

// port takes the client's data address (active mode).
func (f *ftpSess) port(cmd, arg string) bool {
	f.closeData()
	var ap netip.AddrPort
	if cmd == "PORT" {
		var h [6]int
		if n, _ := fmt.Sscanf(arg, "%d,%d,%d,%d,%d,%d", &h[0], &h[1], &h[2], &h[3], &h[4], &h[5]); n != 6 {
			return f.reply("501 Bad PORT") == nil
		}
		for _, x := range h {
			if x < 0 || x > 255 {
				return f.reply("501 Bad PORT") == nil
			}
		}
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte{byte(h[0]), byte(h[1]), byte(h[2]), byte(h[3])}), uint16(h[4]<<8|h[5]))
	} else {
		// |proto|address|port|
		if len(arg) < 2 {
			return f.reply("501 Bad EPRT") == nil
		}
		parts := strings.Split(arg[1:len(arg)-1], arg[:1])
		if len(parts) != 3 {
			return f.reply("501 Bad EPRT") == nil
		}
		a, err1 := netip.ParseAddr(parts[1])
		p, err2 := strconv.ParseUint(parts[2], 10, 16)
		if err1 != nil || err2 != nil {
			return f.reply("501 Bad EPRT") == nil
		}
		ap = netip.AddrPortFrom(a, uint16(p))
	}
	if ap.Addr() != f.cl.addr {
		return f.reply("504 Data connections only to the client's own address") == nil
	}
	f.active = ap
	return f.reply("200 OK") == nil
}

// data opens the data connection set up by PASV/EPSV or PORT/EPRT.
func (f *ftpSess) data() (net.Conn, error) {
	if l := f.pasv; l != nil {
		f.pasv = nil
		type res struct {
			c   net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() {
			c, err := l.Accept()
			ch <- res{c, err}
		}()
		var err error
		select {
		case r := <-ch:
			l.Close()
			if r.err != nil {
				return nil, r.err
			}
			return f.tracked(r.c)
		case <-time.After(ftpDataWait):
			err = errors.New("no data connection")
		case <-f.s.stop:
			err = errors.New("server stopped")
		}
		l.Close()
		go func() { // one accepted just as we gave up
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, err
	}
	if f.active.IsValid() {
		ap := f.active
		f.active = netip.AddrPort{}
		ctx, cancel := context.WithTimeout(context.Background(), ftpDataWait)
		defer cancel()
		go func() {
			select {
			case <-f.s.stop:
				cancel()
			case <-ctx.Done():
			}
		}()
		c, err := f.s.env.IP().DialTCP(ctx, ap, f.cl.local.Addr(), 64)
		if err != nil {
			return nil, err
		}
		return f.tracked(c)
	}
	return nil, errors.New("use PASV, EPSV, PORT or EPRT first")
}

// tracked counts a data connection with the server's connections, so Stop
// closes it (a client that stops reading would block a transfer forever).
func (f *ftpSess) tracked(c net.Conn) (net.Conn, error) {
	if !f.s.track(c) {
		c.Close()
		return nil, errors.New("server stopped")
	}
	return &dataConn{Conn: c, s: f.s}, nil
}

type dataConn struct {
	net.Conn
	s *server
}

func (d *dataConn) Close() error {
	d.s.untrack(d.Conn)
	return d.Conn.Close()
}

func (f *ftpSess) retr(p string) bool {
	s := f.s
	start := time.Now()
	t := Transfer{Time: start, Protocol: "ftp", Client: f.cl.addr.String(), Path: p}
	if f.cl.leased {
		t.ClientID = f.cl.lease.ClientID
	}
	done := func(code int, result string) {
		t.Code, t.Result = code, result
		t.DurationMS = float64(time.Since(start).Microseconds()) / 1000
		s.record(t)
	}
	if s.paused() {
		done(421, "paused")
		f.reply("421 Service not available")
		return false
	}
	cfg := s.config()
	it, err := s.resolve(&cfg, f.cl, p, 0)
	if err != nil {
		f.closeData()
		if errors.Is(err, errNotFound) {
			done(550, "not found")
			return f.reply("550 Not found") == nil
		}
		t.Error = err.Error()
		done(451, "error")
		return f.reply("451 Can't read the file") == nil
	}
	t.Size = it.size
	if !s.wait(it.faults) {
		return false
	}
	if fail := s.failure(f.cl, it); fail != "" {
		f.closeData()
		t.Fault = faultNote(it.faults, fail)
		switch fail {
		case "drop":
			done(0, "dropped")
			return false
		case "unavailable":
			done(421, fail)
			f.reply("421 Service not available")
			return false
		case "error":
			done(451, fail)
			return f.reply("451 Local error") == nil
		}
		done(550, fail)
		return f.reply("550 Not found") == nil
	}
	t.Fault = faultNote(it.faults, "")
	if f.reply(fmt.Sprintf("150 Opening data connection for %s (%d bytes)", path.Base(p), it.size)) != nil {
		return false
	}
	dc, err := f.data()
	if err != nil {
		t.Error = err.Error()
		done(425, "no data connection")
		return f.reply("425 Can't open the data connection") == nil
	}
	n, err := s.send(dc, it)
	dc.Close()
	t.Bytes = n
	switch {
	case err != nil:
		t.Error = err.Error()
		done(426, "aborted")
		return f.reply("426 Transfer aborted") == nil
	case n < it.size:
		done(226, "truncated")
	default:
		t.prov = provisioningOf(it)
		done(226, "ok")
	}
	return f.reply("226 Transfer complete") == nil
}

// list sends the names (NLST) or a long listing (LIST) of what's served
// in the current directory (or arg's).
func (f *ftpSess) list(names bool, arg string) bool {
	dir := f.cwd
	if arg != "" && !strings.HasPrefix(arg, "-") {
		dir = f.abs(arg)
	}
	cfg := f.s.config()
	var lines []string
	seen := map[string]bool{}
	for _, fs := range f.s.files(cfg) {
		rp, ok := f.s.renderPath(&cfg, f.cl, f.s.varsFor(&cfg, f.cl), fs.Path, 0)
		if !ok {
			continue
		}
		p := cleanPath(rp)
		if path.Dir(p) != dir {
			continue
		}
		name := path.Base(p)
		if seen[name] {
			continue
		}
		seen[name] = true
		if names {
			lines = append(lines, name)
		} else {
			lines = append(lines, fmt.Sprintf("-r--r--r-- 1 clabgen clabgen %12d Jan  1 00:00 %s", fs.Size, name))
		}
	}
	if f.reply("150 Here comes the listing") != nil {
		return false
	}
	dc, err := f.data()
	if err != nil {
		return f.reply("425 Can't open the data connection") == nil
	}
	for _, l := range lines {
		io.WriteString(dc, l+"\r\n")
	}
	dc.Close()
	return f.reply("226 Listing sent") == nil
}

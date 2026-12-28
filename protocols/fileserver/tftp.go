package fileserver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ripnet/clabgen/internal/pkt"
)

// TFTP (RFC 1350), read only, with the blksize (RFC 2348), tsize and
// timeout (RFC 2349) options. Each transfer runs from a port of its own,
// lock-step: a block, its ACK, the next. The file's faults apply as over
// the other protocols; truncate_at ends the transfer early with a short
// block, so the client takes the start of the file for all of it.

const (
	tftpRRQ   = 1
	tftpWRQ   = 2
	tftpDATA  = 3
	tftpACK   = 4
	tftpERROR = 5
	tftpOACK  = 6

	tftpErrUndef    = 0
	tftpErrNotFound = 1
	tftpErrAccess   = 2
	tftpErrBadOp    = 4
	tftpErrTID      = 5
	tftpErrOption   = 8

	tftpRetries     = 5
	tftpDefTimeout  = 2 * time.Second
	tftpMaxBlock    = 1428 // a block fits an Ethernet frame over IPv6 too
	tftpDefaultSize = 512
)

// tftpRx is a packet for a transfer.
type tftpRx struct {
	fr   *pkt.Frame
	data []byte
}

type tftpXfer struct {
	s       *server
	port    uint16         // ours
	peer    netip.AddrPort // the client's
	local   netip.Addr
	in      chan tftpRx
	fr      *pkt.Frame // the latest from the client, to reply to
	blksize int
	timeout time.Duration
	block   uint16
	buf     []byte
	sent    int64
}

// rxTFTP takes UDP for the TFTP port and for running transfers; false:
// not TFTP.
func (s *server) rxTFTP(fr *pkt.Frame, u pkt.UDP) bool {
	src, dst, sport, dport, data := u.Src, u.Dst, u.SrcPort, u.DstPort, u.Payload
	s.mu.Lock()
	on, port := s.cfg.TFTP, s.cfg.tftpPort()
	x := s.tftpX[dport]
	s.mu.Unlock()
	if !on {
		return false
	}
	peer := netip.AddrPortFrom(src, sport)
	switch {
	case x != nil:
		if x.peer != peer {
			// Not the client this port serves (RFC 1350: an unknown TID).
			s.sendUDP(fr, dst, peer, dport, tftpError(tftpErrTID, "unknown transfer ID"))
			return true
		}
		select {
		case x.in <- tftpRx{fr: replyTo(fr), data: append([]byte(nil), data...)}:
		default:
		}
		return true
	case dport == port:
		s.tftpRequest(fr, dst, peer, data)
		return true
	}
	return false
}

// tftpRequest starts a transfer for an RRQ.
func (s *server) tftpRequest(fr *pkt.Frame, local netip.Addr, peer netip.AddrPort, data []byte) {
	if len(data) < 2 {
		return
	}
	op := binary.BigEndian.Uint16(data)
	port := s.cfgPort()
	if op == tftpWRQ {
		s.count("tftp_write_refused")
		s.sendUDP(fr, local, peer, port, tftpError(tftpErrAccess, "read only"))
		return
	}
	if op != tftpRRQ {
		s.sendUDP(fr, local, peer, port, tftpError(tftpErrBadOp, "expected a read request"))
		return
	}
	fields := strings.Split(string(bytes.TrimRight(data[2:], "\x00")), "\x00")
	if len(fields) < 2 {
		s.sendUDP(fr, local, peer, port, tftpError(tftpErrBadOp, "malformed request"))
		return
	}
	s.mu.Lock()
	for _, x := range s.tftpX {
		if x.peer == peer { // the client sent its request again
			s.mu.Unlock()
			return
		}
	}
	x := &tftpXfer{s: s, peer: peer, local: local, in: make(chan tftpRx, 16), fr: replyTo(fr), blksize: tftpDefaultSize, timeout: tftpDefTimeout}
	for {
		x.port = uint16(49152 + rand.IntN(16384))
		if s.tftpX[x.port] == nil {
			break
		}
	}
	select {
	case <-s.stop:
		s.mu.Unlock()
		return
	default:
	}
	s.tftpX[x.port] = x
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.tftpX, x.port)
			s.mu.Unlock()
		}()
		x.run(fields[0], fields[2:])
	}()
}

func (s *server) cfgPort() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.tftpPort()
}

// run serves the file named; opts are the request's option names and values.
func (x *tftpXfer) run(name string, opts []string) {
	s := x.s
	c := s.clientOf("tftp", x.peer, netip.AddrPortFrom(x.local, s.cfgPort()))
	start := time.Now()
	t := Transfer{Time: start, Protocol: "tftp", Client: c.addr.String(), Path: cleanPath(name)}
	if c.leased {
		t.ClientID = c.lease.ClientID
	}
	done := func(code int, result string) {
		t.Code, t.Result, t.Bytes = code, result, x.sent
		t.DurationMS = float64(time.Since(start).Microseconds()) / 1000
		s.record(t)
	}
	fail := func(code int, msg, result string) {
		x.send(tftpError(code, msg))
		done(code, result)
	}
	if s.paused() {
		fail(tftpErrUndef, "paused", "paused")
		return
	}
	cfg := s.config()
	it, err := s.resolve(&cfg, c, name, 0)
	if err != nil {
		if errors.Is(err, errNotFound) {
			fail(tftpErrNotFound, "file not found", "not found")
			return
		}
		t.Error = err.Error()
		fail(tftpErrUndef, "can't read the file", "error")
		return
	}
	t.Size = it.size
	if !s.wait(it.faults) {
		return
	}
	if f := s.failure(c, it); f != "" {
		t.Fault = faultNote(it.faults, f)
		switch f {
		case "drop":
			done(0, "dropped")
		case "not-found":
			fail(tftpErrNotFound, "file not found", f)
		case "unavailable":
			fail(tftpErrUndef, "server busy", f)
		default:
			fail(tftpErrUndef, "server error", f)
		}
		return
	}
	t.Fault = faultNote(it.faults, "")

	// Options: answered in an OACK, which the client ACKs as block 0.
	var oack []string
	for i := 0; i+1 < len(opts); i += 2 {
		name, val := strings.ToLower(opts[i]), opts[i+1]
		n, err := strconv.Atoi(val)
		switch {
		case name == "blksize" && err == nil && n >= 8:
			x.blksize = min(n, tftpMaxBlock)
			oack = append(oack, name, strconv.Itoa(x.blksize))
		case name == "tsize" && err == nil:
			oack = append(oack, name, strconv.FormatInt(it.size, 10))
		case name == "timeout" && err == nil && n >= 1 && n <= 255:
			x.timeout = time.Duration(n) * time.Second
			oack = append(oack, name, val)
		}
	}
	if len(oack) > 0 {
		p := []byte{0, tftpOACK}
		for _, o := range oack {
			p = append(append(p, o...), 0)
		}
		if err := x.exchange(p, 0); err != nil {
			t.Error = err.Error()
			done(0, "aborted")
			return
		}
	}
	x.buf = make([]byte, 0, x.blksize)
	_, err = s.send(x, it)
	if err == nil {
		err = x.finish()
	}
	switch {
	case err != nil:
		t.Error = err.Error()
		done(0, "aborted")
	case x.sent < it.size:
		done(0, "truncated")
	default:
		t.prov = provisioningOf(it)
		done(0, "ok")
	}
}

// Write takes the file's bytes, sending each full block.
func (x *tftpXfer) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), x.blksize-len(x.buf))
		x.buf = append(x.buf, p[:k]...)
		p, n = p[k:], n+k
		if len(x.buf) == x.blksize {
			if err := x.data(); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// finish sends the last block: shorter than blksize, empty if need be.
func (x *tftpXfer) finish() error { return x.data() }

// data sends the buffered block and waits for its ACK.
func (x *tftpXfer) data() error {
	x.block++ // wraps to 0 after 65535, as most clients expect
	p := append([]byte{0, tftpDATA, byte(x.block >> 8), byte(x.block)}, x.buf...)
	if err := x.exchange(p, x.block); err != nil {
		return err
	}
	x.sent += int64(len(x.buf))
	x.buf = x.buf[:0]
	return nil
}

// exchange sends p until the client ACKs block, retrying on timeouts.
func (x *tftpXfer) exchange(p []byte, block uint16) error {
	for try := 0; try <= tftpRetries; try++ {
		x.send(p)
		timer := time.NewTimer(x.timeout)
		for waiting := true; waiting; {
			select {
			case <-x.s.stop:
				timer.Stop()
				return errors.New("server stopped")
			case <-timer.C:
				waiting = false
			case r := <-x.in:
				x.fr = r.fr
				if len(r.data) < 4 {
					continue
				}
				switch binary.BigEndian.Uint16(r.data) {
				case tftpACK:
					if binary.BigEndian.Uint16(r.data[2:]) == block {
						timer.Stop()
						return nil
					}
					// An old ACK (a duplicate): ignored, not answered.
				case tftpERROR:
					timer.Stop()
					msg := string(bytes.TrimRight(r.data[4:], "\x00"))
					if binary.BigEndian.Uint16(r.data[2:]) == tftpErrOption {
						return errors.New("client refused the options: " + msg)
					}
					return errors.New("client error: " + msg)
				}
			}
		}
		x.s.count("tftp_retransmits")
	}
	x.s.count("tftp_timeouts")
	return errors.New("no answer from the client")
}

func (x *tftpXfer) send(p []byte) { x.s.sendUDP(x.fr, x.local, x.peer, x.port, p) }

// replyTo keeps what answering a frame takes (its sender, and the VPN it
// came in), as the frame itself isn't ours to keep.
func replyTo(fr *pkt.Frame) *pkt.Frame {
	return &pkt.Frame{Src: fr.Src, Labels: append([]uint32(nil), fr.Labels...)}
}

func tftpError(code int, msg string) []byte {
	return append(append([]byte{0, tftpERROR, byte(code >> 8), byte(code)}, msg...), 0)
}

// sendUDP answers fr (from the client, or its router) with a UDP packet.
func (s *server) sendUDP(fr *pkt.Frame, src netip.Addr, dst netip.AddrPort, sport uint16, data []byte) {
	et, b := pkt.EncodeUDP(src, dst, sport, 64, data)
	if err := s.env.IP().Reply(fr, dst.Addr(), et, b); err != nil {
		s.count("tftp_tx_errors")
	}
}

// HandleRx takes UDP to the device for TFTP.
func (s *server) HandleRx(fr *pkt.Frame) {
	if fr.Dst.IsMulticast() {
		return
	}
	u, ok := pkt.DecodeUDP(fr)
	if !ok || !s.env.IP().IsLocalRx(fr, u.Dst) {
		return
	}
	s.rxTFTP(fr, u)
}

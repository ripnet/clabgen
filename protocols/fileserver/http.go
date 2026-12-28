package fileserver

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ripnet/clabgen/internal/ipstack"
)

type connKey struct{}

// serveHTTP answers GET and HEAD on l until it closes.
func (s *server) serveHTTP(l net.Listener) {
	hs := &http.Server{
		Handler:           http.HandlerFunc(s.handleHTTP),
		ReadHeaderTimeout: 30 * time.Second,
		ConnContext:       func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) },
		ConnState: func(c net.Conn, st http.ConnState) {
			switch st {
			case http.StateNew:
				// Counted until the connection ends, so Stop waits for its handler.
				s.wg.Add(1)
				if !s.track(c) {
					c.Close()
				}
			case http.StateClosed, http.StateHijacked:
				s.untrack(c)
				s.wg.Done()
			}
		},
		ErrorLog: log.New(tlsErrors{s}, "", 0), // a client refusing the certificate: logged as a failed transfer
	}
	go func() {
		<-s.stop
		hs.Close()
	}()
	hs.Serve(l)
}

func (s *server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	var remote, local netip.AddrPort
	if conn != nil {
		remote, local = ipstack.AddrPortOf(conn.RemoteAddr()), ipstack.AddrPortOf(conn.LocalAddr())
	}
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	c := s.clientOf(proto, remote, local)
	start := time.Now()
	t := Transfer{Time: start, Protocol: proto, Client: c.addr.String(), Path: cleanPath(r.URL.Path)}
	if c.leased {
		t.ClientID = c.lease.ClientID
	}
	done := func(code int, result string) {
		t.Code, t.Result = code, result
		t.DurationMS = float64(time.Since(start).Microseconds()) / 1000
		s.record(t)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "read only", http.StatusMethodNotAllowed)
		done(http.StatusMethodNotAllowed, "method "+r.Method)
		return
	}
	if s.paused() {
		http.Error(w, "paused", http.StatusServiceUnavailable)
		done(http.StatusServiceUnavailable, "paused")
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	it, err := s.resolve(&cfg, c, r.URL.Path, 0)
	if err != nil {
		code := http.StatusNotFound
		if !errors.Is(err, errNotFound) {
			code = http.StatusInternalServerError
			t.Error = err.Error()
		}
		http.Error(w, http.StatusText(code), code)
		if code == http.StatusNotFound {
			done(code, "not found")
		} else {
			done(code, "error")
		}
		return
	}
	t.Size = it.size
	if !s.wait(it.faults) {
		return
	}
	if fail := s.failure(c, it); fail != "" {
		t.Fault = faultNote(it.faults, fail)
		code := map[string]int{"not-found": http.StatusNotFound, "error": http.StatusInternalServerError, "unavailable": http.StatusServiceUnavailable}[fail]
		if fail == "drop" {
			if hj, ok := w.(http.Hijacker); ok {
				if hc, _, err := hj.Hijack(); err == nil {
					hc.Close()
				}
			}
			done(0, "dropped")
			return
		}
		http.Error(w, http.StatusText(code), code)
		done(code, fail)
		return
	}
	t.Fault = faultNote(it.faults, "")
	w.Header().Set("Content-Length", strconv.FormatInt(it.size, 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		t.Method = http.MethodHead
		done(http.StatusOK, "ok")
		return
	}
	n, err := s.send(w, it)
	t.Bytes = n
	switch {
	case err != nil:
		t.Error = err.Error()
		done(http.StatusOK, "aborted")
	case n < it.size:
		// Truncated: close so the client sees a short body.
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if hc, _, err := hj.Hijack(); err == nil {
				hc.Close()
			}
		}
		done(http.StatusOK, "truncated")
	default:
		t.prov = provisioningOf(it)
		done(http.StatusOK, "ok")
	}
}

// tlsErrors takes net/http's log of failed TLS handshakes ("http: TLS
// handshake error from ADDR: ERR") into the transfer log: a client that
// refused the certificate makes no request, and would leave no trace.
type tlsErrors struct{ s *server }

var tlsHandshakeErr = regexp.MustCompile(`TLS handshake error from (\S+): (.*)`)

func (l tlsErrors) Write(b []byte) (int, error) {
	m := tlsHandshakeErr.FindSubmatch(bytes.TrimSpace(b))
	if m == nil {
		return len(b), nil
	}
	ap, err := netip.ParseAddrPort(string(m[1]))
	if err != nil {
		return len(b), nil
	}
	msg := string(m[2])
	if strings.HasSuffix(msg, "EOF") {
		return len(b), nil // closed before a hello: a probe, not a client refusing anything
	}
	c := l.s.clientOf("https", ap, netip.AddrPort{})
	t := Transfer{Time: time.Now(), Protocol: "https", Client: c.addr.String(), Result: "tls: " + tlsReason(msg), Error: msg}
	if c.leased {
		t.ClientID = c.lease.ClientID
	}
	l.s.record(t)
	return len(b), nil
}

// tlsReason says in words what a handshake error means.
func tlsReason(msg string) string {
	switch {
	case strings.Contains(msg, "bad certificate"), strings.Contains(msg, "unknown certificate"), strings.Contains(msg, "certificate expired"),
		strings.Contains(msg, "certificate revoked"), strings.Contains(msg, "unknown certificate authority"), strings.Contains(msg, "certificate unknown"):
		return "the client refused the certificate"
	case strings.Contains(msg, "no cipher suite"), strings.Contains(msg, "handshake failure"):
		return "no cipher suite in common"
	case strings.Contains(msg, "protocol version"):
		return "no TLS version in common"
	}
	return "handshake failed"
}

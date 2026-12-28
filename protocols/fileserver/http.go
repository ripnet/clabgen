package fileserver

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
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
		ErrorLog: log.New(io.Discard, "", 0), // failed handshakes are logged as transfers by tlsListener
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
	case strings.HasSuffix(msg, "EOF"), strings.Contains(msg, "connection reset"):
		return "the client hung up in the handshake: it didn't accept the certificate"
	}
	return "handshake failed"
}

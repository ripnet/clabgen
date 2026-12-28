// Package ntp is an NTP server (RFC 5905, server mode) on a device: the
// time a router in zero touch provisioning sets its clock from (its DHCP
// lease names the server, option 42 or 56) before it checks a certificate,
// and for any lab that wants a time source. It answers with the agent's
// clock. Faults: an offset, a server that says it isn't synchronized, no
// answer.
package ntp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/ripnet/clabgen/internal/pkt"
	"github.com/ripnet/clabgen/internal/protocol"
)

const TypeName = "ntp-server"

func init() { protocol.Register(serverType{}) }

const port = 123

// Config is an NTP server's config.
type Config struct {
	Stratum uint8  `json:"stratum,omitempty" jsonschema:"minimum=1,maximum=15,description=Stratum it says it is at (1: a reference clock). Default 1"`
	RefID   string `json:"refid,omitempty" jsonschema:"maxLength=4,description=Reference ID at stratum 1 (up to four letters). Default LOCL"`

	OffsetMS       int64 `json:"offset_ms,omitempty" jsonschema_description:"Send the time off by this much (ms; negative: behind): a server with the wrong time" jsonschema_extras:"x-group=Faults"`
	Unsynchronized bool  `json:"unsynchronized,omitempty" jsonschema_description:"Say it isn't synchronized (leap indicator 3, stratum 16): clients should not set their clock from it" jsonschema_extras:"x-group=Faults"`
}

func (c *Config) Validate() error {
	if c.Stratum > 15 {
		return errors.New("stratum must be 1-15")
	}
	if len(c.RefID) > 4 {
		return errors.New("refid: at most four characters")
	}
	return nil
}

type PauseArgs struct {
	Seconds uint32 `json:"seconds" jsonschema:"description=How long to stop answering (0: until resume)"`
}

type serverType struct{}

func (serverType) Name() string { return TypeName }
func (serverType) Description() string {
	return "NTP server: the agent's time to clients (routers in zero touch provisioning before HTTPS), with an offset or unsynchronized as faults"
}
func (serverType) NewConfig() any       { return &Config{Stratum: 1} }
func (serverType) EtherTypes() []uint16 { return []uint16{pkt.EtherTypeIPv4, pkt.EtherTypeIPv6} }
func (serverType) Actions() []protocol.Action {
	return []protocol.Action{
		{Name: "pause", Description: "Stop answering (a server gone)", NewArgs: func() any { return &PauseArgs{} }},
		{Name: "resume", Description: "Answer again"},
		{Name: "clear", Description: "Forget the clients and the counters"},
	}
}

func (serverType) Start(env protocol.Env, c any) (protocol.Session, error) {
	if env.IP() == nil {
		return nil, errors.New("the device has no IP stack")
	}
	return &server{env: env, cfg: *c.(*Config), clients: map[netip.Addr]*ClientStatus{}, counters: map[string]uint64{}, started: time.Now()}, nil
}

type server struct {
	env     protocol.Env
	started time.Time

	mu          sync.Mutex
	cfg         Config
	clients     map[netip.Addr]*ClientStatus
	counters    map[string]uint64
	pausedUntil time.Time
}

// Reconfigure applies everything in place.
func (s *server) Reconfigure(c any) bool {
	s.mu.Lock()
	s.cfg = *c.(*Config)
	s.mu.Unlock()
	return true
}

func (s *server) Stop() {}

// The NTP epoch is 1900; 2208988800 s before Unix's.
const ntpEpochOffset = 2208988800

func ntpTime(t time.Time) uint64 {
	secs := uint64(t.Unix() + ntpEpochOffset)
	frac := uint64(t.Nanosecond()) << 32 / 1e9
	return secs<<32 | frac
}

func (s *server) HandleRx(fr *pkt.Frame) {
	if fr.Dst.IsMulticast() {
		return
	}
	u, ok := pkt.DecodeUDP(fr)
	if !ok || u.DstPort != port || len(u.Payload) < 48 || !s.env.IP().IsLocalRx(fr, u.Dst) {
		return
	}
	rx := fr.RxTime
	if rx.IsZero() {
		rx = time.Now()
	}
	req := u.Payload
	version, mode := req[0]>>3&7, req[0]&7
	s.mu.Lock()
	cfg := s.cfg
	paused := !s.pausedUntil.IsZero() && time.Now().Before(s.pausedUntil)
	c := s.clients[u.Src]
	if c == nil {
		c = &ClientStatus{Client: u.Src.String()}
		s.clients[u.Src] = c
	}
	c.Requests++
	c.Last, c.Version = time.Now(), int(version)
	s.counters["rx_request"]++
	if mode != 3 { // only client requests
		s.counters["rx_ignored"]++
		s.mu.Unlock()
		return
	}
	if paused {
		s.counters["paused"]++
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	off := time.Duration(cfg.OffsetMS) * time.Millisecond
	li, stratum := uint8(0), cfg.Stratum
	if stratum == 0 {
		stratum = 1
	}
	if cfg.Unsynchronized {
		li, stratum = 3, 16
	}
	if version < 1 || version > 4 {
		version = 4
	}
	r := make([]byte, 48)
	r[0] = li<<6 | version<<3 | 4 // server
	r[1] = stratum
	r[2] = req[2]                                // poll, as asked
	r[3] = 0xec                                  // precision 2^-20 s
	binary.BigEndian.PutUint32(r[8:], 1<<16/100) // root dispersion 10 ms
	switch {
	case cfg.Unsynchronized:
		copy(r[12:16], "INIT")
	case stratum == 1:
		copy(r[12:16], refID(cfg.RefID))
	default:
		// A stratum-2+ server names its upstream by IPv4 address: its own here.
		if a, ok := s.env.IP().Source(u.Src); ok && a.Is4() {
			b := a.As4()
			copy(r[12:16], b[:])
		}
	}
	binary.BigEndian.PutUint64(r[16:], ntpTime(s.started.Add(off)))  // reference: when it "synchronized"
	copy(r[24:32], req[40:48])                                       // origin: the client's transmit time
	binary.BigEndian.PutUint64(r[32:], ntpTime(rx.Add(off)))         // receive
	binary.BigEndian.PutUint64(r[40:], ntpTime(time.Now().Add(off))) // transmit
	et, b := pkt.EncodeUDP(u.Dst, netip.AddrPortFrom(u.Src, u.SrcPort), port, 64, r)
	err := s.env.IP().Reply(fr, u.Src, et, b)
	s.mu.Lock()
	if err != nil {
		s.counters["tx_errors"]++
	} else {
		s.counters["tx_reply"]++
		c.Answered++
	}
	s.mu.Unlock()
}

func refID(s string) []byte {
	if s == "" {
		s = "LOCL"
	}
	b := make([]byte, 4)
	copy(b, s)
	return b
}

func (s *server) Action(_ context.Context, name string, args any) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch name {
	case "pause":
		a := args.(*PauseArgs)
		if a.Seconds == 0 {
			s.pausedUntil = time.Now().Add(100 * 365 * 24 * time.Hour)
		} else {
			s.pausedUntil = time.Now().Add(time.Duration(a.Seconds) * time.Second)
		}
	case "resume":
		s.pausedUntil = time.Time{}
	case "clear":
		s.clients, s.counters = map[netip.Addr]*ClientStatus{}, map[string]uint64{}
	default:
		return nil, fmt.Errorf("unknown action %q", name)
	}
	return s.statusLocked(), nil
}

// ClientStatus is one client's requests.
type ClientStatus struct {
	Client   string    `json:"client"`
	Requests uint64    `json:"requests"`
	Answered uint64    `json:"answered"`
	Version  int       `json:"version"`
	Last     time.Time `json:"last"`
}

// Status is an NTP server's status.
type Status struct {
	Time     time.Time         `json:"time"` // what it tells clients now
	Stratum  int               `json:"stratum"`
	OffsetMS int64             `json:"offset_ms,omitempty"`
	Unsync   bool              `json:"unsynchronized,omitempty"`
	Paused   bool              `json:"paused,omitempty"`
	PausedS  float64           `json:"paused_for_s,omitempty"`
	Clients  []ClientStatus    `json:"clients,omitempty"`
	Counters map[string]uint64 `json:"counters"`
}

func (s *server) Status() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *server) statusLocked() Status {
	st := Status{Time: time.Now().Add(time.Duration(s.cfg.OffsetMS) * time.Millisecond).UTC(), Stratum: int(max(s.cfg.Stratum, 1)),
		OffsetMS: s.cfg.OffsetMS, Unsync: s.cfg.Unsynchronized, Counters: make(map[string]uint64, len(s.counters))}
	if st.Unsync {
		st.Stratum = 16
	}
	if !s.pausedUntil.IsZero() && time.Now().Before(s.pausedUntil) {
		st.Paused = true
		if left := time.Until(s.pausedUntil).Seconds(); left < 365*24*3600 {
			st.PausedS = left
		}
	}
	for k, v := range s.counters {
		st.Counters[k] = v
	}
	for _, c := range s.clients {
		st.Clients = append(st.Clients, *c)
	}
	sort.Slice(st.Clients, func(i, j int) bool { return st.Clients[i].Last.After(st.Clients[j].Last) })
	return st
}

// Health implements protocol.Healther.
func (s *server) Health() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pausedUntil.IsZero() && time.Now().Before(s.pausedUntil) {
		return "paused"
	}
	return "serving"
}

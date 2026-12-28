package dhcp

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/ripnet/clabgen/internal/pkt"
	"github.com/ripnet/clabgen/internal/protocol"
)

// Router advertisements from a DHCPv6 server's device, for clients that
// take their default route only from them (DHCPv6 has no router option):
// e.g. SR OS in zero touch provisioning gives up on a DHCPv6 lease with
// no route. The device advertises itself as the default router with the M
// and O flags, and its pools' links as on-link prefixes (no SLAAC).

// raEvery is how often unsolicited advertisements go out.
const raEvery = 60 * time.Second

// raLoop sends an advertisement at start and every raEvery until stop.
func (s *server6) raLoop() {
	t := time.NewTicker(raEvery)
	defer t.Stop()
	for {
		s.sendRA(netip.MustParseAddr("ff02::1"), pkt.MAC{})
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
	}
}

// rxRS answers a router solicitation on the device's link.
func (s *server6) rxRS(f *pkt.Frame) bool {
	h, err := pkt.DecodeIPv6(f.Payload)
	if err != nil || h.NextHeader != pkt.ProtoICMPv6 || len(h.Payload) == 0 || h.Payload[0] != pkt.ICMPv6RouterSol {
		return false
	}
	s.mu.Lock()
	on := s.cfg.RouterAdvertisements
	s.mu.Unlock()
	if on {
		s.count("rx_router_solicitation")
		dst, mac := netip.MustParseAddr("ff02::1"), pkt.MAC{}
		if !h.Src.IsUnspecified() {
			dst, mac = h.Src, f.Src
		}
		s.sendRA(dst, mac)
	}
	return true
}

// sendRA sends an advertisement to dst (at mac; zero: dst's multicast MAC).
func (s *server6) sendRA(dst netip.Addr, mac pkt.MAC) {
	select {
	case <-s.stop:
		return
	default:
	}
	s.mu.Lock()
	if !s.cfg.RouterAdvertisements {
		s.mu.Unlock()
		return
	}
	lifetime := s.cfg.RouterLifetime
	managed := false
	var pio []byte
	for _, p := range s.pools {
		if p.start.IsValid() {
			managed = true
		}
		if !s.onLink(p.link) {
			continue
		}
		o := make([]byte, 32)
		o[0], o[1], o[2], o[3] = 3, 4, byte(p.link.Bits()), 0x80 // on-link, no autonomous
		binary.BigEndian.PutUint32(o[4:], p.valid)
		binary.BigEndian.PutUint32(o[8:], p.preferred)
		a := p.link.Masked().Addr().As16()
		copy(o[16:], a[:])
		pio = append(pio, o...)
	}
	s.mu.Unlock()
	m := make([]byte, 16, 16+8+len(pio))
	m[0], m[4] = pkt.ICMPv6RouterAdv, 64
	m[5] = 0x40 // O: other configuration
	if managed {
		m[5] |= 0x80 // M: addresses by DHCPv6
	}
	binary.BigEndian.PutUint16(m[6:], lifetime)
	devMAC := s.env.Device().MAC()
	m = append(m, 1, 1) // source link-layer address
	m = append(m, devMAC[:]...)
	m = append(m, pio...)
	src := pkt.LinkLocal(devMAC)
	pkt.ICMPv6Checksum(src, dst, m)
	h := pkt.IPv6{NextHeader: pkt.ProtoICMPv6, HopLimit: 255, Src: src, Dst: dst, Payload: m}
	if mac == (pkt.MAC{}) {
		mac = pkt.MulticastMAC(dst)
	}
	if err := s.env.Send(mac, pkt.EtherTypeIPv6, h.Encode(), protocol.SendOpts{}); err != nil {
		s.count("tx_errors")
		return
	}
	s.count("tx_router_advertisement")
}

// onLink: one of the device's addresses is in link. Caller holds mu.
func (s *server6) onLink(link netip.Prefix) bool {
	for _, a := range s.env.IP().Addresses() {
		if link.Contains(a.Addr()) {
			return true
		}
	}
	return false
}

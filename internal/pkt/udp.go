package pkt

import (
	"encoding/binary"
	"net/netip"
)

// UDP is a UDP datagram received by a device.
type UDP struct {
	Src, Dst netip.Addr
	SrcPort  uint16
	DstPort  uint16
	Payload  []byte // aliases the frame
}

// DecodeUDP finds a UDP datagram in an IPv4 or IPv6 frame (unfragmented,
// its checksum right); false if it isn't one.
func DecodeUDP(f *Frame) (UDP, bool) {
	var u UDP
	var b []byte
	switch f.EtherType {
	case EtherTypeIPv4:
		h, err := DecodeIPv4(f.Payload)
		if err != nil || h.Protocol != ProtoUDP || h.FragOff != 0 || h.Flags&IPv4MF != 0 {
			return u, false
		}
		u.Src, u.Dst, b = h.Src, h.Dst, h.Payload
	case EtherTypeIPv6:
		h, err := DecodeIPv6(f.Payload)
		if err != nil || h.NextHeader != ProtoUDP {
			return u, false
		}
		u.Src, u.Dst, b = h.Src, h.Dst, h.Payload
	default:
		return u, false
	}
	if len(b) < 8 {
		return u, false
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if n < 8 || n > len(b) {
		return u, false
	}
	b = b[:n]
	if cs := binary.BigEndian.Uint16(b[6:]); (cs != 0 || u.Dst.Is6()) && Checksum(b, PseudoSum(u.Src, u.Dst, ProtoUDP, len(b))) != 0 {
		return u, false
	}
	u.SrcPort, u.DstPort, u.Payload = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), b[8:]
	return u, true
}

// EncodeUDP builds an IP packet carrying a UDP datagram, and its ethertype.
func EncodeUDP(src netip.Addr, dst netip.AddrPort, sport uint16, ttl uint8, data []byte) (uint16, []byte) {
	u := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], data)
	cs := Checksum(u, PseudoSum(src, dst.Addr(), ProtoUDP, len(u)))
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], cs)
	if src.Is4() {
		h := IPv4{TTL: ttl, Protocol: ProtoUDP, Src: src, Dst: dst.Addr(), Payload: u}
		return EtherTypeIPv4, h.Encode()
	}
	h := IPv6{NextHeader: ProtoUDP, HopLimit: ttl, Src: src, Dst: dst.Addr(), Payload: u}
	return EtherTypeIPv6, h.Encode()
}

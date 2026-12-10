package dhcp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ripnet/clabgen/internal/pkt"
)

// How a client says who it is, as text a person (or a file template)
// can use: a router's serial number rather than its hex.

func printable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// ClientIDText is a DHCPv4 client identifier (option 61) as text: a
// type-0 identifier (RFC 2132 9.14, e.g. an SR OS chassis serial) or a
// printable one as is, a hardware type 1 one as a MAC, else hex.
func ClientIDText(id []byte) string {
	switch {
	case len(id) > 1 && id[0] == 0 && printable(id[1:]):
		return string(id[1:])
	case len(id) == 7 && id[0] == 1:
		return pkt.MAC(id[1:]).String()
	case printable(id):
		return string(id)
	case len(id) == 0:
		return ""
	}
	return "0x" + hex.EncodeToString(id)
}

// DUIDText is a DUID as text: an enterprise DUID's identifier when it is
// printable (SR OS: its serial), a link-layer one's MAC, else hex.
func DUIDText(d []byte) string {
	if len(d) < 2 {
		return "0x" + hex.EncodeToString(d)
	}
	switch binary.BigEndian.Uint16(d) {
	case 2: // DUID-EN: enterprise number, identifier
		if len(d) > 6 && printable(d[6:]) {
			return string(d[6:])
		}
	case 3: // DUID-LL: hardware type, address
		if len(d) == 10 && binary.BigEndian.Uint16(d[2:]) == 1 {
			return pkt.MAC(d[4:]).String()
		}
	case 1: // DUID-LLT: hardware type, time, address
		if len(d) == 14 && binary.BigEndian.Uint16(d[2:]) == 1 {
			return pkt.MAC(d[8:]).String()
		}
	}
	return "0x" + hex.EncodeToString(d)
}

// UserClassText is a DHCPv4 user class (option 77): its instances (RFC
// 3004: a length and the data each), comma-separated; a value that isn't
// in that form (some clients send plain text) as text or hex.
func UserClassText(b []byte) string {
	var parts []string
	for r := b; len(r) > 0; {
		n := int(r[0])
		if n == 0 || 1+n > len(r) {
			return optText(b)
		}
		parts = append(parts, optText(r[1:1+n]))
		r = r[1+n:]
	}
	return strings.Join(parts, ",")
}

// classData6 is the data of a DHCPv6 user or vendor class (RFC 8415 21.15,
// 21.16): instances with a 2-byte length each, comma-separated.
func classData6(b []byte) string {
	var parts []string
	for len(b) > 0 {
		if len(b) < 2 {
			return optText(b)
		}
		n := int(binary.BigEndian.Uint16(b))
		if 2+n > len(b) {
			return optText(b)
		}
		parts = append(parts, optText(b[2:2+n]))
		b = b[2+n:]
	}
	return strings.Join(parts, ",")
}

// VendorClass6Text is a DHCPv6 vendor class: its data, after the
// enterprise number.
func VendorClass6Text(b []byte) string {
	if len(b) < 4 {
		return optText(b)
	}
	return classData6(b[4:])
}

// UserClass6Text is a DHCPv6 user class.
func UserClass6Text(b []byte) string { return classData6(b) }

// ParamListText is a DHCPv4 parameter request list (option 55) or a
// DHCPv6 option request (2-byte codes, wide true).
func ParamListText(b []byte, wide bool) string {
	var parts []string
	if wide {
		for i := 0; i+1 < len(b); i += 2 {
			parts = append(parts, fmt.Sprint(binary.BigEndian.Uint16(b[i:])))
		}
	} else {
		for _, c := range b {
			parts = append(parts, fmt.Sprint(c))
		}
	}
	return strings.Join(parts, " ")
}

package ipstack

import (
	"net"
	"testing"
)

// A closed connection's address (nil, or a nil *net.TCPAddr) is the zero AddrPort, not a panic.
func TestAddrPortOfNil(t *testing.T) {
	var tcp *net.TCPAddr
	for _, a := range []net.Addr{nil, tcp} {
		if ap := AddrPortOf(a); ap.IsValid() {
			t.Fatalf("%v: %v", a, ap)
		}
	}
	if ap := AddrPortOf(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 80}); ap.String() != "192.0.2.1:80" && ap.String() != "[::ffff:192.0.2.1]:80" {
		t.Fatal(ap)
	}
}

// Package leasebook lets the protocols that hand out addresses (DHCP
// servers) say who holds an address, so others (a file server) can tell
// which client a connection comes from: its client ID, MAC and the classes
// it sent.
package leasebook

import (
	"net/netip"
	"sync"
	"time"
)

// Client is what a lease says about the client holding an address.
type Client struct {
	Address     netip.Addr
	ClientID    string // as text when it is (a serial number), else hex
	MAC         string
	Hostname    string
	VendorClass string
	UserClass   string
	Server      string    // the protocol instance that leased it
	State       string    // offered, bound, released, …
	Bound       time.Time // when it was last granted afresh (zero: never bound)
	BootFile    string    // the boot file (URL) its pool gives
}

// Provider answers for the addresses it leased: ok false when it didn't
// lease addr.
type Provider func(addr netip.Addr) (Client, bool)

// Lister lists the leases a provider holds.
type Lister func() []Client

type entry struct {
	device any
	p      Provider
	list   Lister
}

var (
	mu        sync.RWMutex
	providers = map[*entry]struct{}{}
)

// Register adds a provider for leases given from a device, until release
// is called. device identifies the device: its IP stack (protocol.Env.IP),
// which is its own even when several agents share a process (tests).
// list (may be nil) lists its leases, for List.
func Register(device any, p Provider, list Lister) (release func()) {
	e := &entry{device, p, list}
	mu.Lock()
	providers[e] = struct{}{}
	mu.Unlock()
	return func() {
		mu.Lock()
		delete(providers, e)
		mu.Unlock()
	}
}

// Lookup finds who holds addr, asking the providers on device first.
func Lookup(device any, addr netip.Addr) (Client, bool) {
	addr = addr.Unmap()
	mu.RLock()
	var same, other []Provider
	for e := range providers {
		if e.device == device {
			same = append(same, e.p)
		} else {
			other = append(other, e.p)
		}
	}
	mu.RUnlock()
	for _, p := range append(same, other...) {
		if c, ok := p(addr); ok {
			return c, true
		}
	}
	return Client{}, false
}

// List is every lease of the providers on device, then of the others.
func List(device any) []Client {
	mu.RLock()
	var same, other []Lister
	for e := range providers {
		switch {
		case e.list == nil:
		case e.device == device:
			same = append(same, e.list)
		default:
			other = append(other, e.list)
		}
	}
	mu.RUnlock()
	var out []Client
	for _, l := range append(same, other...) {
		out = append(out, l()...)
	}
	return out
}

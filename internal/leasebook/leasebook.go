// Package leasebook lets the protocols that hand out addresses (DHCP
// servers) say who holds an address, so others (a file server) can tell
// which client a connection comes from: its client ID, MAC and the classes
// it sent.
package leasebook

import (
	"net/netip"
	"sync"
)

// Client is what a lease says about the client holding an address.
type Client struct {
	Address     netip.Addr
	ClientID    string // as text when it is (a serial number), else hex
	MAC         string
	Hostname    string
	VendorClass string
	UserClass   string
	Server      string // the protocol instance that leased it
}

// Provider answers for the addresses it leased: ok false when it didn't
// lease addr.
type Provider func(addr netip.Addr) (Client, bool)

type entry struct {
	device any
	p      Provider
}

var (
	mu        sync.RWMutex
	providers = map[*entry]struct{}{}
)

// Register adds a provider for leases given from a device, until release
// is called. device identifies the device: its IP stack (protocol.Env.IP),
// which is its own even when several agents share a process (tests).
func Register(device any, p Provider) (release func()) {
	e := &entry{device, p}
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

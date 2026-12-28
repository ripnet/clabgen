package fileserver

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ripnet/clabgen/internal/ipstack"
)

// HTTPS: the HTTP server behind TLS. Keys are RSA, and TLS 1.2's RSA key
// exchange is offered besides the usual suites: SR OS in ZTP (25.3) offers
// nothing else (AES-CBC with RSA key exchange, RSA signatures only). Without a certificate of its own the
// server makes a CA when it starts and issues itself a certificate from it
// for each of its addresses a client connects to (the client trusts the CA:
// fetch it from ca_file, over HTTP). Generated certificates are valid from
// 2000 to 2099, as a router in ZTP has no idea of the time. tls_fault
// issues a bad certificate instead, to see that the client refuses it.

// The TLS faults.
const (
	tlsExpired   = "expired"    // valid in 2000 only
	tlsWrongName = "wrong-name" // for another name, not the address connected to
	tlsUntrusted = "untrusted"  // self-signed, not from the CA
	tlsRevoked   = "revoked"    // from the CA, but on its CRL
)

// revokedSerial is the serial of every certificate issued with the revoked
// fault: the CRL lists it, always (it names no other certificate).
var revokedSerial = big.NewInt(0x7265766f6b6564) // "revoked"

type tlsState struct {
	own *tls.Certificate // cert and key from files: served as they are

	ca     *x509.Certificate
	caKey  crypto.Signer
	caPEM  []byte
	crlDER []byte // the CA's CRL, revoking revokedSerial
	leafMu sync.Mutex
	leaves map[string]*tls.Certificate // by address, names and fault
}

var (
	certFrom = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	certTo   = time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
)

func newTLS(cfg *Config, name string) (*tlsState, error) {
	t := &tlsState{leaves: map[string]*tls.Certificate{}}
	if cfg.Cert != "" {
		c, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			return nil, fmt.Errorf("cert and key: %w", err)
		}
		t.own = &c
		return t, nil
	}
	if cfg.CACert != "" {
		if err := t.loadCA(cfg.CACert, cfg.CAKey); err == nil {
			return t, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	if err := t.makeCA(name); err != nil {
		return nil, err
	}
	if cfg.CACert != "" {
		// Kept for the next start: a router trusting it keeps trusting it.
		if err := t.saveCA(cfg.CACert, cfg.CAKey); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *tlsState) makeCA(name string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{Organization: []string{"clabgen"}, CommonName: "clabgen file server CA (" + name + ")"},
		NotBefore:             certFrom,
		NotAfter:              certTo,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	t.ca, _ = x509.ParseCertificate(der)
	t.caKey = key
	t.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return t.makeCRL()
}

// makeCRL signs the CA's CRL (DER): SR OS in ZTP wants one with its trust
// anchor, and won't take the server's certificate without it. Valid from
// 2000 to 2099, as the certificates are.
func (t *tlsState) makeCRL() error {
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                certFrom,
		NextUpdate:                certTo,
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: revokedSerial, RevocationTime: certFrom}},
	}, t.ca, t.caKey)
	if err != nil {
		return fmt.Errorf("crl: %w", err)
	}
	t.crlDER = der
	return nil
}

// loadCA reads a CA and its key (PEM); fs.ErrNotExist when neither is there.
func (t *tlsState) loadCA(certFile, keyFile string) error {
	cb, cerr := os.ReadFile(certFile)
	kb, kerr := os.ReadFile(keyFile)
	switch {
	case errors.Is(cerr, fs.ErrNotExist) && errors.Is(kerr, fs.ErrNotExist):
		return fs.ErrNotExist
	case cerr != nil:
		return fmt.Errorf("ca_cert: %v (ca_key is there)", cerr)
	case kerr != nil:
		return fmt.Errorf("ca_key: %v (ca_cert is there)", kerr)
	}
	pair, err := tls.X509KeyPair(cb, kb)
	if err != nil {
		return fmt.Errorf("ca_cert and ca_key: %w", err)
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("ca_cert: %w", err)
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok || !ca.IsCA {
		return errors.New("ca_cert must be a CA certificate")
	}
	t.ca, t.caKey = ca, key
	t.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	return t.makeCRL()
}

func (t *tlsState) saveCA(certFile, keyFile string) error {
	kb, err := x509.MarshalPKCS8PrivateKey(t.caKey)
	if err != nil {
		return err
	}
	for _, f := range []string{certFile, keyFile} {
		if err := mkdirOwned(filepath.Dir(f)); err != nil {
			return err
		}
	}
	if err := writeOwned(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return fmt.Errorf("ca_key: %w", err)
	}
	if err := writeOwned(certFile, t.caPEM, 0o644); err != nil {
		return fmt.Errorf("ca_cert: %w", err)
	}
	return nil
}

// The agent runs as root, and the topology folder is the user's: what it
// makes there belongs to the folder's owner, so they can change or delete it.

// mkdirOwned makes dir and the folders above it, each owned as its parent.
func mkdirOwned(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := mkdirOwned(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	chownAsParent(dir)
	return nil
}

func writeOwned(name string, b []byte, mode fs.FileMode) error {
	if err := os.WriteFile(name, b, mode); err != nil {
		return err
	}
	chownAsParent(name)
	return nil
}

func chownAsParent(name string) {
	fi, err := os.Stat(filepath.Dir(name))
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		os.Chown(name, int(st.Uid), int(st.Gid)) // not root: can't, and needn't
	}
}

func (t *tlsState) caSHA256() string {
	if t.ca == nil {
		return ""
	}
	sum := sha256.Sum256(t.ca.Raw)
	return hex.EncodeToString(sum[:])
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	return n
}

// certificate is what the server shows a client that connected to local.
func (t *tlsState) certificate(local netip.Addr, names []string, fault string) (*tls.Certificate, error) {
	if t.own != nil {
		return t.own, nil
	}
	key := local.String() + "|" + strings.Join(names, ",") + "|" + fault
	t.leafMu.Lock()
	defer t.leafMu.Unlock()
	if c := t.leaves[key]; c != nil {
		return c, nil
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{Organization: []string{"clabgen"}, CommonName: local.String()},
		NotBefore:    certFrom,
		NotAfter:     certTo,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{local.AsSlice()},
		DNSNames:     names,
	}
	parent, signer := t.ca, t.caKey
	switch fault {
	case tlsExpired:
		tmpl.NotAfter = time.Date(2000, 12, 31, 0, 0, 0, 0, time.UTC)
	case tlsWrongName:
		tmpl.Subject.CommonName = "wrong-name.invalid"
		tmpl.IPAddresses, tmpl.DNSNames = nil, []string{"wrong-name.invalid"}
	case tlsUntrusted:
		parent, signer = tmpl, leafKey
	case tlsRevoked:
		tmpl.SerialNumber = revokedSerial
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &leafKey.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	chain := [][]byte{der}
	if fault != tlsUntrusted {
		chain = append(chain, t.ca.Raw)
	}
	c := &tls.Certificate{Certificate: chain, PrivateKey: leafKey}
	t.leaves[key] = c
	return c, nil
}

// config is the server's TLS config: the certificate picked per connection
// from its local address and the current names and fault.
func (s *server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		CipherSuites: cipherSuites,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			local := ipstack.AddrPortOf(hello.Conn.LocalAddr()).Addr().Unmap()
			s.mu.Lock()
			names, fault := s.cfg.TLSNames, s.cfg.TLSFault
			s.mu.Unlock()
			if !local.IsValid() {
				return nil, errors.New("no local address")
			}
			return s.tls.certificate(local, names, fault)
		},
	}
}

// cipherSuites are Go's TLS 1.2 defaults, then RSA key exchange (left out
// of the defaults, but what SR OS in ZTP asks for).
var cipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

// CAStatus describes the generated CA, or the certificate from files.
type CAStatus struct {
	Subject  string `json:"subject"`
	SHA256   string `json:"sha256"` // of the certificate (DER), as browsers show it
	NotAfter string `json:"not_after"`
	PEM      string `json:"pem,omitempty"` // the generated CA, to trust
	File     string `json:"file,omitempty"`
	CRLFile  string `json:"crl_file,omitempty"`
	Own      bool   `json:"own,omitempty"` // the cert from files, not a generated CA
}

func (t *tlsState) status(cfg *Config) *CAStatus {
	var c *x509.Certificate
	if t.own != nil {
		c = t.own.Leaf
		if c == nil && len(t.own.Certificate) > 0 {
			c, _ = x509.ParseCertificate(t.own.Certificate[0])
		}
	} else {
		c = t.ca
	}
	if c == nil {
		return nil
	}
	sum := sha256.Sum256(c.Raw)
	st := &CAStatus{Subject: c.Subject.String(), SHA256: hex.EncodeToString(sum[:]), NotAfter: c.NotAfter.Format("2006-01-02"), Own: t.own != nil}
	if t.own == nil {
		st.PEM, st.File, st.CRLFile = string(t.caPEM), cfg.caFile(), cfg.crlFile()
	}
	return st
}

// tlsListener does each connection's handshake itself before net/http
// gets it, to log one that fails after the client's hello as a failed
// transfer: a router refusing the certificate often just hangs up, and
// otherwise leaves no trace.
type tlsListener struct {
	net.Listener
	s    *server
	cfg  *tls.Config
	ch   chan net.Conn
	errc chan error
}

func (s *server) newTLSListener(l net.Listener, cfg *tls.Config) net.Listener {
	tl := &tlsListener{Listener: l, s: s, cfg: cfg, ch: make(chan net.Conn), errc: make(chan error, 1)}
	go tl.loop()
	return tl
}

func (tl *tlsListener) loop() {
	for {
		c, err := tl.Listener.Accept()
		if err != nil {
			tl.errc <- err
			return
		}
		go tl.handshake(c)
	}
}

func (tl *tlsListener) handshake(c net.Conn) {
	if !tl.s.track(c) {
		c.Close()
		return
	}
	defer tl.s.untrack(c)
	remote := ipstack.AddrPortOf(c.RemoteAddr()) // a closed connection has none
	var hello atomic.Bool
	cfg := tl.cfg.Clone()
	get := cfg.GetCertificate
	cfg.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		hello.Store(true)
		return get(h)
	}
	tc := tls.Server(c, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		if hello.Load() {
			tl.s.tlsFailed(remote, err.Error())
		}
		return
	}
	select {
	case tl.ch <- tc:
	case <-tl.s.stop:
		tc.Close()
	}
}

func (tl *tlsListener) Accept() (net.Conn, error) {
	select {
	case c := <-tl.ch:
		return c, nil
	case err := <-tl.errc:
		tl.errc <- err // for the next call
		return nil, err
	}
}

// tlsFailed logs a failed handshake as a transfer.
func (s *server) tlsFailed(remote netip.AddrPort, msg string) {
	c := s.clientOf("https", remote, netip.AddrPort{})
	t := Transfer{Time: time.Now(), Protocol: "https", Client: c.addr.String(), Result: "tls: " + tlsReason(msg), Error: msg}
	if c.leased {
		t.ClientID = c.lease.ClientID
	}
	s.record(t)
}

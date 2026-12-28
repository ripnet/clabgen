# File server

A `file-server` serves files from a device over HTTP, HTTPS, FTP and TFTP:
what a router
fetches in zero touch provisioning (its provisioning file, its config, a
software image), or any other file a lab needs on the far side of the
routers under test. Files are written in the scenario or read from a folder
in the agent's container. Placeholders fill them in per client: the same
URL gives each router its own config, named by the serial number it sent in
its DHCP request. Faults (a slow or failing server, a truncated or corrupt
file) show what the client does when a download goes wrong.

```yaml
devices:
  - {name: srv, port: eth1, addresses: [192.0.2.1/24, "2001:db8::1/64"]}
protocols:
  - name: files
    type: file-server
    device: srv
    config:
      dir: /clab/ztp            # the topology folder is mounted at /clab
      files:
        - path: /ztp/provision.txt
          template: true
          content: |
            download {
                config "cf3:/ztp.cfg" {
                    primary-url "http://{server}/configs/{client_id}.cfg"
                }
            }
```

It listens on port 80 (HTTP) and 21 (FTP) on every address of the device,
IPv4 and IPv6, and on 443 (HTTPS) and 69 (TFTP) when they're turned on.

## Zero touch provisioning

A router in zero touch provisioning (ZTP) asks for an address by DHCP, gets
the URL of a provisioning file with it, fetches that file, then fetches
what it names (its config, images) and reboots into service. With clabgen
as the DHCP server and the file server, the whole of it runs in a lab:

```yaml
protocols:
  - name: dhcp4
    type: dhcp-server
    device: srv
    config:
      lease_time: 4294967295            # infinite: SR OS asks for it
      pools:
        - {subnet: 192.0.2.0/24, start: 192.0.2.100, end: 192.0.2.200, router: 192.0.2.1,
           boot_file: "http://192.0.2.1/ztp/provision.txt"}
  - name: dhcp6
    type: dhcpv6-server
    device: srv
    config:
      router_advertisements: true       # SR OS takes its IPv6 default route only from RAs
      pools:
        - {link: "2001:db8::/64", start: "2001:db8::100", end: "2001:db8::1ff",
           boot_file_url: "http://[2001:db8::1]/ztp/provision.txt"}
  - name: files
    type: file-server
    device: srv
    config:
      dir: /clab/ztp
      files:
        - path: /ztp/provision.txt
          template: true
          content: |
            set {
                timeout {
                    minutes 30
                }
            }
            download {
                config "cf3:/ztp.cfg" {
                    primary-url "http://{server}/configs/{client_id}.cfg"
                    secondary-url "ftp://ztp:ztp@{server}/configs/{client_id}.cfg"
                    verification {
                        hash-algorithm sha256
                        hash-value "{sha256:/configs/{client_id}.cfg}"
                    }
                }
            }
            bof {
                primary-image cf3:/timos/
                primary-config cf3:/ztp.cfg
            }
        - path: /configs/{client_id}.cfg
          template: true
          source: /clab/ztp/router.cfg
      clients:
        - {client_id: NS1234567890, vars: {system_ip: 192.0.2.11, name: pe1}}
        - {client_id: NS1234567891, vars: {system_ip: 192.0.2.12, name: pe2}}
```

Here one template (`router.cfg` in the topology folder, with `{name}` and
`{system_ip}` in it) makes each router's config, and the provisioning file
carries each config's checksum, so the router checks what it downloaded.

The [zero touch provisioning example](examples/provisioning.md) runs this
end to end: a router with no config provisions itself in-band through a
relay.

What an SR OS router does, as seen from clabgen:

- **DHCP**: it sends its chassis serial number as its client ID (option
  61), `NOKIA:<platform>` as its vendor class (60), and
  `<platform>;<release>;ZTP` as its user class (77); in DHCPv6 the serial is
  in its DUID. The DHCP server's lease table shows them, and the serial is
  `{client_id}` to the file server. It asks for an infinite lease.
- **The boot file**: give the whole URL in `boot_file` (option 67). SR OS
  puts option 66 (TFTP server) in front of option 67, so don't set 66 as
  well unless it holds the start of the URL.
- **VLANs**: SR OS tries untagged first, then sends its requests on every
  VLAN at once (VLAN discovery) and takes the first that answers. A
  server device with a VLAN tag answers on that VLAN only.
- **IPv6**: SR OS uses a DHCPv6 lease only once a router advertisement
  gives it a route: set `router_advertisements` on the DHCPv6 server.
- **Downloads**: the provisioning file over HTTP or FTP, the files it names
  over HTTP, HTTPS or FTP, each from its primary URL, then the secondary,
  then the tertiary. The file server's client table shows which router
  fetched what, by serial number.
- **The `bof` block** replaces the router's whole BOF: name the image as
  well as the config. Its values are written to the BOF as they are, so
  no quotes around them.
- **The config** loads at boot whole or not at all: one line the router
  refuses (a plaintext password it finds too simple, say) and it boots its
  default config instead, with nothing to show for it but a line in
  `cf3:/bootlog.txt`.
- **SR-SIM**: an SR-SIM (26.10) in ZTP gets its lease in-band but its
  download never leaves the router. A vSIM goes all the way through.

### Over HTTPS

The provisioning file itself comes over HTTP or FTP; what it names can come
over HTTPS. The router has to trust the server's certificate: the
provisioning file's `import` block has it download the CA and its CRL and
make them a trust anchor, and each HTTPS download names that trust anchor. It also has
to know the time, to check the certificate: it waits for it from the NTP
server its lease names, so add an [NTP server](ntp.md) and the DHCP
server's `ntp` option (42).

```yaml
protocols:
  - name: dhcp4
    type: dhcp-server
    device: srv
    config:
      lease_time: 4294967295
      pools:
        - {subnet: 192.0.2.0/24, start: 192.0.2.100, end: 192.0.2.200, router: 192.0.2.1,
           boot_file: "http://192.0.2.1/ztp/provision.txt", ntp: [192.0.2.1]}
  - {name: ntp, type: ntp-server, device: srv}
  - name: files
    type: file-server
    device: srv
    config:
      https: true
      ca_cert: /clab/ztp/ca.pem         # the CA is kept here: the same one after a restart
      ca_key: /clab/ztp/ca.key
      files:
        - path: /ztp/provision.txt
          template: true
          content: |
            import {
                trust-anchor CLABGEN {
                    cert "cf3:/ca.pem" {
                        format pem
                        primary-url "http://{server}{ca_file}"
                    }
                    crl "cf3:/ca.crl" {
                        format der
                        primary-url "http://{server}{crl_file}"
                    }
                }
            }
            download {
                config "cf3:/ztp.cfg" {
                    primary-url "https://{server}/configs/{client_id}.cfg"
                    primary-trust-anchor CLABGEN
                }
            }
            bof {
                primary-image cf3:/timos/
                primary-config cf3:/ztp.cfg
            }
```

- **The CA**: the server makes one and issues itself a certificate from it
  for whichever of its addresses a client connects to. It serves the CA's
  certificate at `ca_file` (`/ca.pem`, PEM) and its CRL at `crl_file`
  (`/ca.crl`, DER) over every protocol.
- **The CRL**: SR OS won't take the server's certificate without one in
  the trust anchor (the handshake fails with `certificate verify failed`). With `ca_cert`
  and `ca_key` it keeps the CA in those files (made the first time, used
  after): a router that trusts it, in its provisioning or in its config,
  goes on trusting it when the server restarts. Without them a new CA is
  made at every start.
- **In the router's config**: a router in service that fetches over HTTPS
  needs the CA too. `{ca_pem}` puts its certificate into a template;
  `{ca_sha256}` is its fingerprint.
- **Keys**: RSA. SR OS in ZTP (25.3) offers only TLS 1.2 with RSA key
  exchange and AES-CBC, and RSA signatures, so the server accepts those as
  well as the usual suites.
- **Dates**: the certificates are valid from 2000 to 2099, so a router whose
  clock is off still accepts them. `tls_fault` gives it one it should
  refuse.
- **Time**: SR OS logs `Waiting for system time` until its clock is set. If
  its clock is far off, ntpd steps it only after a few minutes of
  consistent answers, so allow for that in a test's timings.

### Following a router through it

The file server's page has a card per router in ZTP, by its serial: its
steps from the lease to the last file its provisioning file names, each
with its time since the lease, and how far it got.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/examples/provisioning-ztp-dark.png">
  <img alt="A router in zero touch provisioning, done on its second attempt: lease, provisioning file, the CA and CRL over HTTP, its config over HTTPS, each ticked with its time; its first attempt failed when it refused the certificate" src="images/examples/provisioning-ztp.png">
</picture>

It's put together from what the agent sees:

- **The lease**: a router whose user class ends in `;ZTP` (SR OS's in ZTP)
  is in ZTP from its lease on, from a DHCP server on the same agent.
- **The provisioning file**: once the router fetches it, the file server
  reads it as it served it to that router: the `download` block's files
  and the trust anchor's `cert` and `crl`, each with its URLs. Those are
  the steps left.
- **Each file**: ticked off when the router fetches it from any of its
  URLs, failed with the reason when a fetch fails. A file whose URLs are on
  another server can't be seen: it's shown, and doesn't hold up the rest.
- **Refused certificates**: a router that refuses the server's certificate
  makes no request; the failed handshake fails the HTTPS step it was on,
  and is in the transfer log too.
- **Done**: every file fetched. SR OS then writes its BOF and reboots into
  its config; when it releases its lease, the card says so.
- **Attempts**: a router fetching its provisioning file again, or getting
  a new lease, starts a new attempt; the card keeps how the last one ended.

What happens inside the router after that, a config it won't load say,
isn't seen: only that it does or doesn't come back (a ping to its
provisioned address, as in the example, shows that). Events `ztp-complete`
(with how long it took) and `ztp-failed` (with the step and why) go to the
event stream.

## Files

Each request is matched against `files` in order, then against `dir`:

| A `files` entry with | serves |
|---|---|
| `content` | the text given |
| `source` | a file in the container (bind-mount it), streamed; placeholders allowed in the name, e.g. `/clab/ztp/{client_id}.cfg` |
| neither | the file at `path` in `dir`: an entry to give that file faults, or to make it a template |

`path` is where it's served: the URL path over HTTP, the path from the root
over FTP (SR OS's `ftp://host/./images/x` is `/images/x`). It may hold
placeholders: `/configs/{client_id}.cfg` serves each client its own file,
and another client gets a 404. Files in `dir` are served under the root,
never anything outside it. Large files (images) are streamed from disk.

## Placeholders

A file with `template: true` has its placeholders filled in for the client
asking. Anything else in braces is left as it is (an SR OS config's own
blocks), and so are unknown names.

| Placeholder | |
|---|---|
| `{client_id}` | the client's ID from its DHCP lease: an SR OS router's serial number; a DHCPv4 type-1 ID or DUID-LL as its MAC. Without a lease, its address |
| `{client_ip}` | the client's address |
| `{mac}`, `{hostname}`, `{vendor_class}`, `{user_class}` | from its DHCP lease |
| `{server_ip}` | the address the client connected to |
| `{server}` | the same, bracketed for IPv6: for URLs |
| `{http_port}`, `{https_port}`, `{ftp_port}`, `{tftp_port}` | the server's ports |
| `{ca_pem}` | with HTTPS, the CA's certificate (PEM): to trust it in a config |
| `{ca_sha256}`, `{ca_file}`, `{crl_file}` | its fingerprint, and where it and its CRL are served |
| `{name}` | a variable: from the client's entry in `clients` (by client ID or address), else from `vars` |
| `{sha256:/path}`, `{md5:/path}` | the checksum of another served file as this client gets it (`/path` may hold placeholders) |
| `{size:/path}` | its size in bytes |

The client's ID comes from the DHCP servers on the agent (either family),
those on the same device first, by the client's address.

## Faults

Faults are set for every file (at the top of the config) or per file (in
its `files` entry, which then replaces the top-level ones for it). They
apply in place: change them while a router is fetching.

| Fault | |
|---|---|
| `delay_ms` | wait before answering |
| `rate_kbps` | send at most this fast: a long download, or one that runs into the client's timeout |
| `fail` | refuse every request: `not-found` (HTTP 404, FTP 550), `error` (500, 451), `unavailable` (503, 421), `drop` (close the connection without an answer) |
| `fail_first` | refuse only each client's first N requests for the file (as `fail` says, default `not-found`), then serve it: does the client try its secondary URL, or again? |
| `truncate_at` | stop after this many bytes and close: the client was promised the whole file |
| `corrupt` | change one byte in the middle: the size is right, the checksum isn't |

`fail_first` counts per client (by ID) and file; the `clear` action starts
the counts over.

Over TFTP, `fail` and `fail_first` answer with a TFTP error (file not found,
or not defined with a message), or not at all for `drop`; `truncate_at`
ends the transfer early with a short block, so the client takes the start
of the file for all of it.

HTTPS has faults of its own, in the certificate (they apply in place):

| `tls_fault` | |
|---|---|
| `expired` | valid in 2000 only |
| `wrong-name` | for another name, not the address connected to |
| `untrusted` | self-signed, not from the CA |
| `revoked` | from the CA, but on its CRL |

The client should refuse each one: the transfer log shows no request,
and the router's log says why.

## Settings

| Setting | Default | |
|---|---|---|
| `http`, `http_port` | true, 80 | serve over HTTP (GET and HEAD) |
| `https`, `https_port` | false, 443 | serve over HTTPS too (TLS 1.2 and 1.3), the same as over HTTP |
| `ca_file`, `crl_file` | `/ca.pem`, `/ca.crl` | where the CA's certificate (PEM) and CRL (DER) are served |
| `ca_cert`, `ca_key` | | keep the CA in these files (PEM): used if they're there, else made and saved there, owned as the folder they're in |
| `cert`, `key` | | or serve this certificate (PEM, its chain included) and key instead, as they are |
| `tls_names` | | host names for the certificate as well as the address (for URLs by name) |
| `ftp`, `ftp_port` | true, 21 | serve over FTP: passive (PASV, EPSV) and active (PORT, EPRT) mode, SIZE, RETR, LIST, NLST; read only |
| `tftp`, `tftp_port` | false, 69 | serve over TFTP (RFC 1350): read only, octet mode, with the `blksize` (up to 1428), `tsize` and `timeout` options; each transfer from a port of its own, retried on timeouts |
| `users` | any | FTP logins (`name`, `password`); without any, every login is accepted |
| `dir` | | a folder of the container to serve under the root |
| `files` | | files, see above |
| `vars` | | variables for every client |
| `clients` | | variables per client: `client_id` (as the lease shows it, or an address) and `vars` |

Changing the protocols, ports or certificate files restarts the server;
everything else applies in place.

## Status

- **Zero touch provisioning**: a card per router, as above.
- **Certificate**: with HTTPS, the CA (its subject, fingerprint, expiry,
  where it and its CRL are served, and its PEM to copy), or the
  certificate from files.
- **Clients**: one row per client address, with its ID from the lease,
  requests, files sent and failed, bytes, and the last file it asked for
  with the result: a router's progress through its provisioning.
- **Files**: what's served, from where, its size, SHA-256 and MD5 (click to
  copy one into a provisioning file) and its faults. A template's content
  is each client's own, so it has no size or checksum here.
- **Transfers**: the last 200 requests, newest first: protocol, path,
  result and reply code, bytes sent of the file's size, time taken and the
  fault applied. An HTTP HEAD (SR OS asks for each file's size before it
  fetches it) shows as such, and doesn't count as a file sent.

Events: `transfer` (a file sent) and `transfer-failed` (with why), each
naming the client and its ID; `ztp-complete` and `ztp-failed`.

## Actions

| Action | |
|---|---|
| `pause` | refuse every request (HTTP 503, FTP 421, a TFTP error), for `seconds` or until `resume` |
| `resume` | serve again |
| `clear` | forget the transfers, the counters, the provisioning progress and the `fail_first` counts |

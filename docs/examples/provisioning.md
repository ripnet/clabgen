# Zero touch provisioning

A Nokia router with no config of its own provisions itself in-band: it
gets an address by DHCP through a relay, fetches a provisioning file, then
the config the file names, and reboots into it. clabgen is the network's
ZTP server: the DHCP server and the [file server](../file-server.md).

What it shows:

- the router's DHCP request as the server sees it: its serial number,
  platform and release, and that it's in ZTP;
- one config template that becomes each router's own config, named by its
  serial number, with its checksum in the provisioning file;
- every file the router fetched, and when;
- a ping to the router's provisioned address, lost until it runs its new
  config;
- the same [over HTTPS](#over-https), from the server's own CA, with an
  NTP server for the router's clock.

The lab is in [`examples/provisioning`](../../examples/provisioning).

## Topology

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-topology-dark.svg">
  <img alt="r1, a Nokia vSIM with no config, connects on 1/1/1 to sr1's 1/1/c1/1 (vlan 127 ZTP, 10.127.0.0/24; vlan 1000 management, 10.100.0.0/24); sr1's 1/1/c2/1 connects to the server agent's eth1 (10.0.200.0/24; the server at 10.0.200.10 runs the DHCP server and the file server). r1's DHCP request is relayed by sr1 to the server, then r1 fetches the provisioning file and its config over HTTP; once r1 reboots into it, the server's ping to 10.100.0.10 is answered." src="../images/examples/provisioning-topology.svg">
</picture>

- **r1** is the router being provisioned: a vSIM ([vrnetlab](https://containerlab.dev/manual/kinds/vr-sros/)),
  an IXR-s. Its uplink `1/1/1` is `eth1`.
- **sr1** is the access router, an SR-SIM: it relays r1's DHCP on vlan 127
  and has r1's management subnet on vlan 1000.
- **server** is a clabgen agent.

> **Why a vSIM:** an SR-SIM (26.10) in ZTP gets its lease in-band but
> never sends its download: the HTTP request doesn't leave the router. A
> vSIM does the whole of it. The SR-SIM is fine as the relay.

To deploy it, add `license: <file>` to the `sr1` and `r1` nodes in
[`provisioning.clab.yml`](../../examples/provisioning/provisioning.clab.yml)
(an SR-SIM and a vSIM license), then:

```sh
cd examples/provisioning && containerlab deploy -t provisioning.clab.yml
```

r1 boots with containerlab's default config. A router fresh from the
factory starts ZTP on its own; this one needs telling. Once it's up,
[`start-ztp.sh`](../../examples/provisioning/start-ztp.sh) logs in, sets
its BOF to auto-boot and reboots it:

```
edit-config bof exclusive
bof auto-boot dhcp ipv4 true ipv6 false management-port false
bof auto-boot dhcp inband vlan 127
commit
admin reboot now
```

```sh
./start-ztp.sh
```

From here it takes the router four to five minutes: a reboot into ZTP, the
lease and the downloads, then another reboot into its new config. SSH
refuses logins while it's in ZTP.

## The router in the middle

[`sr1.partial.txt`](../../examples/provisioning/sr1.partial.txt) puts
r1's two VLANs in two IES interfaces, and relays DHCP from the ZTP one:

```
/configure port 1/1/c1/1 ethernet mode access
/configure port 1/1/c1/1 ethernet encap-type dot1q
/configure router "Base" interface "to-server" port 1/1/c2/1
/configure router "Base" interface "to-server" ipv4 primary address 10.0.200.1 prefix-length 24
/configure service ies "ztp" admin-state enable service-id 127 customer "1"
/configure service ies "ztp" interface "ztp" admin-state enable
/configure service ies "ztp" interface "ztp" sap 1/1/c1/1:127
/configure service ies "ztp" interface "ztp" ipv4 primary address 10.127.0.1 prefix-length 24
/configure service ies "ztp" interface "ztp" ipv4 dhcp admin-state enable server [10.0.200.10] gi-address 10.127.0.1 trusted true
/configure service ies "mgmt" admin-state enable service-id 1000 customer "1"
/configure service ies "mgmt" interface "mgmt" admin-state enable
/configure service ies "mgmt" interface "mgmt" sap 1/1/c1/1:1000
/configure service ies "mgmt" interface "mgmt" ipv4 primary address 10.100.0.1 prefix-length 24
```

## The server

[`server.yml`](../../examples/provisioning/server.yml) is one device with a
[DHCP server](../dhcp.md#zero-touch-provisioning), a
[file server](../file-server.md) and a ping to r1.

### DHCP

One pool, picked by the relay's `giaddr`. `boot_file` (option 67) is the
whole URL of the provisioning file: SR OS puts option 66 in front of it,
so 66 stays unset. SR OS asks for an infinite lease.

<!-- tab: UI -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-form-dhcp-dark.png">
  <img alt="The DHCP server's configuration, pools section: subnet 10.127.0.0/24, start 10.127.0.100, end 10.127.0.199, router 10.127.0.1, boot file http://10.0.200.10/ztp/provision.txt" src="../images/examples/provisioning-form-dhcp.png">
</picture>
<!-- tab: YAML -->
```yaml
devices:
  - {name: server, port: eth1, addresses: [10.0.200.10/24], gateway4: 10.0.200.1}
protocols:
  - name: dhcp4
    type: dhcp-server
    device: server
    config:
      lease_time: 4294967295            # infinite: SR OS asks for it
      pools:
        - {subnet: 10.127.0.0/24, start: 10.127.0.100, end: 10.127.0.199, router: 10.127.0.1,
           boot_file: "http://10.0.200.10/ztp/provision.txt"}
```
<!-- /tabs -->

### Files

Two files. The provisioning file tells the router to download its config,
check it against its SHA-256, and boot from it. The router's config is
`/configs/<serial>.cfg`, made from one template,
[`r1.cfg`](../../examples/provisioning/r1.cfg) in the topology folder,
with `{name}` and `{mgmt_ip}` in it. A second router would be one more
entry in `clients`, by its serial, with its own name and address.

<!-- tab: UI -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-form-files-dark.png">
  <img alt="The file server's configuration, files section: the provisioning file /ztp/provision.txt, a template, its content the download and bof blocks" src="../images/examples/provisioning-form-files.png">
</picture>
<!-- tab: YAML -->
```yaml
  - name: files
    type: file-server
    device: server
    config:
      files:
        - path: /ztp/provision.txt
          template: true
          content: |
            download {
                config "cf3:/ztp.cfg" {
                    primary-url "http://{server}/configs/{client_id}.cfg"
                    verification {
                        hash-algorithm sha256
                        hash-value "{sha256:/configs/{client_id}.cfg}"
                    }
                }
            }
            bof {
                primary-image cf3:/timos/
                primary-config cf3:/ztp.cfg
                static-route 172.20.20.0/24 next-hop 172.31.255.29
            }
        - path: /configs/{client_id}.cfg
          template: true
          source: /clab/r1.cfg
      vars: {name: r1, mgmt_ip: 10.100.0.10}
  - name: ping-r1
    type: icmp
    device: server
    config: {destination: 10.100.0.10, rate: 1, auto_start: true}
```
<!-- /tabs -->

Things SR OS is particular about, found the hard way:

- **The `bof` block replaces the whole BOF.** Name the image as well as the
  config, and anything else the router needs to boot: here the static
  route vrnetlab uses to reach the VM's management port.
- **No quotes in the `bof` block.** Its values go into the BOF as written,
  quotes and all.
- **A config loads whole or not at all.** One line SR OS refuses at boot,
  and it boots its default config instead. A plaintext password it finds
  too simple is enough, so `r1.cfg` has a hashed one.
- **SSH needs its cipher and MAC lists.** A config without them leaves SSH
  offering none, and nobody can log in: `r1.cfg` has the default config's.

## What to look at

The DHCP server's page has r1's lease, released when r1 rebooted into its
config. The client ID is r1's chassis serial number (a vSIM's is `vSIM`),
with its platform as vendor class and `…;ZTP` as user class: a router in
ZTP.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-lease-dark.png">
  <img alt="The DHCP server's page: r1's lease of 10.127.0.100 through relay 10.127.0.1, released, client ID vSIM, vendor class NOKIA:7250 IXR-s, user class 7250 IXR-s;TiMOS-C-25.3.R1;ZTP" src="../images/examples/provisioning-lease.png">
</picture>

The file server's page follows r1 through it, by its serial: its lease,
its provisioning file, then the config that names, ticked off as it
fetches each, with the time since the lease; then the files and each
request (for each file, SR OS asks for its size with a HEAD, then fetches
it).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-files-dark.png">
  <img alt="The file server's page: zero touch provisioning, vSIM done (lease, provisioning file, config cf3:/ztp.cfg, each ticked); client vSIM at 10.127.0.100, last /configs/vSIM.cfg ok; the files /ztp/provision.txt and /configs/{client_id}.cfg; transfers: a HEAD then a GET of /ztp/provision.txt, then of /configs/vSIM.cfg, each 200 ok" src="../images/examples/provisioning-files.png">
</picture>

The ping went unanswered (sr1 answering that 10.100.0.10 is unreachable)
until r1 rebooted into its config: then r1 answers through sr1. Its
longest outage is how long provisioning took, from `start-ztp.sh` (when
its counters were cleared) to r1 in service: a little over four minutes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-ping-dark.png">
  <img alt="The ping-r1 flow's page: 343 of 596 answered, 253 lost in one outage of 253 s, now answered every second" src="../images/examples/provisioning-ping.png">
</picture>

On r1, once it's back: its name is `r1`, and the downloaded config and the
BOF that boots it:

```
show system information
file show cf3:/ztp.cfg
admin show configuration bof
```

To see what the router does when its server misbehaves, give a file
[faults](../file-server.md#faults) and run ZTP again: `fail_first: 2` on
the config, or `corrupt: true`, which the checksum catches. Then
`./start-ztp.sh` again.

## Over HTTPS

[`server-https.yml`](../../examples/provisioning/server-https.yml) is the
same server, with r1's config fetched over HTTPS. To run it, set the
server's scenario to it in `provisioning.clab.yml` before deploying
(`CLABGEN_SCENARIO: server-https.yml`), then `./start-ztp.sh` as before.

Three things change:

- **An NTP server**, and the lease names it (`ntp`, option 42). SR OS won't
  download anything until its clock is set, so it can check the server's
  certificate: its log says `Waiting for system time` until then. ntpd
  sets a clock that's well off only after a few minutes of answers, so
  provisioning takes three or four minutes longer.
- **The CA**: the file server makes one (kept in `ca/` in the topology
  folder, so it's the same after a restart) and serves it at `/ca.pem`,
  with its CRL at `/ca.crl`.
- **The provisioning file** has r1 download the CA and its CRL and trust
  them (an `import` block with a `trust-anchor`), then fetch its config
  over HTTPS from that trust anchor. Without the CRL, SR OS refuses the
  server's certificate.

```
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
        verification {
            hash-algorithm sha256
            hash-value "{sha256:/configs/{client_id}.cfg}"
        }
    }
}
```

The file server's page has the CA, where it and its CRL are served, r1's
steps (the CA and the CRL, then its config over HTTPS), and the transfers.
Here r1's first attempt was refused a certificate (`tls_fault: expired`),
and the fault was cleared before its second:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-https-files-dark.png">
  <img alt="The file server's page: serving http 80, https 443, ftp 21; vSIM done on attempt 2, its first failed at the config when it refused the certificate; the CA, its fingerprint, valid until 2099-12-31, served at /ca.pem and its CRL at /ca.crl; transfers of /ztp/provision.txt, /ca.pem and /ca.crl over HTTP, then /configs/vSIM.cfg over HTTPS" src="../images/examples/provisioning-https-files.png">
</picture>

The NTP server's page has r1 asking for the time:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/examples/provisioning-ntp-dark.png">
  <img alt="The NTP server's page: the time it gives, stratum 1, and client 10.127.0.100 with its requests all answered, NTPv4" src="../images/examples/provisioning-ntp.png">
</picture>

With `tls_fault` set on the file server (`expired`, `wrong-name`,
`untrusted` or `revoked`), r1 refuses the certificate every time, logs
`HTTPS handshake failed (certificate verify failed)`, and tries ZTP again
a minute or so later: clear the fault and the next try goes through.

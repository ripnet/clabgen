# NTP server

An `ntp-server` gives clients the time (NTP, RFC 5905, server mode): the
agent's clock. A router in zero touch provisioning needs it before it
fetches anything over HTTPS: SR OS waits for its clock to be set before it
downloads, so it can check the server's certificate. Its DHCP lease names
the server (the DHCP server's `ntp` option, 42). Faults give the router a
wrong time, or a server it shouldn't trust.

```yaml
devices:
  - {name: srv, port: eth1, addresses: [192.0.2.1/24, "2001:db8::1/64"]}
protocols:
  - {name: ntp, type: ntp-server, device: srv}
  - name: dhcp4
    type: dhcp-server
    device: srv
    config:
      pools:
        - {subnet: 192.0.2.0/24, start: 192.0.2.100, end: 192.0.2.200, ntp: [192.0.2.1]}
```

It answers client requests (mode 3) to the device's addresses on UDP port
123, IPv4 and IPv6, in the version they asked in.

## What it answers

The time, as a stratum 1 server with reference ID `LOCL` (or another
stratum and ID). Its receive timestamp is when the request came in, its
transmit timestamp when the answer goes out, and its root delay is 0, so a
client works out how far off its own clock is from the round trip alone.

A router's clock can be some way off at first. SR OS (ntpd) then sets it
in one step only after it has held that offset for a few minutes: in ZTP
the router logs `Waiting for system time` until then.

## Settings

| Setting | Default | |
|---|---|---|
| `stratum` | 1 | the stratum it says it is at (1 to 15) |
| `refid` | `LOCL` | its reference ID at stratum 1 (up to four letters); at stratum 2 and up, its own address |

### Faults

| Fault | |
|---|---|
| `offset_ms` | send the time off by this much (negative: behind). A router sets its clock wrong: a certificate not yet valid, logs out of order |
| `unsynchronized` | say it isn't synchronized (leap indicator 3, stratum 16, reference ID `INIT`): clients shouldn't set their clock from it |

Settings and faults apply in place.

## Status

The time it gives now, its stratum and faults, and each client: requests,
answers, the NTP version it uses and when it last asked. Counters: requests,
replies, requests ignored (not client mode), requests not answered while
paused.

## Actions

| Action | |
|---|---|
| `pause` | stop answering, for `seconds` or until `resume` |
| `resume` | answer again |
| `clear` | forget the clients and the counters |

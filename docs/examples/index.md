# Examples

Worked labs, each built around a real test: what it shows, the
topology, clabgen's scenarios and the router's configuration, and what
to look at once it's running. Every lab is in the repository's
[`examples`](../../examples) folder, ready to deploy.

| Example | |
|---|---|
| [DHCP subscribers](dhcp.md) | DHCPv4 and DHCPv6 (with prefix delegation) clients behind a Nokia SR-SIM relay, served by a clabgen server; one client, then a group of ten |
| [Zero touch provisioning](provisioning.md) | A Nokia router with no config provisions itself in-band through an SR-SIM relay: its lease, provisioning file and config from a clabgen DHCP and file server |
| [Link failure convergence](convergence.md) | What a link failure costs traffic across a Nokia SR-SIM, with and without BFD, measured side by side |
| [Traffic to BGP routes](bgp-routes.md) | One flow to 100 routes across a Nokia SR-SIM, and a convergence test naming exactly the routes a failure hit |
| [LDP with traffic in the LSPs](ldp.md) | A Nokia SR-SIM pushes labels learned from clabgen onto real traffic, and falls back to IP when they're withdrawn |
| [RSVP-TE fast reroute](rsvp.md) | clabgen signals an LSP through Nokia SR-SIMs, sends into it, and measures what a link failure costs with and without a bypass |
| [L3VPN traffic with learned labels](l3vpn.md) | clabgen is the far PE of a VPN through Nokia SR-SIMs: flows take their labels from the routes received, and answers go back through the VPN |
| [MACsec through Epipes](macsec.md) | clabgen runs MACsec with MKA end to end across two Epipes between Nokia SR-SIMs, at the port level and under a VLAN, and shows what dropping the key exchange or a short MTU does |
| [VLAN tags inside Epipes](wire.md) | A clabgen monitor on a Nokia SR-SIM's port mirror of the core link checks which VLAN tags customer frames and their CCMs carry inside three Epipes (null, dot1q and QinQ SAPs), both ways |
| [TWAMP Light and STAMP](twamp.md) | A Nokia SR-SIM's OAM-PM sessions and link delay measurement answered by a clabgen reflector, whose faults set off the router's delay, loss and unavailability alarms |

#!/usr/bin/env bash
# Put r1 into zero touch provisioning: set its BOF to auto-boot (DHCPv4,
# in-band on vlan 127) and reboot it. Follow it with
#   docker logs -f clab-provisioning-r1
# (SSH refuses logins while the router is in ZTP). Over IPv4: once provisioned,
# its BOF has a route back to the management network for IPv4 only.
#   ./start-ztp.sh [node]   (default: r1; the password from SROS_PASSWORD, default admin)
set -euo pipefail
host=clab-provisioning-${1:-r1}
{
  sleep 2
  for c in "edit-config bof exclusive" \
           "bof auto-boot dhcp ipv4 true ipv6 false management-port false" \
           "bof auto-boot dhcp inband vlan 127" \
           "commit" "quit-config" "admin reboot now"; do
    echo "$c"; sleep 1
  done
  sleep 3
} | timeout 60 sshpass -p "${SROS_PASSWORD:-admin}" ssh -4 -tt -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "admin@$host" | tr -d '\r' | grep -E "MINOR|MAJOR|Error|reboot" || true
echo "$host is rebooting into ZTP: docker logs -f $host"

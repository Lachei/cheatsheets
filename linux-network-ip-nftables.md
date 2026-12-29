# Linux Networking: `ip` & `nftables`

Changes need root and are **lost on reboot** unless persisted (section 6). Examples use `eth0` = WAN, `eth1` = LAN (`192.168.1.0/24`).

## 1. Inspect the current state

```bash
# Interfaces & addresses
ip -br link                       # interfaces: state + MAC (brief)
ip -br addr                       # interfaces: state + IPs (brief)
ip -s link show eth0              # RX/TX counters, errors, drops
ip -d link show eth0              # details: VLAN id, bridge, bond, tunnel ...
ethtool eth0                      # link speed, duplex, cable detected

# Routing & neighbours
ip route                          # main table (IPv6: ip -6 route)
ip route get 1.1.1.1              # which route/interface/source IP is used?
ip route show table all           # all tables, incl. local and policy tables
ip rule                           # policy rules: which table is consulted when
ip neigh                          # ARP/NDP cache (IP <-> MAC)

# Sockets, DNS, forwarding
ss -tulpn                         # listening TCP/UDP ports + process
ss -tnp state established         # active TCP connections
resolvectl status                 # DNS servers (systemd-resolved)
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding    # 1 = routing on

# Firewall
nft list ruleset                  # everything (-a adds rule handles)
nft list tables                   # overview of tables
nft list chain inet filter input  # a single chain
conntrack -L                      # tracked connections (conntrack-tools)

# Live monitoring
ip monitor                        # link/address/route changes
tcpdump -ni eth0 port 53          # packets on the wire
```

## 2. Interfaces and addresses

```bash
ip link set eth0 up                         # or: down
ip link set eth0 mtu 1400
ip addr add 192.168.1.10/24 dev eth0        # add (several per interface are ok)
ip addr del 192.168.1.10/24 dev eth0
ip addr flush dev eth0                      # remove ALL addresses

ip link add link eth0 name eth0.10 type vlan id 10            # VLAN
ip link add br0 type bridge && ip link set eth1 master br0    # bridge + port
ip link set eth1 nomaster                                     # leave bridge
ip link add veth0 type veth peer name veth1                   # virtual cable
ip link del br0                                               # delete virtual link

ip neigh flush dev eth0                     # clear ARP/NDP cache

ip netns add test                           # isolated network namespace
ip link set veth1 netns test
ip netns exec test ip -br addr              # run a command inside it
```

## 3. Routing

```bash
ip route add default via 192.168.1.1                    # default gateway
ip route replace default via 192.168.1.254              # add or overwrite
ip route add 10.0.0.0/8 via 192.168.1.2 dev eth1        # static route
ip route add 10.9.0.0/16 via 192.168.1.3 metric 200     # lower metric wins
ip route add blackhole 203.0.113.0/24                   # drop silently
ip route del 10.0.0.0/8

# Policy routing: traffic from one source uses its own table
ip route add default via 10.0.0.1 table 100
ip rule add from 192.168.1.50 table 100 priority 1000
ip rule del priority 1000

# Act as a router (also needs forward rules, usually NAT: section 5)
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1
```

The **most specific prefix** wins, then the lowest metric. `ip rule` decides beforehand which table is searched.

## 4. nftables basics

**Table** (namespace per family) → **chain** (attached to a hook) → **rule** (match + verdict).

| Element | Values |
|---|---|
| Families | `inet` (IPv4+IPv6), `ip`, `ip6`, `arp`, `bridge`, `netdev` |
| Hooks | `prerouting`, `input` (to host), `forward` (through host), `output` (from host), `postrouting` |
| Chain types | `filter`, `nat`, `route` |
| Verdicts | `accept`, `drop`, `reject`, `jump <chain>`, `return` |

```text
incoming -> prerouting (dnat) -> routing -+-> input -> local process
                                          +-> forward -> postrouting (snat) -> out
local process -> output -> postrouting (snat) -> out
```

`drop` is final. `accept` only ends the current base chain: another chain on the same hook (e.g. Docker, firewalld) can still drop the packet.

```bash
# Build up (quote ; and { } in the shell). Add the accept rules BEFORE policy drop!
nft add table inet filter
nft 'add chain inet filter input { type filter hook input priority filter; policy accept; }'
nft add rule inet filter input ct state established,related accept
nft add rule inet filter input iif lo accept
nft add rule inet filter input tcp dport 22 accept
nft 'chain inet filter input { policy drop; }'         # now switch the policy

# Change / remove
nft insert rule inet filter input ip saddr 203.0.113.7 drop   # at the top (add = end)
nft -a list chain inet filter input                    # show handles
nft delete rule inet filter input handle 7             # delete a rule by handle
nft flush chain inet filter input                      # drop rules, KEEP policy
nft delete table inet filter                           # remove the table entirely
nft flush ruleset                                      # remove EVERYTHING
```

**Common matches** (combine freely in one rule)

| Match | Example |
|---|---|
| Interface | `iifname "eth0"`, `oifname "eth1"` |
| Address | `ip saddr 10.0.0.0/8`, `ip6 daddr fe80::/10` |
| Port | `tcp dport { 80, 443 }`, `udp dport 1000-2000` |
| Protocol | `meta l4proto { tcp, udp }`, `icmp type echo-request` |
| Connection state | `ct state new`, `ct state invalid`, `ct status dnat` |
| Rate limit | `limit rate 10/minute` |
| Count / log (statements) | `counter`, `log prefix "drop: "` |

```bash
# Named set: change a blocklist without touching the rules
nft 'add set inet filter blocked { type ipv4_addr; flags interval; }'
nft insert rule inet filter input ip saddr @blocked drop
nft 'add element inet filter blocked { 198.51.100.0/24, 203.0.113.7 }'
nft 'delete element inet filter blocked { 203.0.113.7 }'
```

## 5. Template: firewall + NAT router (`/etc/nftables.conf`)

For a plain host, omit the `nat` table and the rules in `forward`.

```nft
#!/usr/bin/nft -f
flush ruleset                     # also removes rules from Docker, libvirt ...

define WAN = "eth0"
define LAN = "eth1"

table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        iif lo accept
        meta l4proto { icmp, ipv6-icmp } accept          # IPv6 breaks without ICMPv6
        tcp dport 22 accept                              # SSH
        iifname $LAN udp dport { 53, 67 } accept         # DNS + DHCP for the LAN
        limit rate 5/minute log prefix "nft-input-drop: "
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        iifname $LAN oifname $WAN accept                 # LAN -> internet
        iifname $WAN ct status dnat accept               # port forwards below
    }
}

table ip nat {
    chain prerouting {
        type nat hook prerouting priority dstnat;
        iifname $WAN tcp dport 8080 dnat to 192.168.1.20:80      # port forward
    }
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname $WAN masquerade          # static WAN IP: snat to 203.0.113.5
    }
}
```

## 6. Apply safely and persist

```bash
nft -c -f /etc/nftables.conf               # syntax check only
nft -f /etc/nftables.conf                  # load atomically (all or nothing)
systemctl enable --now nftables            # load at boot

# Remote? Back up and schedule an automatic rollback first
(echo 'flush ruleset'; nft list ruleset) > /root/nft.bak
systemd-run --on-active=2min --unit=nft-rollback nft -f /root/nft.bak
systemctl stop nft-rollback.timer          # still connected? cancel the rollback

# Persist forwarding
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-forward.conf && sysctl --system
```

Persist addresses and routes in whatever manages the interface; it may overwrite manual `ip` changes:

```bash
# NetworkManager (list connection names with: nmcli con show)
nmcli con mod "LAN" ipv4.method manual ipv4.addresses 192.168.1.10/24 \
      ipv4.gateway 192.168.1.1 ipv4.dns 1.1.1.1 +ipv4.routes "10.0.0.0/8 192.168.1.2"
nmcli con up "LAN"
# systemd-networkd: edit /etc/systemd/network/*.network, then: networkctl reload
```

## 7. Troubleshooting, bottom up

1. **Link:** `ip -br link` shows `UP`? If `NO-CARRIER`: cable or switch.
2. **Address:** `ip -br addr` shows the right IP and prefix?
3. **Gateway:** `ping <gateway>`; `ip neigh` showing `FAILED` means no layer 2 contact.
4. **Route:** `ip route get <target>`, then `ping 1.1.1.1` and `tracepath 1.1.1.1`.
5. **DNS:** `resolvectl query example.com` (ping by IP works, by name does not).
6. **Service:** `ss -tulpn` listening on `0.0.0.0`/`[::]`, not only `127.0.0.1`?
7. **Firewall:** `tcpdump` sees the packet but the service does not? Trace it:

```bash
nft add table inet trace
nft 'add chain inet trace pre { type filter hook prerouting priority -350; }'
nft add rule inet trace pre tcp dport 8080 meta nftrace set 1
nft monitor trace                          # shows every rule the packet hits
nft delete table inet trace                # clean up
```

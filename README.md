Overview
---------------------
* **Version:** 2.0
* **Description:** Fixed-source-port TCP redirector, SOCKS4 proxy, and standalone port scanner
* **Risks:** None
* **Dependencies:** None
* **Target OS/Application:** Linux/Unix (`bigpipe.go`, `portscan.go`); original Windows/execute-assembly build kept as `bigpipe.cs`

bigpipe.go
---------------------
Two modes, both binding every outbound connection to a fixed source port
(e.g. `53`) with `SO_REUSEADDR` — useful for testing firewalls/IDS that trust
traffic from a specific source port. Both modes handle connections
concurrently.

Every relayed connection is capped at `-session` (default 30s): a fixed
source port can only ever back one live connection to a given remote
`host:port` at a time (that 4-tuple is unique no matter what socket options
are set), so if a target or client never closes its side, the cap force-closes
it so the source port frees up instead of staying wedged against that one
host forever. `-timeout` (default 5s) bounds how long a single connect
attempt can hold the source port waiting on an unresponsive target.

**relay** — forward one local port to one fixed remote `ip:port` (like `fpipe`):

```
bigpipe relay -local <local_port> -ip <remote_ip> -port <remote_port> -sport <source_port> [-timeout 5s] [-session 30s]
```

**socks4** — a minimal SOCKS4/4a CONNECT-only proxy. Because it dials every
CONNECT from the same source port, tools that support SOCKS4 proxying (e.g.
nmap) can drive a full scan through it instead of being limited to one fixed
remote port:

```
bigpipe socks4 -local <local_port> -sport <source_port> [-timeout 5s] [-session 30s]

nmap -sT --proxies socks4://127.0.0.1:<local_port> -p- <target>
```

portscan.go
---------------------
Standalone fixed-source-port port scanner — a second tool built on the same
technique, for when you want to scan directly rather than through nmap +
SOCKS4. TCP is the primary/reliable mode; UDP is best-effort (see below).

```
portscan -ip <target> [-p <ports>] [-sport <source_port>] [-proto tcp|udp] [-timeout <dur>] [-workers <n>] [-all] [-sV]
```

`-ip` is the only required flag. The rest:

| Flag              | Default    | Meaning                                          |
|-------------------|------------|---------------------------------------------------|
| `-p`              | `1-1000`   | `80`, `1-1000`, or `22,80,8000-8100`               |
| `-sport`          | `53`       | fixed local source port for every probe            |
| `-proto`          | `tcp`      | `tcp` or `udp`                                     |
| `-timeout`        | `1s`       | per-port timeout                                   |
| `-workers`        | `200`      | concurrent probe workers                           |
| `-all`            | `false`    | show closed/filtered ports too, not just open       |
| `-sV`             | `false`    | probe open TCP ports for service/version (banner grab) |
| `-banner-timeout` | `2s`       | per-port read timeout for `-sV` detection          |

* TCP: a connect succeeds (open), gets refused (closed), or times out (filtered).
* UDP: no response is ambiguous (`open|filtered`, same convention as nmap)
  unless the target replies with ICMP Port Unreachable, which is actively
  listened for (raw socket) to positively classify a port as `closed`. The
  raw ICMP listener needs root/`CAP_NET_RAW`; without it, UDP scanning still
  runs but loses the `closed` classification.

**Version detection (`-sV`)** — for each open TCP port, grab the service
banner and add a third output column. Chatty services (SSH, SMTP, FTP, POP3,
IMAP) are read on connect; silent ones (HTTP and web ports, Redis) get a
port-appropriate probe first. Known-TLS ports (443, 993, 995, 8443, ...) are
wrapped in TLS before probing. Banners are matched against a built-in table
(ssh/http/ftp/smtp/pop3/imap/redis/mysql, with version where present); an
unmatched banner is shown as a sanitized single-line snippet. TCP only.

```
portscan -ip 10.0.0.1 -p 22,80,443 -sV
22/tcp   open   ssh OpenSSH_8.9p1
80/tcp   open   http nginx/1.24.0
443/tcp  open   http
```

**sourcescan** — a second mode: given one host:port already known to be
reachable from a specific source port (e.g. you found `111` open through
source port `53`), sweep a hostlist for the same port(s) across a range of
candidate source ports, to find which other hosts on the segment are
reachable and from which source port:

```
portscan sourcescan (-hostlist <file> | -host <ip>) -p <ports> [-sp <source_ports>] [-timeout <dur>] [-workers <n>] [-first-match] [-all] [-sV]
```

Exactly one of `-hostlist` or `-host` is required, plus `-p`. The rest:

| Flag              | Default    | Meaning                                                              |
|-------------------|------------|-----------------------------------------------------------------------|
| `-hostlist`       | —          | file, one host/IP/CIDR per line (like `nmap -iL`); `#` comments allowed |
| `-host`           | —          | single target host/IP/CIDR, instead of `-hostlist`                     |
| `-p`              | —          | target port(s) to test on every host: `111` or `22,111`                |
| `-sp`             | `1-1024`   | source ports to try per host:port, **tried in the order given** — put a known-good port first, e.g. `53,1-100` |
| `-timeout`        | `1s`       | per-probe timeout                                                     |
| `-workers`        | `200`      | concurrent host:port jobs (each job tries its own source ports sequentially) |
| `-first-match`    | `true`     | stop trying source ports for a host:port as soon as one gets through   |
| `-all`            | `false`    | log every source port tried (to stderr), not just the hits            |
| `-sV`             | `false`    | grab the service/version banner on each hit (extra column, same table as top-level `-sV`) |
| `-banner-timeout` | `2s`       | per-hit read timeout for `-sV` detection                              |

CIDR entries in the hostlist expand to every host address in the block
(network/broadcast dropped for anything larger than a /31). Cost scales as
hosts × ports × source ports, so order `-sp` with your best-guess port first
and leave `-first-match` on unless you need the full picture per host.

**Enumerate which source ports reach a known-open port.** If a port is open
but you only know one source port that sees it (e.g. `111` via source port
`53`) and want the full set, point `-host` at the single target, sweep the
whole source-port range, and turn `-first-match` off so every working source
port is reported instead of just the first:

```
portscan sourcescan -host 10.0.0.1 -p 111 -sp 1-65535 -first-match=false
10.0.0.1:111   reachable via source port 53
10.0.0.1:111   reachable via source port 67
10.0.0.1:111   reachable via source port 123
```

Each line is one source port the firewall lets through to that port — the
source-port allow-list, enumerated.

Build
---------------------
```
go build -o bigpipe bigpipe.go
go build -o portscan portscan.go
```

Original description (bigpipe.cs)
---------------------
bigPipe is a C# project that can be used for port redirection on a Windows host.  Think 'fpipe' if it were c# and worked via execute-assembly in cobalt strike.

```
bigPipe <local_port> <remote_ip> <remote_port> <source_port>
```

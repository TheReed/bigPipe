// Use of this source code is governed by an MIT license that can be found in the LICENSE file.

package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// portscan is a standalone fixed-source-port scanner: every probe (TCP
// connect or UDP datagram) is bound to the same local source port, the same
// technique bigpipe's relay/socks4 modes use for firewall/IDS bypass
// testing. TCP is the primary, reliable mode; UDP is best-effort like any
// UDP scanner (see probeUDP).
//
// "sourcescan" is a second mode: instead of one host at a fixed source port,
// it sweeps a hostlist x source-port range for a known target port, to
// answer "which other hosts can I reach on this port, and from which source
// port" once one host:port:sourceport combo is already known to work.
func main() {
	if len(os.Args) > 1 && os.Args[1] == "sourcescan" {
		runSourceScan(os.Args[2:])
		return
	}

	ip := flag.String("ip", "", "target IP address (required)")
	ports := flag.String("p", "1-1000", "port or range: 80 | 1-1000 | 22,80,8000-8100")
	sourcePort := flag.Int("sport", 53, "fixed local source port for every probe")
	proto := flag.String("proto", "tcp", "protocol: tcp or udp")
	timeout := flag.Duration("timeout", time.Second, "per-port timeout")
	workers := flag.Int("workers", 200, "concurrent probe workers")
	showAll := flag.Bool("all", false, "show closed/filtered ports too, not just open")
	versionDetect := flag.Bool("sV", false, "probe open TCP ports for service/version (banner grab, tcp only)")
	bannerTimeout := flag.Duration("banner-timeout", 2*time.Second, "per-port read timeout for -sV service detection")
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "pipescan — fixed-source-port TCP/UDP scanner\n\n")
		fmt.Fprintf(out, "Usage:\n")
		fmt.Fprintf(out, "  %s -ip <target> [-p <ports>] [-sport <port>] [-proto tcp|udp] [-timeout <dur>] [-workers <n>] [-all]\n", os.Args[0])
		fmt.Fprintf(out, "  %s sourcescan -hostlist <file> -p <ports> [-sp <source_ports>] [flags]\n\n", os.Args[0])
		fmt.Fprintf(out, "Every probe binds to the same local source port (-sport) for firewall/IDS\n")
		fmt.Fprintf(out, "bypass testing. Run 'sourcescan' to sweep a hostlist x source-port range for\n")
		fmt.Fprintf(out, "a known target port; run 'sourcescan -h' for its flags.\n\n")
		fmt.Fprintf(out, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(out, "\nExamples:\n")
		fmt.Fprintf(out, "  %s -ip 10.0.0.1 -p 22,80,443 -sport 53\n", os.Args[0])
		fmt.Fprintf(out, "  %s -ip 10.0.0.1 -p 22,80,443 -sV\n", os.Args[0])
		fmt.Fprintf(out, "  %s -ip 10.0.0.1 -p 1-1024 -proto udp -all\n", os.Args[0])
		fmt.Fprintf(out, "  %s sourcescan -hostlist hosts.txt -p 111 -sp 53,1-100\n", os.Args[0])
	}
	flag.Parse()

	if *ip == "" {
		fmt.Fprintln(os.Stderr, "error: -ip is required")
		flag.Usage()
		os.Exit(1)
	}
	if *proto != "tcp" && *proto != "udp" {
		fmt.Fprintf(os.Stderr, "error: -proto must be tcp or udp, got %q\n", *proto)
		os.Exit(1)
	}

	portList, err := parsePorts(*ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	var tracker *icmpTracker
	var stopICMP chan struct{}
	if *proto == "udp" {
		tracker = newICMPTracker()
		stopICMP = make(chan struct{})
		go listenICMP(*ip, tracker, stopICMP)
		time.Sleep(100 * time.Millisecond) // give the raw listener time to bind
	}

	type result struct {
		port    int
		state   string
		service string
	}

	jobs := make(chan int)
	resultsCh := make(chan result)
	var wg sync.WaitGroup

	numWorkers := *workers
	if numWorkers > len(portList) {
		numWorkers = len(portList)
	}
	if numWorkers < 1 {
		numWorkers = 1
	}

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				var state, service string
				if *proto == "udp" {
					state = probeUDP(*ip, port, *sourcePort, *timeout, tracker)
				} else {
					state, service = probeTCP(*ip, port, *sourcePort, *timeout, *versionDetect, *bannerTimeout)
				}
				resultsCh <- result{port, state, service}
			}
		}()
	}

	go func() {
		for _, p := range portList {
			jobs <- p
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	resultsMap := make(map[int]result, len(portList))
	for r := range resultsCh {
		resultsMap[r.port] = r
	}
	if stopICMP != nil {
		close(stopICMP)
	}

	sort.Ints(portList)
	shown := 0
	for _, p := range portList {
		r := resultsMap[p]
		if *showAll || r.state == "open" || r.state == "open|filtered" {
			shown++
			if *versionDetect && r.service != "" {
				fmt.Printf("%d/%s\t%s\t%s\n", p, *proto, r.state, r.service)
			} else {
				fmt.Printf("%d/%s\t%s\n", p, *proto, r.state)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "\nScanned %d ports on %s from source port %d, %d shown\n", len(portList), *ip, *sourcePort, shown)
}

func parsePorts(spec string) ([]int, error) {
	seen := make(map[int]bool)
	var out []int
	addPort := func(p int) error {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d out of range (1-65535)", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
		return nil
	}

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loN, err := strconv.Atoi(strings.TrimSpace(lo))
			if err != nil {
				return nil, fmt.Errorf("bad port range %q: %v", part, err)
			}
			hiN, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil {
				return nil, fmt.Errorf("bad port range %q: %v", part, err)
			}
			if loN > hiN {
				loN, hiN = hiN, loN
			}
			for p := loN; p <= hiN; p++ {
				if err := addPort(p); err != nil {
					return nil, err
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("bad port %q: %v", part, err)
			}
			if err := addPort(p); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports specified")
	}
	return out, nil
}

// ---- sourcescan: hostlist x source-port sweep for a known target port ----

func runSourceScan(args []string) {
	fs := flag.NewFlagSet("sourcescan", flag.ExitOnError)
	hostlistFile := fs.String("hostlist", "", "file with one host/IP/CIDR per line, like nmap -iL (required unless -host given)")
	host := fs.String("host", "", "single target host/IP/CIDR, instead of -hostlist — e.g. find every source port that reaches one host:port")
	ports := fs.String("p", "", "target port(s) to test on every host: 111 or 22,111 (required)")
	sourcePorts := fs.String("sp", "1-1024", "source port(s) to try per host:port, tried in the order given — put a known-good port first, e.g. 53,1-100")
	timeout := fs.Duration("timeout", time.Second, "per-probe timeout")
	workers := fs.Int("workers", 200, "concurrent host:port jobs (each job tries its source ports sequentially)")
	firstMatch := fs.Bool("first-match", true, "stop trying source ports for a host:port as soon as one gets through")
	showAll := fs.Bool("all", false, "log every source port tried, not just the ones that got through")
	versionDetect := fs.Bool("sV", false, "grab service/version banner on each reachable host:port")
	bannerTimeout := fs.Duration("banner-timeout", 2*time.Second, "per-hit read timeout for -sV service detection")
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "pipescan sourcescan — sweep a hostlist x source-port range for a known target port\n\n")
		fmt.Fprintf(out, "Usage:\n")
		fmt.Fprintf(out, "  %s sourcescan (-hostlist <file> | -host <ip>) -p <ports> [-sp <source_ports>] [-timeout <dur>] [-workers <n>] [-first-match] [-all] [-sV]\n\n", os.Args[0])
		fmt.Fprintf(out, "Given one host:port:source-port combo already known to work, find which other\n")
		fmt.Fprintf(out, "hosts are reachable on that port and from which source port. One of -hostlist\n")
		fmt.Fprintf(out, "or -host is required, plus -p. To enumerate EVERY source port that reaches a\n")
		fmt.Fprintf(out, "known-open port on one host, use -host with -first-match=false.\n\n")
		fmt.Fprintf(out, "Flags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(out, "\nExamples:\n")
		fmt.Fprintf(out, "  %s sourcescan -hostlist hosts.txt -p 111 -sp 53,1-100\n", os.Args[0])
		fmt.Fprintf(out, "  %s sourcescan -host 10.0.0.1 -p 111 -sp 1-65535 -first-match=false\n", os.Args[0])
	}
	fs.Parse(args)

	if (*hostlistFile == "" && *host == "") || (*hostlistFile != "" && *host != "") || *ports == "" {
		fmt.Fprintln(os.Stderr, "error: exactly one of -hostlist or -host is required, plus -p")
		fs.Usage()
		os.Exit(1)
	}

	var hosts []string
	var err error
	if *host != "" {
		hosts, err = parseHostLines([]string{*host})
	} else {
		hosts, err = parseHostlist(*hostlistFile)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	portList, err := parsePorts(*ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: bad -p: %v\n", err)
		os.Exit(1)
	}
	sourcePortList, err := parsePorts(*sourcePorts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: bad -sp: %v\n", err)
		os.Exit(1)
	}

	type job struct {
		host string
		port int
	}
	type hit struct {
		host       string
		port       int
		sourcePort int
		service    string
	}

	var jobs []job
	for _, h := range hosts {
		for _, p := range portList {
			jobs = append(jobs, job{h, p})
		}
	}

	jobsCh := make(chan job)
	hitsCh := make(chan hit)
	var wg sync.WaitGroup

	numWorkers := *workers
	if numWorkers > len(jobs) {
		numWorkers = len(jobs)
	}
	if numWorkers < 1 {
		numWorkers = 1
	}

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobsCh {
				for _, sp := range sourcePortList {
					state, service := probeTCP(j.host, j.port, sp, *timeout, *versionDetect, *bannerTimeout)
					if *showAll {
						fmt.Fprintf(os.Stderr, "%s:%d via source port %d -> %s\n", j.host, j.port, sp, state)
					}
					if state == "open" {
						hitsCh <- hit{j.host, j.port, sp, service}
						if *firstMatch {
							break
						}
					}
				}
			}
		}()
	}

	go func() {
		for _, j := range jobs {
			jobsCh <- j
		}
		close(jobsCh)
	}()

	go func() {
		wg.Wait()
		close(hitsCh)
	}()

	count := 0
	for h := range hitsCh {
		count++
		if *versionDetect && h.service != "" {
			fmt.Printf("%s:%d\treachable via source port %d\t%s\n", h.host, h.port, h.sourcePort, h.service)
		} else {
			fmt.Printf("%s:%d\treachable via source port %d\n", h.host, h.port, h.sourcePort)
		}
	}
	fmt.Fprintf(os.Stderr, "\n%d host:port combo(s) reachable, across %d hosts x %d port(s) x %d source port(s) (first-match=%v)\n",
		count, len(hosts), len(portList), len(sourcePortList), *firstMatch)
}

func parseHostlist(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	hosts, err := parseHostLines(strings.Split(string(data), "\n"))
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no hosts found in %s", path)
	}
	return hosts, nil
}

// parseHostLines turns raw host/IP/CIDR lines (from a file or a single -host
// value) into a flat host list: blanks and #-comments are skipped, and CIDR
// blocks are expanded to their member addresses.
func parseHostLines(lines []string) ([]string, error) {
	var hosts []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "/") {
			ips, err := expandCIDR(line)
			if err != nil {
				return nil, fmt.Errorf("bad CIDR %q: %v", line, err)
			}
			hosts = append(hosts, ips...)
		} else {
			hosts = append(hosts, line)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no hosts specified")
	}
	return hosts, nil
}

// expandCIDR lists every host address in the block, dropping the network and
// broadcast addresses when the block is larger than a /31 or /32.
func expandCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []string
	for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); incIP(cur) {
		ips = append(ips, cur.String())
	}
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
}

// reuseAddrControl lets many concurrent probes share one fixed local source
// port: each is still a distinct 4-tuple as long as the remote port differs,
// but the kernel refuses the repeated bind() without SO_REUSEADDR.
func reuseAddrControl(network, address string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	})
}

// ---- TCP connect scan ----

func probeTCP(ip string, port, sourcePort int, timeout time.Duration, versionDetect bool, bannerTimeout time.Duration) (state, service string) {
	dialer := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: net.IPv4zero, Port: sourcePort},
		Control:   reuseAddrControl,
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "closed", ""
		}
		return "filtered", ""
	}
	defer conn.Close()
	if !versionDetect {
		return "open", ""
	}
	return "open", detectService(conn, ip, port, bannerTimeout)
}

// ---- service/version detection (banner grab) ----
//
// Strategy per open TCP port: optionally wrap in TLS for known-encrypted
// ports, then read any greeting a "chatty" service sends on connect (SSH,
// SMTP, FTP, POP3, IMAP...). If nothing arrives before bannerTimeout, send a
// port-appropriate probe ("silent" services like HTTP say nothing until
// spoken to) and read the reply. The bytes are matched against serviceMatches;
// on no match a sanitized snippet of the raw banner is returned so the user
// still sees something.

var tlsPorts = map[int]bool{
	443: true, 465: true, 563: true, 636: true, 853: true, 989: true,
	990: true, 992: true, 993: true, 994: true, 995: true, 5061: true, 8443: true,
}

var webPorts = map[int]bool{
	80: true, 81: true, 443: true, 591: true, 2082: true, 2083: true,
	8000: true, 8008: true, 8080: true, 8081: true, 8443: true, 8888: true,
}

// serviceMatches maps a banner regexp to a service label; $N backrefs pull the
// version out of the captured text. Order matters — first match wins.
var serviceMatches = []struct {
	re   *regexp.Regexp
	tmpl string
}{
	{regexp.MustCompile(`(?s)^SSH-[\d.]+-(\S+)`), "ssh $1"},
	{regexp.MustCompile(`(?is)220[- ].*?\bvsftpd (\d[\w.]*)`), "ftp vsftpd $1"},
	{regexp.MustCompile(`(?is)220[- ].*?\b(ProFTPD|Pure-FTPd|FileZilla|Microsoft FTP)\b`), "ftp $1"},
	{regexp.MustCompile(`(?is)^220[- ].*?SMTP\b`), "smtp"},
	{regexp.MustCompile(`(?is)^220[- ].*?ESMTP\b`), "smtp"},
	{regexp.MustCompile(`(?is)^220[- ].*?FTP\b`), "ftp"},
	{regexp.MustCompile(`(?im)^HTTP/1\.[01] \d+.*?\r?\n(?:.*?\r?\n)*?Server:[ \t]*(.+?)\r?$`), "http $1"},
	{regexp.MustCompile(`(?i)^HTTP/1\.[01] \d+`), "http"},
	{regexp.MustCompile(`^\+OK\b[ \t]*(.*)`), "pop3 $1"},
	{regexp.MustCompile(`^\* OK\b[ \t]*(.*)`), "imap $1"},
	{regexp.MustCompile(`^-(?:ERR|NOAUTH|DENIED)\b`), "redis"},
	{regexp.MustCompile(`^\+PONG\b`), "redis"},
	{regexp.MustCompile(`(?s)\x00\x00\x00.\n([\d]+\.[\d]+\.[\d]+[\w.-]*)`), "mysql $1"},
	{regexp.MustCompile(`(?s)^.\x00\x00\x00\x0a`), "mysql"},
}

func detectService(conn net.Conn, ip string, port int, timeout time.Duration) string {
	var rw net.Conn = conn
	if tlsPorts[port] {
		tconn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: ip})
		tconn.SetDeadline(time.Now().Add(timeout))
		if err := tconn.Handshake(); err != nil {
			return "tls?"
		}
		rw = tconn
	}

	// First read: chatty services greet on connect.
	banner := readBanner(rw, timeout)
	if svc := matchService(banner); svc != "" {
		return svc
	}

	// Silent services: send a port-appropriate probe, then read the reply.
	if probe := probeFor(port, ip); probe != nil {
		rw.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := rw.Write(probe); err == nil {
			banner = readBanner(rw, timeout)
			if svc := matchService(banner); svc != "" {
				return svc
			}
		}
	}
	return sanitizeBanner(banner)
}

func probeFor(port int, ip string) []byte {
	switch {
	case webPorts[port]:
		return []byte("GET / HTTP/1.0\r\nHost: " + ip + "\r\nUser-Agent: pipescan\r\n\r\n")
	case port == 6379:
		return []byte("PING\r\n")
	default:
		return []byte("\r\n")
	}
}

func readBanner(conn net.Conn, timeout time.Duration) string {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	return string(buf[:n])
}

func matchService(banner string) string {
	if banner == "" {
		return ""
	}
	for _, m := range serviceMatches {
		if loc := m.re.FindStringSubmatchIndex(banner); loc != nil {
			return strings.TrimSpace(string(m.re.ExpandString(nil, m.tmpl, banner, loc)))
		}
	}
	return ""
}

// sanitizeBanner returns a short, single-line, printable form of an unmatched
// banner so binary/control bytes don't corrupt the terminal.
func sanitizeBanner(banner string) string {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return ""
	}
	if i := strings.IndexAny(banner, "\r\n"); i >= 0 {
		banner = banner[:i]
	}
	var b strings.Builder
	for _, r := range banner {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		} else {
			b.WriteByte('.')
		}
		if b.Len() >= 60 {
			break
		}
	}
	return b.String()
}

// ---- UDP scan ----
//
// UDP has no handshake, so a probe with no response is inherently ambiguous
// ("open|filtered", same convention nmap uses) unless the target host
// answers with an ICMP Destination Unreachable / Port Unreachable, which
// this scanner listens for on a raw socket to positively classify "closed".
// The raw listener requires root/CAP_NET_RAW; without it, UDP scanning still
// works but everything short of an actual UDP reply is reported open|filtered.

func probeUDP(ip string, port, sourcePort int, timeout time.Duration, tracker *icmpTracker) string {
	closedCh := tracker.register(port)
	defer tracker.unregister(port)

	dialer := &net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IPv4zero, Port: sourcePort},
		Control:   reuseAddrControl,
	}
	conn, err := dialer.Dial("udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return "error"
	}
	defer conn.Close()

	conn.Write([]byte{0})

	respCh := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 512)
		conn.SetReadDeadline(time.Now().Add(timeout))
		if _, err := conn.Read(buf); err == nil {
			respCh <- struct{}{}
		}
	}()

	select {
	case <-respCh:
		return "open"
	case <-closedCh:
		return "closed"
	case <-time.After(timeout):
		return "open|filtered"
	}
}

// icmpTracker lets UDP probe goroutines subscribe for an ICMP port-unreachable
// match on the port they just probed, delivered asynchronously by listenICMP.
type icmpTracker struct {
	mu   sync.Mutex
	subs map[int]chan struct{}
}

func newICMPTracker() *icmpTracker {
	return &icmpTracker{subs: make(map[int]chan struct{})}
}

func (t *icmpTracker) register(port int) chan struct{} {
	ch := make(chan struct{}, 1)
	t.mu.Lock()
	t.subs[port] = ch
	t.mu.Unlock()
	return ch
}

func (t *icmpTracker) unregister(port int) {
	t.mu.Lock()
	delete(t.subs, port)
	t.mu.Unlock()
}

func (t *icmpTracker) markClosed(port int) {
	t.mu.Lock()
	ch, ok := t.subs[port]
	t.mu.Unlock()
	if ok {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func listenICMP(target string, tracker *icmpTracker, stop <-chan struct{}) {
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: raw ICMP socket unavailable (%v) — UDP closed-port detection disabled; run as root for full accuracy\n", err)
		return
	}
	defer conn.Close()

	buf := make([]byte, 1500)
	for {
		select {
		case <-stop:
			return
		default:
		}
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue // timeout: loop back and re-check stop
		}
		if ipAddr, ok := addr.(*net.IPAddr); ok && ipAddr.IP.String() != target {
			continue
		}
		handleICMPPacket(buf[:n], tracker)
	}
}

func handleICMPPacket(buf []byte, tracker *icmpTracker) {
	// Linux raw ICMP sockets include the IPv4 header on read; strip it if present.
	if len(buf) < 8 {
		return
	}
	if buf[0]>>4 == 4 {
		ihl := int(buf[0]&0x0f) * 4
		if len(buf) < ihl+8 {
			return
		}
		buf = buf[ihl:]
	}

	const (
		icmpTypeDestUnreachable = 3
		icmpCodePortUnreachable = 3
	)
	if buf[0] != icmpTypeDestUnreachable || buf[1] != icmpCodePortUnreachable {
		return
	}

	// 4 bytes unused/next-hop-MTU, then the original IP header + first 8
	// bytes of the original datagram (a UDP header: srcport, dstport, ...).
	orig := buf[8:]
	if len(orig) < 20 {
		return
	}
	origIHL := int(orig[0]&0x0f) * 4
	if len(orig) < origIHL+4 {
		return
	}
	origUDP := orig[origIHL:]
	dstPort := int(binary.BigEndian.Uint16(origUDP[2:4]))
	tracker.markClosed(dstPort)
}

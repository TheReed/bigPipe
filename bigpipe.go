// Use of this source code is governed by an MIT license that can be found in the LICENSE file.

package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}

	switch os.Args[1] {
	case "relay":
		runRelay(os.Args[2:])
	case "socks4":
		runSocks4(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Println("Usage:")
	fmt.Println("  bigpipe relay -local <port> -ip <remote_ip> -port <remote_port> -sport <source_port> [-timeout 5s] [-session 30s]")
	fmt.Println("  bigpipe socks4 -local <port> -sport <source_port> [-timeout 5s] [-session 30s]")
	os.Exit(1)
}

// sourceDialer binds every outbound connection to a fixed local source port.
// SO_REUSEADDR is required here for two reasons: it lets us rebind while a
// previous connection from that port lingers in TIME_WAIT, and it's what
// permits many concurrent outbound sockets to share one local port at once
// (each is still a distinct 4-tuple as long as the remote host or port
// differs). connectTimeout bounds how long a single probe can hold that
// source port waiting on an unresponsive target — without it, one filtered
// host can tie up the fixed source port for minutes (the Linux default TCP
// connect timeout), stalling or bind-failing every other probe that needs it.
func sourceDialer(sourcePort int, connectTimeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   connectTimeout,
		LocalAddr: &net.TCPAddr{IP: net.IPv4zero, Port: sourcePort},
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			})
		},
	}
}

// ---- relay mode: forward local_port -> remote_ip:remote_port ----

func runRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	localPort := fs.String("local", "", "local port to listen on (required)")
	remoteIP := fs.String("ip", "", "remote IP to forward to (required)")
	remotePort := fs.String("port", "", "remote port to forward to (required)")
	sourcePort := fs.Int("sport", 53, "fixed local source port for the outbound connection")
	connectTimeout := fs.Duration("timeout", 5*time.Second, "connect timeout")
	sessionCap := fs.Duration("session", 30*time.Second, "max lifetime of a relayed connection before it's force-closed, freeing the source port")
	fs.Parse(args)

	if *localPort == "" || *remoteIP == "" || *remotePort == "" {
		usage()
	}

	listener, err := net.Listen("tcp", ":"+*localPort)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	defer listener.Close()
	fmt.Printf("Listening on 0.0.0.0:%s, relaying to %s:%s from source port %d\n", *localPort, *remoteIP, *remotePort, *sourcePort)

	dialer := sourceDialer(*sourcePort, *connectTimeout)

	for {
		client, err := listener.Accept()
		if err != nil {
			fmt.Printf("Accept error: %v\n", err)
			continue
		}
		// Each client is handled on its own goroutine so a single fixed
		// remote target can still serve multiple concurrent connections.
		go handleRelay(client, dialer, *remoteIP, *remotePort, *sessionCap)
	}
}

func handleRelay(client net.Conn, dialer *net.Dialer, remoteIP, remotePort string, sessionCap time.Duration) {
	defer client.Close()

	remote, err := dialer.Dial("tcp", net.JoinHostPort(remoteIP, remotePort))
	if err != nil {
		fmt.Printf("Error connecting to remote: %v\n", err)
		return
	}
	defer remote.Close()
	fmt.Printf("Connected to %s:%s\n", remoteIP, remotePort)

	pipeBoth(client, remote, sessionCap)
	fmt.Println("Connection closed.")
}

// ---- socks4 proxy mode: CONNECT-only SOCKS4/4a server ----
//
// Every CONNECT is dialed out from the same fixed source port, so a scanner
// like nmap can drive a full port sweep through it:
//
//	nmap -sT --proxies socks4://127.0.0.1:<local_port> -p- <target>
//
// nmap opens one proxy connection per probed port; each is handled
// concurrently here rather than serialized, which is what a fixed-source-port
// sweep across the full port range needs.

const (
	socks4Version    = 0x04
	socks4CmdConnect = 0x01
	socks4Granted    = 0x5A
	socks4Rejected   = 0x5B
	maxSocks4Field   = 255 // sanity cap on USERID/domain length
)

func runSocks4(args []string) {
	fs := flag.NewFlagSet("socks4", flag.ExitOnError)
	localPort := fs.String("local", "", "local port to listen on (required)")
	sourcePort := fs.Int("sport", 53, "fixed local source port for every outbound CONNECT")
	connectTimeout := fs.Duration("timeout", 5*time.Second, "connect timeout")
	sessionCap := fs.Duration("session", 30*time.Second, "max lifetime of a relayed connection before it's force-closed, freeing the source port")
	fs.Parse(args)

	if *localPort == "" {
		usage()
	}

	listener, err := net.Listen("tcp", ":"+*localPort)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	defer listener.Close()
	fmt.Printf("SOCKS4 proxy listening on 0.0.0.0:%s, dialing out from source port %d\n", *localPort, *sourcePort)

	dialer := sourceDialer(*sourcePort, *connectTimeout)

	for {
		client, err := listener.Accept()
		if err != nil {
			fmt.Printf("Accept error: %v\n", err)
			continue
		}
		go handleSocks4(client, dialer, *sessionCap)
	}
}

type socks4Request struct {
	host string
	port uint16
}

func handleSocks4(client net.Conn, dialer *net.Dialer, sessionCap time.Duration) {
	defer client.Close()

	req, err := readSocks4Request(client)
	if err != nil {
		fmt.Printf("Bad SOCKS4 request: %v\n", err)
		return
	}

	remote, err := dialer.Dial("tcp", net.JoinHostPort(req.host, strconv.Itoa(int(req.port))))
	if err != nil {
		fmt.Printf("Error connecting to %s:%d: %v\n", req.host, req.port, err)
		client.Write(socks4Reply(socks4Rejected))
		return
	}
	defer remote.Close()

	client.Write(socks4Reply(socks4Granted))
	fmt.Printf("Relaying %s -> %s:%d\n", client.RemoteAddr(), req.host, req.port)

	pipeBoth(client, remote, sessionCap)
}

func readSocks4Request(c net.Conn) (*socks4Request, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != socks4Version {
		return nil, fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	if hdr[1] != socks4CmdConnect {
		return nil, fmt.Errorf("unsupported SOCKS4 command %d", hdr[1])
	}
	port := binary.BigEndian.Uint16(hdr[2:4])
	ip := net.IPv4(hdr[4], hdr[5], hdr[6], hdr[7])

	if err := skipUntilNull(c); err != nil {
		return nil, err
	}

	// SOCKS4A: 0.0.0.x (x != 0) means "resolve this domain name yourself";
	// the domain follows the USERID's null terminator, also null-terminated.
	if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
		domain, err := readUntilNull(c)
		if err != nil {
			return nil, err
		}
		return &socks4Request{host: domain, port: port}, nil
	}

	return &socks4Request{host: ip.String(), port: port}, nil
}

func skipUntilNull(c net.Conn) error {
	buf := make([]byte, 1)
	for i := 0; i < maxSocks4Field; i++ {
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if buf[0] == 0 {
			return nil
		}
	}
	return fmt.Errorf("USERID field too long")
}

func readUntilNull(c net.Conn) (string, error) {
	var out []byte
	buf := make([]byte, 1)
	for i := 0; i < maxSocks4Field; i++ {
		if _, err := io.ReadFull(c, buf); err != nil {
			return "", err
		}
		if buf[0] == 0 {
			return string(out), nil
		}
		out = append(out, buf[0])
	}
	return "", fmt.Errorf("domain field too long")
}

func socks4Reply(code byte) []byte {
	return []byte{0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
}

// ---- shared piping ----

// pipeBoth relays until either side closes, or sessionCap elapses — whichever
// comes first. The cap exists because a fixed source port can only ever back
// one live connection to a given remote host:port at a time (that 4-tuple is
// unique no matter what socket options are set); if a target or client never
// closes its side, that source port stays wedged against this one target and
// every later probe of the exact same host:port fails to bind until it does.
func pipeBoth(a, b net.Conn, sessionCap time.Duration) {
	deadline := time.Now().Add(sessionCap)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)

	done := make(chan struct{}, 2)
	go pipe(a, b, done)
	go pipe(b, a, done)
	<-done // first side to close (or hit the deadline) ends the session
}

func pipe(dst, src net.Conn, done chan<- struct{}) {
	io.Copy(dst, src)
	// Unblock the paired copy: closing the write half sends FIN downstream.
	if c, ok := dst.(*net.TCPConn); ok {
		c.CloseWrite()
	}
	done <- struct{}{}
}

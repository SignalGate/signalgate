package rulesync

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeValkey is a Valkey on a loopback port that speaks just enough RESP2
// for the server's rule-cache client: the connection handshake (HELLO is
// unknown, so the client stays on RESP2; CLIENT SETINFO is OK), PING, and
// SUBSCRIBE, which it confirms or, with confirm off, never answers. It
// counts the connections it accepts and the SUBSCRIBE commands it gets. It
// can drop every connection and close each new one at once (goAway: a
// Valkey that restarts or a proxy that drops it), stop listening (down: a
// Valkey that is down, so a connect is refused) and come back on the same
// address (comeBack).
type fakeValkey struct {
	addr string
	t    *testing.T

	// confirm makes SUBSCRIBE confirmed; gone makes every connection
	// closed as soon as it is accepted.
	confirm atomic.Bool
	gone    atomic.Bool

	accepted   atomic.Int64
	subscribes atomic.Int64

	mu         sync.Mutex
	ln         net.Listener // nil while down
	conns      []net.Conn
	subscribed net.Conn // the last connection whose SUBSCRIBE was confirmed
	closed     bool
}

// startFakeValkey starts the fake; confirm sets whether it confirms a
// SUBSCRIBE. Cleanup closes it.
func startFakeValkey(t *testing.T, confirm bool) *fakeValkey {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	v := &fakeValkey{addr: ln.Addr().String(), t: t, ln: ln}
	v.confirm.Store(confirm)
	t.Cleanup(v.close)
	go v.accept(ln)
	return v
}

func (v *fakeValkey) accept(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		v.accepted.Add(1)
		if v.gone.Load() {
			_ = c.Close()
			continue
		}
		v.mu.Lock()
		v.conns = append(v.conns, c)
		v.mu.Unlock()
		go v.serve(c)
	}
}

func (v *fakeValkey) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	rd := bufio.NewReader(c)
	for {
		args, err := readRESPCommand(rd)
		if err != nil {
			return
		}
		var reply string
		switch strings.ToUpper(args[0]) {
		case "PING":
			reply = "+PONG\r\n"
		case "HELLO":
			reply = "-ERR unknown command 'HELLO'\r\n"
		case "SUBSCRIBE":
			v.subscribes.Add(1)
			if !v.confirm.Load() {
				continue // never confirmed
			}
			v.mu.Lock()
			reply = fmt.Sprintf("*3\r\n$9\r\nsubscribe\r\n%s:1\r\n", bulk(args[1]))
			_, err := io.WriteString(c, reply)
			v.subscribed = c
			v.mu.Unlock()
			if err != nil {
				return
			}
			continue
		default: // CLIENT SETINFO
			reply = "+OK\r\n"
		}
		v.mu.Lock()
		_, err = io.WriteString(c, reply)
		v.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// publish writes one message of channel to the last subscribed connection.
func (v *fakeValkey) publish(channel, payload string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.subscribed == nil {
		return fmt.Errorf("no subscribed connection")
	}
	_, err := io.WriteString(v.subscribed, "*3\r\n$7\r\nmessage\r\n"+bulk(channel)+bulk(payload))
	return err
}

// goAway drops every open connection and closes each new one at once.
func (v *fakeValkey) goAway() {
	v.gone.Store(true)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dropLocked()
}

func (v *fakeValkey) dropLocked() {
	for _, c := range v.conns {
		_ = c.Close()
	}
	v.conns, v.subscribed = nil, nil
}

// down stops listening and drops every open connection: a connect is
// refused until comeBack.
func (v *fakeValkey) down() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ln != nil {
		_ = v.ln.Close()
		v.ln = nil
	}
	v.dropLocked()
}

// comeBack listens again on the same address, if down, and serves new
// connections again.
func (v *fakeValkey) comeBack() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ln == nil && !v.closed {
		ln, err := net.Listen("tcp", v.addr)
		if err != nil {
			v.t.Errorf("fake valkey: listen again on %s: %v", v.addr, err)
			return
		}
		v.ln = ln
		go v.accept(ln)
	}
	v.gone.Store(false)
}

// close stops listening for good and drops every open connection. Safe to
// call again.
func (v *fakeValkey) close() {
	v.down()
	v.mu.Lock()
	v.closed = true
	v.mu.Unlock()
}

func bulk(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }

// readRESPCommand reads one client command, a RESP array of bulk strings.
func readRESPCommand(rd *bufio.Reader) ([]string, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "*")))
	if !strings.HasPrefix(line, "*") || err != nil || n < 1 {
		return nil, fmt.Errorf("unexpected command header %q", line)
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := rd.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(hdr, "$")))
		if !strings.HasPrefix(hdr, "$") || err != nil || size < 0 {
			return nil, fmt.Errorf("unexpected bulk header %q", hdr)
		}
		buf := make([]byte, size+2) // the value and its CRLF
		if _, err := io.ReadFull(rd, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

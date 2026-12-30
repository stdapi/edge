// Copyright 2025 Sylvain Müller. All rights reserved.
// Mount of this source code is governed by a Apache-2.0 license that can be found
// at https://github.com/stdapi/edge/blob/main/LICENSE.txt.

package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stdapi/edge/internal/pausetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// activeHandler is a proxy with one handler running on behalf of a connected client.
type activeHandler struct {
	p *Proxy
	// ctx is the context of the handler.
	ctx context.Context
	// finish makes the handler write its last bytes and return.
	finish func()
	// received waits for the client to learn the end of its connection, and returns the bytes it
	// read before.
	received func() (string, error)
}

const lastWords = "last words"

// eachActiveHandler runs test on one active handler of every protocol the proxy serves.
func eachActiveHandler(t *testing.T, test func(t *testing.T, h *activeHandler)) {
	for name, start := range map[string]func(*testing.T) *activeHandler{
		"HTTP/1.1":  activeHTTP1,
		"HTTP/2":    activeHTTP2,
		"HTTP/3":    activeHTTP3,
		"TCP":       activeTCP,
		"WebSocket": activeWebSocket,
		"QUIC":      activeQUIC,
		"UDP":       activeUDP,
	} {
		t.Run(name, func(t *testing.T) { test(t, start(t)) })
	}
}

type handlerGate struct {
	started chan context.Context
	release chan struct{}
}

func newHandlerGate(t *testing.T) *handlerGate {
	g := &handlerGate{started: make(chan context.Context, 1), release: make(chan struct{})}
	t.Cleanup(g.open)
	return g
}

func (g *handlerGate) open() {
	select {
	case <-g.release:
	default:
		close(g.release)
	}
}

func (g *handlerGate) wait(ctx context.Context) {
	g.started <- ctx
	<-g.release
}

type clientEnd struct {
	err  error
	read string
}

func (g *handlerGate) handler(t *testing.T, p *Proxy, ended <-chan clientEnd) *activeHandler {
	t.Helper()
	h := &activeHandler{p: p, finish: g.open, received: func() (string, error) {
		select {
		case end := <-ended:
			return end.read, end.err
		case <-time.After(3 * time.Second):
			return "", context.DeadlineExceeded
		}
	}}
	select {
	case h.ctx = <-g.started:
	case <-time.After(3 * time.Second):
		t.Fatal("the handler did not start")
	}
	return h
}

func readToEnd(r io.Reader) <-chan clientEnd {
	ended := make(chan clientEnd, 1)
	go func() {
		b, err := io.ReadAll(r)
		ended <- clientEnd{read: string(b), err: err}
	}()
	return ended
}

func requestThrough(client *http.Client, url string) <-chan clientEnd {
	ended := make(chan clientEnd, 1)
	go func() {
		body, err := getBody(client, url)
		ended <- clientEnd{read: body, err: err}
	}()
	return ended
}

func (g *handlerGate) serveHTTP(c *HTTPCtx) (*http.Response, error) {
	g.wait(c.Request().Context())
	return Text(http.StatusOK, lastWords), nil
}

func activeHTTP1(t *testing.T) *activeHandler {
	g, p := newHandlerGate(t), testProxy(t)
	p.MustAdd("allowed.test/", g.serveHTTP)
	return g.handler(t, p, requestThrough(proxyClient(startProxy(t, p), nil), "http://allowed.test/"))
}

func activeHTTP2(t *testing.T) *activeHandler {
	g, p := newHandlerGate(t), testProxy(t)
	p.MustAdd("allowed.test/", g.serveHTTP)
	return g.handler(t, p, requestThrough(h2cFrontClient(startProxy(t, p)), "http://allowed.test/"))
}

func activeHTTP3(t *testing.T) *activeHandler {
	ca, err := GenerateCA()
	require.NoError(t, err)
	g, p := newHandlerGate(t), testProxyWithCA(t, ca)
	p.MustAdd("allowed.test/", g.serveHTTP)
	front, _ := startQUICFront(t, p, ca)
	conn := dialQUICFront(t, front, ca)
	req, err := http.NewRequest(http.MethodGet, "http://allowed.test/", nil)
	require.NoError(t, err)
	ended := make(chan clientEnd, 1)
	go func() {
		resp, err := h3Over(t, conn).RoundTrip(req)
		if err != nil {
			ended <- clientEnd{err: err}
			return
		}
		b, err := io.ReadAll(resp.Body)
		ended <- clientEnd{read: string(b), err: err}
	}()
	return g.handler(t, p, ended)
}

func activeTCP(t *testing.T) *activeHandler {
	g, p := newHandlerGate(t), testProxy(t)
	p.MustAdd[TCP]("plain.test:25", func(c *TCPCtx) error {
		g.wait(c.Context())
		_, err := io.WriteString(c.Client(), lastWords)
		return err
	})
	conn := connectRaw(t, startProxy(t, p), "plain.test:25")
	_, err := io.WriteString(conn, "x")
	require.NoError(t, err)
	return g.handler(t, p, readToEnd(conn))
}

func activeWebSocket(t *testing.T) *activeHandler {
	g := newHandlerGate(t)
	client, p := wsThroughProxy(t, func(c *WebSocketCtx) error {
		g.wait(c.Context())
		return c.toClient.write(Frame{opcode: OpText, fin: true, payload: []byte(lastWords)})
	})
	ended := make(chan clientEnd, 1)
	go func() {
		var read string
		for {
			f, err := client.next(3 * time.Second)
			goingAway := bytes.Equal(f.payload, closePayload(closeGoingAway, ""))
			if goingAway {
				err = net.ErrClosed
			}
			if err != nil || f.head == 0x88 {
				ended <- clientEnd{read: read, err: err}
				return
			}
			read += string(f.payload)
		}
	}()
	return g.handler(t, p, ended)
}

func activeQUIC(t *testing.T) *activeHandler {
	ca, err := GenerateCA()
	require.NoError(t, err)
	g, p := newHandlerGate(t), testProxyWithCA(t, ca)
	p.MustAdd[QUIC](h3Authority, func(c *QUICCtx) error {
		st, err := c.Conn().AcceptStream(c.Context())
		if err != nil {
			return err
		}
		g.wait(c.Context())
		if _, err := io.WriteString(st, lastWords); err != nil {
			return err
		}
		return st.Close()
	})
	conn := dialRawQUIC(t, startQUIC(t, p), ca, "raw")
	st, err := conn.OpenStreamSync(t.Context())
	require.NoError(t, err)
	_, err = io.WriteString(st, "x")
	require.NoError(t, err)
	ended := make(chan clientEnd, 1)
	go func() {
		b, err := io.ReadAll(st)
		if err == nil {
			_ = conn.CloseWithError(0, "")
		}
		ended <- clientEnd{read: string(b), err: err}
	}()
	return g.handler(t, p, ended)
}

func activeUDP(t *testing.T) *activeHandler {
	origin := udpEchoOrigin(t)
	g, p := newHandlerGate(t), testProxy(t)
	p.MustAdd[UDP](origin.String(), func(c *DatagramCtx) error {
		g.wait(c.Context())
		return c.Reply([]byte(lastWords))
	})
	client, _ := udpClient(t)
	sendTo(t, client, startQUICRedirected(t, p, origin), "x")
	ended := make(chan clientEnd, 1)
	go func() {
		b, err := readDatagram(t, client, time.Second)
		ended <- clientEnd{read: b, err: err}
	}()
	return g.handler(t, p, ended)
}

func TestShutdown_WaitsForTheActiveHandlerAndItsLastBytes(t *testing.T) {
	eachActiveHandler(t, func(t *testing.T, h *activeHandler) {
		shut := make(chan error, 1)
		go func() { shut <- h.p.Shutdown(context.Background()) }()
		select {
		case err := <-shut:
			t.Fatalf("Shutdown returned %v while a handler was active", err)
		case <-time.After(300 * time.Millisecond):
		}
		require.NoError(t, h.ctx.Err(), "Shutdown interrupted the handler")
		h.finish()
		read, err := h.received()
		assert.NoError(t, err)
		assert.Equal(t, lastWords, read)
		select {
		case err := <-shut:
			assert.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("Shutdown did not return once the handler had")
		}
		requireNothingOpen(t, h.p)
	})
}

func TestShutdown_ClosesTheProxyOnceItsContextIsDone(t *testing.T) {
	eachActiveHandler(t, func(t *testing.T, h *activeHandler) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := pausetest.Now(t)
		require.ErrorIs(t, h.p.Shutdown(ctx), context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 50*time.Millisecond+2*flushTimeout+pausetest.Since(start))
		requireClosed(t, h)
	})
}

func TestClose_CancelsTheActiveHandlerWithoutWaitingForIt(t *testing.T) {
	eachActiveHandler(t, func(t *testing.T, h *activeHandler) {
		start := pausetest.Now(t)
		require.NoError(t, h.p.Close())
		assert.Less(t, time.Since(start), flushTimeout+pausetest.Since(start))
		requireClosed(t, h)
	})
}

func TestSessionClose_CancelsTheActiveHandlerAndLeavesTheProxyRunning(t *testing.T) {
	eachActiveHandler(t, func(t *testing.T, h *activeHandler) {
		var sess *Session
		h.p.srv.mu.Lock()
		for s := range h.p.srv.sessions {
			if s.handlers.active() && s.carrier == nil && !s.ended {
				sess = s
			}
		}
		h.p.srv.mu.Unlock()
		require.NotNil(t, sess)
		start := pausetest.Now(t)
		require.NoError(t, sess.Close())
		assert.Less(t, time.Since(start), flushTimeout+pausetest.Since(start))
		requireClosed(t, h)
		require.NoError(t, sess.Close(), "closing a closed session is a no-op")
		assert.False(t, h.p.srv.stopping.Load())
	})
}

func requireClosed(t *testing.T, h *activeHandler) {
	t.Helper()
	select {
	case <-h.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("the context of the handler outlived the close")
	}
	read, err := h.received()
	assert.Error(t, err)
	assert.Empty(t, read)
	h.finish()
	require.Eventually(t, func() bool {
		h.p.srv.mu.Lock()
		defer h.p.srv.mu.Unlock()
		return len(h.p.srv.sessions) == 0
	}, 3*time.Second, 5*time.Millisecond, "a session stayed registered once its handler had returned")
}

func requireNothingOpen(t *testing.T, p *Proxy) {
	t.Helper()
	p.srv.mu.Lock()
	defer p.srv.mu.Unlock()
	assert.Empty(t, p.srv.sessions)
	assert.Empty(t, p.srv.conns)
}

func TestClose_WriteOfAHandlerAfterItGetsAnOrdinaryError(t *testing.T) {
	p := testProxy(t)
	started, wrote := make(chan struct{}), make(chan error, 1)
	closed := make(chan struct{})
	p.MustAdd[TCP]("plain.test:25", func(c *TCPCtx) error {
		close(started)
		<-closed
		_, err := io.WriteString(c.Client(), lastWords)
		wrote <- err
		return err
	})
	conn := connectRaw(t, startProxy(t, p), "plain.test:25")
	_, err := io.WriteString(conn, "x")
	require.NoError(t, err)
	<-started
	require.NoError(t, p.Close())
	close(closed)
	require.ErrorIs(t, <-wrote, net.ErrClosed)
}

func TestShutdown_ClosesWhatHasNoActiveHandlerAtOnce(t *testing.T) {
	p, ca := newTLSProxy(t)
	addr := startProxy(t, p)
	silent, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer silent.Close()
	idle := tls.Client(connectRaw(t, addr, tlsName+":443"), &tls.Config{ServerName: tlsName, RootCAs: ca.CertPool(), NextProtos: []string{"http/1.1"}})
	_, err = io.WriteString(idle, "GET / HTTP/1.1\r\nHost: "+tlsName+"\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(idle)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)

	shut := make(chan error, 1)
	go func() { shut <- p.Shutdown(context.Background()) }()
	require.NoError(t, silent.SetReadDeadline(time.Now().Add(flushTimeout/2)))
	_, err = silent.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	require.NoError(t, idle.SetReadDeadline(time.Now().Add(flushTimeout/2)))
	_, err = br.ReadByte()
	assert.ErrorIs(t, err, io.EOF)
	_ = silent.Close()
	_ = idle.NetConn().Close()
	select {
	case err := <-shut:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return")
	}
}

func replyAndReturn(returned chan struct{}) QUIC {
	return func(c *QUICCtx) error {
		defer close(returned)
		st, err := c.Conn().AcceptStream(c.Context())
		if err != nil {
			return err
		}
		if _, err := io.ReadAll(st); err != nil {
			return err
		}
		if _, err := io.WriteString(st, lastWords); err != nil {
			return err
		}
		return st.Close()
	}
}

func TestShutdown_WaitsForTheReplyOfAReturnedQUICHandler(t *testing.T) {
	ca, err := GenerateCA()
	require.NoError(t, err)
	p := testProxyWithCA(t, ca)
	returned := make(chan struct{})
	p.MustAdd[QUIC](h3Authority, replyAndReturn(returned))
	conn := dialRawQUIC(t, startQUIC(t, p), ca, "raw")
	st, err := conn.OpenStreamSync(t.Context())
	require.NoError(t, err)
	_, err = io.WriteString(st, "request")
	require.NoError(t, err)
	require.NoError(t, st.Close())
	<-returned
	shut := make(chan error, 1)
	go func() { shut <- p.Shutdown(context.Background()) }()
	time.Sleep(flushTimeout / 4)
	b, err := io.ReadAll(st)
	assert.NoError(t, err)
	assert.Equal(t, lastWords, string(b))
	_ = conn.CloseWithError(0, "")
	require.NoError(t, <-shut)
}

func TestClose_EndsTheOriginLegsOfAQUICClientThatLeft(t *testing.T) {
	originCA, err := GenerateCA()
	require.NoError(t, err)
	origin, origins := rawQUICOrigin(t, originCA, h3Authority)
	ca, err := GenerateCA()
	require.NoError(t, err)
	tr := DefaultTransport()
	tr.RootCAs = poolOf(originCA)
	p, err := New(WithCA(ca), WithTransport(tr))
	require.NoError(t, err)
	left, returned := make(chan struct{}), make(chan struct{})
	p.MustAdd[QUIC](h3Authority, func(c *QUICCtx) error {
		defer close(returned)
		up, derr := c.Dial()
		if derr != nil {
			return derr
		}
		<-c.Context().Done()
		close(left)
		_, derr = up.AcceptStream(context.Background())
		return derr
	})
	conn := dialRawQUIC(t, startQUICRedirected(t, p, origin), ca, "raw")
	oc := <-origins
	require.NoError(t, conn.CloseWithError(0, ""))
	<-left
	require.NoError(t, p.Close())
	for name, ended := range map[string]<-chan struct{}{"handler": returned, "origin leg": oc.Context().Done()} {
		select {
		case <-ended:
		case <-time.After(flushTimeout):
			t.Fatalf("the %s outlived Close", name)
		}
	}
}

func TestConnectUDP_CloseOfATunnelTellsAnInnerConnectionWhoseHandlerReturned(t *testing.T) {
	p, ca, front, origin := masqueProxy(t)
	returned := make(chan struct{})
	p.MustAdd[QUIC](h3Authority, replyAndReturn(returned))
	cc := masqueClient(t, front, ca)
	pconn, _, err := openQuietTunnel(t, cc, front, net.JoinHostPort(h3Authority, "443"))
	require.NoError(t, err)
	conn, err := quic.Dial(t.Context(), pconn, net.UDPAddrFromAddrPort(origin),
		&tls.Config{ServerName: h3Authority, RootCAs: poolOf(ca), NextProtos: []string{"raw"}, MinVersion: tls.VersionTLS13},
		&quic.Config{HandshakeIdleTimeout: 3 * time.Second, InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
	require.NoError(t, err)
	st, err := conn.OpenStreamSync(t.Context())
	require.NoError(t, err)
	_, err = io.WriteString(st, "request")
	require.NoError(t, err)
	require.NoError(t, st.Close())
	<-returned
	for s := range p.Sessions() {
		if s.Tunnel() {
			require.NoError(t, s.Close())
		}
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(flushTimeout):
		t.Fatal("the tunnel closed with no CONNECTION_CLOSE for the connection it carried")
	}
	var appErr *quic.ApplicationError
	require.ErrorAs(t, context.Cause(conn.Context()), &appErr)
	assert.True(t, appErr.Remote)
	assert.Zero(t, appErr.ErrorCode)
}

type slowCloseConn struct {
	net.Conn
	closing chan struct{}
	closed  atomic.Bool
}

func (c *slowCloseConn) Close() error {
	close(c.closing)
	time.Sleep(flushTimeout / 2)
	err := c.Conn.Close()
	c.closed.Store(true)
	return err
}

func TestShutdown_WaitsForTheSocketOfAClosingDatagramFlow(t *testing.T) {
	origin := udpEchoOrigin(t)
	legs := make(chan *slowCloseConn, 1)
	tr := DefaultTransport()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		leg := &slowCloseConn{Conn: c, closing: make(chan struct{})}
		legs <- leg
		return leg, nil
	}
	p := testProxy(t, WithTransport(tr))
	p.MustAdd[UDP](origin.String(), func(c *DatagramCtx) error { return c.Forward() })
	client, _ := udpClient(t)
	sendTo(t, client, startQUICRedirected(t, p, origin), "hello")
	_, err := readDatagram(t, client, 3*time.Second)
	require.NoError(t, err)
	leg := <-legs
	sess := waitForSessions(t, p, 1)[0]
	go func() { _ = sess.Close() }()
	<-leg.closing
	require.NoError(t, p.Shutdown(context.Background()))
	assert.True(t, leg.closed.Load(), "Shutdown returned before the socket of the flow closed")
}

func TestClose_DoesNotWaitForAPeerThatNeverCloses(t *testing.T) {
	peers := map[string]func(*testing.T) (*Proxy, <-chan clientEnd){
		"client of a CONNECT-UDP tunnel over HTTP/1.1": idleTunnelClient,
		"CONNECT-UDP proxy over HTTP/1.1":              idleConnectUDPProxy,
		"HTTP/2 proxy":                                 idleHTTP2Proxy,
		"SOCKS5 UDP association":                       idleSOCKS5Proxy,
	}
	closers := map[string]func(p *Proxy) time.Time{
		"Close": func(p *Proxy) time.Time {
			start := pausetest.Now(t)
			_ = p.Close()
			return start
		},
		"Session.Close": func(p *Proxy) time.Time {
			start := pausetest.Now(t)
			for s := range p.Sessions() {
				_ = s.Close()
			}
			return start
		},
		"Shutdown past its context": func(p *Proxy) time.Time {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			_ = p.Shutdown(ctx)
			done, _ := ctx.Deadline()
			return done
		},
	}
	for peer, connect := range peers {
		for method, closeAll := range closers {
			if peer == "HTTP/2 proxy" && method == "Session.Close" {
				continue // The sessions share the connection to the proxy, which outlives them.
			}
			t.Run(peer+"/"+method, func(t *testing.T) {
				p, told := connect(t)
				start := closeAll(p)
				assert.Less(t, time.Since(start), closeTimeout-50*time.Millisecond+pausetest.Since(start), "waited for the peer to close")
				select {
				case end := <-told:
					assert.NoError(t, end.err, "the peer did not get a normal end")
				case <-time.After(3 * time.Second):
					t.Fatal("the peer was not told of the close")
				}
			})
		}
	}
}

func idleTunnelClient(t *testing.T) (*Proxy, <-chan clientEnd) {
	ca, err := GenerateCA()
	require.NoError(t, err)
	p := testProxyWithCA(t, ca)
	origin := udpEchoOrigin(t)
	p.MustAdd[UDP](origin.String(), forwardDatagram)
	client, _, err := openTunnelsH1(t, startTLSFront(t, p, ca, "http/1.1"), ca)(origin.String(), nil)
	require.NoError(t, err)
	waitForSessions(t, p, 1)
	told := make(chan clientEnd, 1)
	go func() {
		err := client.streamEnd(3 * time.Second)
		if errors.Is(err, io.EOF) {
			err = nil
		}
		told <- clientEnd{err: err}
	}()
	return p, told
}

func udpFlowThrough(t *testing.T, proxy string) *Proxy {
	origin := udpEchoOrigin(t)
	tr := DefaultTransport()
	tr.Proxy = fixedProxy(proxy)
	p := testProxy(t, WithTransport(tr))
	p.MustAdd[UDP](origin.String(), forwardDatagram)
	client, _ := udpClient(t)
	sendTo(t, client, startQUICRedirected(t, p, origin), "x")
	return p
}

func idleConnectUDPProxy(t *testing.T) (*Proxy, <-chan clientEnd) {
	up := startH1Upstream(t, nil, upgraded101)
	p := udpFlowThrough(t, "http://"+up.addr)
	peer := <-up.conns
	t.Cleanup(func() { _ = peer.conn.Close() })
	_, err := peer.br.ReadByte()
	require.NoError(t, err)
	return p, readToEnd(peer.br)
}

func idleSOCKS5Proxy(t *testing.T) (*Proxy, <-chan clientEnd) {
	up, relay := newSOCKSUpstream(t), listenUDP(t, "127.0.0.1:0")
	p := udpFlowThrough(t, up.url(""))
	w := up.greeted()
	w.want(5, 3, 0, 1, 0, 0, 0, 0, 0, 0)
	w.write([]byte{5, 0, 0}, socksAddrBytes(addrPort(relay.LocalAddr())))
	readRelay(t, relay)
	return p, readToEnd(w.conn)
}

func idleHTTP2Proxy(t *testing.T) (*Proxy, <-chan clientEnd) {
	p, told, _ := tunnelThroughHTTP2Proxy(t)
	return p, told
}

func tunnelThroughHTTP2Proxy(t *testing.T) (*Proxy, <-chan clientEnd, net.Conn) {
	ca, err := GenerateCA()
	require.NoError(t, err)
	cert, err := ca.Leaf("127.0.0.1")
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	told := make(chan clientEnd, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12})
		h2Peer(t, &toldConn{Conn: tc, told: told})
	}()
	tr := DefaultTransport()
	tr.Proxy = fixedProxy("https://" + ln.Addr().String())
	tr.RootCAs = poolOf(ca)
	p := testProxy(t, WithTransport(tr))
	p.MustAdd[TCP]("origin.test:22", func(c *TCPCtx) error { return c.Relay() })
	c, err := net.Dial("tcp", startProxy(t, p))
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_, err = io.WriteString(c, "CONNECT origin.test:22 HTTP/1.1\r\nHost: origin.test:22\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Eventually(t, func() bool {
		up := p.srv.fwd.up
		up.mu.Lock()
		defer up.mu.Unlock()
		return len(up.h2conns) == 1
	}, 3*time.Second, time.Millisecond)
	return p, told, c
}

// toldConn reports the end its reader got.
type toldConn struct {
	net.Conn
	told chan<- clientEnd
}

func (c *toldConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = nil
		}
		c.told <- clientEnd{err: err}
		return n, io.EOF
	}
	return n, nil
}

func TestShutdown_EndsAtItsContextOverAnHTTP2ProxyThatNeverCloses(t *testing.T) {
	p := afterLastTunnelThroughHTTP2Proxy(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := pausetest.Now(t)
	assert.ErrorIs(t, p.Shutdown(ctx), context.DeadlineExceeded)
	assert.Less(t, time.Since(start), flushTimeout/2+pausetest.Since(start), "waited for the proxy to close")
}

func TestClose_InterruptsAShutdownOverAnHTTP2ProxyThatNeverCloses(t *testing.T) {
	p := afterLastTunnelThroughHTTP2Proxy(t)
	shutdown := make(chan error, 1)
	go func() { shutdown <- p.Shutdown(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	start := pausetest.Now(t)
	require.NoError(t, p.Close())
	assert.Less(t, time.Since(start), flushTimeout/2+pausetest.Since(start), "waited for the proxy to close")
	assert.ErrorIs(t, <-shutdown, ErrProxyClosed)
	assert.Less(t, time.Since(start), flushTimeout/2+pausetest.Since(start), "Shutdown outlived Close")
}

// afterLastTunnelThroughHTTP2Proxy returns a proxy with no session left, connected over HTTP/2
// to a proxy that never closes.
func afterLastTunnelThroughHTTP2Proxy(t *testing.T) *Proxy {
	p, _, client := tunnelThroughHTTP2Proxy(t)
	require.NoError(t, client.(*net.TCPConn).SetLinger(0))
	require.NoError(t, client.Close())
	require.Eventually(t, func() bool {
		p.srv.mu.Lock()
		defer p.srv.mu.Unlock()
		return len(p.srv.sessions)+len(p.srv.conns) == 0
	}, 3*time.Second, time.Millisecond)
	return p
}

func TestShutdown_ConcurrentCallsBothSucceed(t *testing.T) {
	p := afterLastTunnelThroughHTTP2Proxy(t)
	other := make(chan error, 1)
	go func() { other <- p.Shutdown(context.Background()) }()
	require.NoError(t, p.Shutdown(context.Background()))
	require.NoError(t, <-other)
}

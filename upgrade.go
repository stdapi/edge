// Copyright 2025 Sylvain Müller. All rights reserved.
// Mount of this source code is governed by a Apache-2.0 license that can be found
// at https://github.com/stdapi/edge/blob/main/LICENSE.txt.

package edge

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// serveWebSocketUpgrade completes the handshake against the origin and, once it answers 101,
// hands the frames to the [WebSocket] handler.
//
// The handshake itself is forwarded as the client wrote it. A WebSocket entry serves what is
// past the 101, which is where the connection stops being HTTP, so an entry wanting a say on
// the handshake registers an [HTTP] one on the same path instead.
func (p *Proxy) serveWebSocketUpgrade(c *routeCtx, w http.ResponseWriter, r *http.Request, sess *Session) {
	handler, _ := c.entry.serve.(WebSocket)
	if handler == nil {
		p.writeStatus(w, r, http.StatusInternalServerError, "entry has no WebSocket handler")
		return
	}

	resp, err := c.http.Forward()
	if err != nil {
		p.writeStatus(w, r, http.StatusBadGateway, "websocket handshake failed: "+err.Error())
		return
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// The origin declined the upgrade. Its answer is an ordinary response and travels
		// back as one, and ends the client connection before its next bytes, which may be frames.
		w.Header().Set("Connection", "close")
		c.rq.markHeader()
		if werr := writeResponse(w, r, resp); werr != nil {
			p.logf(r.Context(), slog.LevelDebug, "write websocket handshake response", sess, werr)
			abortIfCut(w, r, werr)
		}
		return
	}

	if werr := p.spliceWebSocket(c, w, r, resp, handler); werr != nil {
		p.logf(r.Context(), slog.LevelDebug, "websocket closed", sess, werr)
	}
}

func (p *Proxy) spliceWebSocket(c *routeCtx, w http.ResponseWriter, r *http.Request, resp *http.Response, handler WebSocket) error {
	raw, top := c.takeUpstreamConn()
	backend, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return errors.New("edge: upstream returned 101 without a writable body")
	}
	defer func() { _ = backend.Close() }()

	rc := http.NewResponseController(w)
	client, brw, err := rc.Hijack()
	if err != nil {
		return fmt.Errorf("hijack for websocket upgrade: %w", err)
	}

	sctx, scancel := p.webSocketContext(r)
	defer scancel()
	pipe := &upgradedPipe{client: client, backend: backend, raw: raw, accepted: make(chan struct{})}
	sess := p.pipeSession(c, r, KindWebSocket, c.entry, pipe, sctx, scancel)
	sess.upgrade = r.Clone(r.Context())
	defer p.srv.finish(sess, pipe)
	sess.handlers.enter()
	defer sess.leave()

	aerr := p.srv.admitSession(sess, nil)
	sessionFromRequest(r).handOver()
	if aerr != nil {
		return p.refuseUpgrade(r, sess, client, raw, brw, aerr)
	}

	resp.Body = nil
	err = resp.Write(brw)
	if err == nil {
		err = brw.Flush()
	}
	if err != nil {
		close(pipe.accepted)
		_ = sess.endBy(causePeerFailed, time.Now().Add(flushTimeout))
		return fmt.Errorf("write upgrade response: %w", err)
	}

	ctx, cancel := context.WithCancelCause(sctx)
	defer cancel(nil)
	wc := &WebSocketCtx{
		ctx:      ctx,
		cancel:   cancel,
		p:        p,
		sess:     sess,
		entry:    c.entry,
		req:      r,
		resp:     resp,
		params:   c.capturedParams(),
		target:   Target{Scheme: c.scheme, Host: c.host, Port: c.port},
		identity: c.identity,
		maxFrame: p.cfg.server.maxFrameBytes,
	}
	wc.setHops(client, &hijackedReader{br: brw.Reader, conn: client}, backend, raw, top)
	defer wc.stop()
	pipe.ws.Store(wc)
	close(pipe.accepted)
	if sess.end.first() != causeNone {
		<-sess.end.done
		return nil
	}

	herr := runKindHandler(p, sess, func() error { return handler(wc) })
	cs := causeReturned
	if herr != nil {
		cs = causeHandlerErr
	}
	_ = sess.endBy(cs, time.Now().Add(flushTimeout))
	return herr
}

func (p *Proxy) refuseUpgrade(r *http.Request, sess *Session, client, raw net.Conn, brw *bufio.ReadWriter, err error) error {
	if raw != nil {
		abort(raw)
	}
	if errors.Is(err, errSessionEnded) {
		abort(client)
		return err
	}
	p.logf(r.Context(), slog.LevelDebug, "upgrade refused, the entries changed while it was admitted", sess, nil)
	err = writeRawStatus(brw, http.StatusForbidden)
	closeNormally(client)
	return err
}

func (p *Proxy) webSocketContext(r *http.Request) (context.Context, context.CancelFunc) {
	base := r.Context()
	if s := sessionFromRequest(r); s != nil {
		base = s.Context()
	}
	return context.WithCancel(context.WithoutCancel(base))
}

func (p *Proxy) serveUpgradedStream(c *routeCtx, w http.ResponseWriter, r *http.Request, resp *http.Response, sess *Session) error {
	target := Target{Scheme: c.scheme, Host: c.host, Port: c.port}
	raw, top := c.takeUpstreamConn()
	e, params := p.admitWith(target, KindTCP)
	if e == nil {
		if raw != nil {
			abort(raw)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		p.writeStatus(w, r, http.StatusForbidden, "upgrade refused, nothing serves the stream it switches to")
		return nil
	}

	handler, _ := e.serve.(TCP)
	if handler == nil {
		return errors.New("edge: TCP entry with no handler")
	}

	backend, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return errors.New("edge: upstream returned 101 without a writable body")
	}
	defer func() { _ = backend.Close() }()

	rc := http.NewResponseController(w)
	client, brw, err := rc.Hijack()
	if err != nil {
		return fmt.Errorf("hijack for protocol upgrade: %w", err)
	}

	ctx, cancel := p.hijackedContext(r)
	defer cancel()
	pipe := &upgradedPipe{client: client, backend: backend, raw: raw}
	upSess := p.pipeSession(c, r, KindTCP, e, pipe, ctx, cancel)

	sc := &TCPCtx{
		ctx:      ctx,
		p:        p,
		sess:     upSess,
		entry:    e,
		client:   heldConn{Conn: bufferedConn{Conn: client, r: &hijackedReader{br: brw.Reader, conn: client}}},
		params:   params,
		target:   target,
		identity: c.identity,
	}
	if target.Scheme == "https" {
		sc.tlsState = upSess.TLS()
	}
	sc.up.Conn = pipeConn{ReadWriteCloser: backend, raw: raw, top: top}
	sc.dialOnce.Do(func() {})
	upSess.closer = (*tcpCloser)(sc)

	defer p.srv.finish(upSess, pipe)
	upSess.handlers.enter()
	defer upSess.leave()

	aerr := p.srv.admitSession(upSess, nil)
	sessionFromRequest(r).handOver()
	if aerr != nil {
		return p.refuseUpgrade(r, upSess, client, raw, brw, aerr)
	}

	resp.Body = nil
	if err = resp.Write(brw); err == nil {
		err = brw.Flush()
	}
	if err != nil {
		_ = upSess.endBy(causePeerFailed, time.Now().Add(flushTimeout))
		return fmt.Errorf("write upgrade response: %w", err)
	}

	err = runKindHandler(p, upSess, func() error { return handler(sc) })
	sc.end(err)
	return err
}

// hijackedReader reads a hijacked connection through the buffer net/http handed back until it
// is drained, then through that buffer reset onto the connection. A read through net/http's
// own reader cancels the request context on any error, a half-close included.
type hijackedReader struct {
	br    *bufio.Reader
	conn  net.Conn
	reset bool
}

func (r *hijackedReader) Read(b []byte) (int, error) {
	if !r.reset && r.br.Buffered() == 0 {
		r.br.Reset(r.conn)
		r.reset = true
	}
	return r.br.Read(b)
}

// bufferedConn reads through a buffer that already holds bytes of the stream, the ones a
// hijack handed back or a CONNECT response left behind.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// CloseWrite forwards the half-close, which the embedded net.Conn does not promote.
func (c bufferedConn) CloseWrite() error { return closeWrite(c.Conn) }

func (c bufferedConn) Abort() { abort(c.Conn) }

// pipeConn adapts what an upgrade left behind to a net.Conn. The body of a 101 is a byte pipe
// with no addresses and no deadlines of its own, and closing it is what ends it.
type pipeConn struct {
	io.ReadWriteCloser
	// raw is the socket of the upstream connection the 101 arrived on and top the connection
	// over it, TLS included, both nil when the proxy could not record them.
	raw, top net.Conn
}

// CloseWrite half-closes the upstream connection, a close_notify under TLS.
func (c pipeConn) CloseWrite() error {
	if c.top == nil {
		return c.Close()
	}
	return closeWrite(c.top)
}

// Abort resets the upstream connection, which closing the body of the 101 ends with a FIN.
func (c pipeConn) Abort() {
	if c.raw != nil {
		abort(c.raw)
	}
	_ = c.Close()
}

func (pipeConn) LocalAddr() net.Addr              { return emptyAddr{} }
func (pipeConn) RemoteAddr() net.Addr             { return emptyAddr{} }
func (pipeConn) SetDeadline(time.Time) error      { return nil }
func (pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (pipeConn) SetWriteDeadline(time.Time) error { return nil }

var _ net.Conn = pipeConn{}

type upgradedPipe struct {
	client   net.Conn
	backend  io.Closer
	raw      net.Conn
	accepted chan struct{}
	ws       atomic.Pointer[WebSocketCtx]
}

func (u *upgradedPipe) Close() error {
	return errors.Join(u.client.Close(), u.backend.Close())
}

func (u *upgradedPipe) endBy(c cause, deadline time.Time) error {
	failed := formOf(framed, c) == formFailed
	if u.accepted != nil && !failed {
		waitUntil(u.accepted, deadline)
	}
	if ws := u.ws.Load(); ws != nil {
		if failed {
			ws.abortHops(deadline)
		} else {
			ws.endBy(c.immediate(), deadline)
		}
		return nil
	}
	backend, ok := u.backend.(net.Conn)
	if !ok {
		backend = u.raw
	}
	var aborting sync.WaitGroup
	for _, conn := range []net.Conn{u.client, backend} {
		if conn != nil {
			aborting.Go(func() { abortBy(conn, deadline) })
		}
	}
	aborting.Wait()
	return u.backend.Close()
}

// pipeSession describes the connection an upgrade leaves behind, served by e, living under ctx.
//
// It gets a session of its own because a request routes on its Host header, which can differ
// from the CONNECT authority. Reusing the connection's would report an authority the pipe does
// not talk to, and a sweep would keep the wrong one.
func (p *Proxy) pipeSession(c *routeCtx, r *http.Request, kind Kind, e *entry, pipe *upgradedPipe,
	ctx context.Context, cancel context.CancelFunc,
) *Session {
	target := Target{Scheme: c.scheme, Host: c.host, Port: c.port}
	sess := newSession(p, ctx, nil, target, kind, protoOfRequest(r))
	sess.cancel = cancel
	sess.closer = pipe
	if from := sessionFromRequest(r); from != nil {
		sess.carrier = from.carrier
	}
	sess.entry.Store(e)
	// An upgrade outlives the request that established it, so a revocation can only reach it
	// through the identity that request carried.
	sess.identity = c.identity

	front := c.sess
	if front == nil {
		return sess
	}
	sess.remoteAddr = front.remoteAddr
	sess.localAddr = front.localAddr
	sess.clientHello.Store(front.clientHello.Load())
	sess.upstream, sess.dial = front.upstream, front.dial
	sess.transparent = front.transparent
	if state := front.tlsState.Load(); state != nil {
		sess.tlsState.Store(state)
	} else {
		// The explicit proxy reached over TLS builds its session before the handshake, so
		// the state only exists behind the connection.
		sess.pendingTLS = front.pendingTLS
	}
	return sess
}

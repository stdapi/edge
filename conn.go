// Copyright 2025 Sylvain Müller. All rights reserved.
// Mount of this source code is governed by a Apache-2.0 license that can be found
// at https://github.com/stdapi/edge/blob/main/LICENSE.txt.

package edge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stdapi/edge/internal/netutil"
)

const (
	copyBufSize     = 32 * 1024
	defaultPeekSize = 4096
)

var copyBufPool = sync.Pool{New: func() any { return new([copyBufSize]byte) }}

// peekConn is a net.Conn that reads ahead for a sniff and hands the bytes on. The read-ahead
// is released once consumed, so a placed connection keeps no buffer of its own.
type peekConn struct {
	net.Conn
	// err is the error a read of Peek returned, which a socket reports once, so Read returns it
	// once the bytes before it are delivered. A timeout stays out of it, since a later read may
	// succeed.
	err error
	buf []byte
	max int
	// lateHello has the first read refuse a TLS ClientHello, set on a connection placed at its
	// sniff timeout, which the proxy can no longer terminate.
	lateHello bool
}

// errLateClientHello ends a connection placed as a byte stream after its client began TLS.
var errLateClientHello = errors.New("edge: a ClientHello after the sniff timeout, which the proxy cannot terminate")

func newPeekConn(c net.Conn, buffered []byte, max int) *peekConn {
	return &peekConn{Conn: c, buf: buffered[:len(buffered):len(buffered)], max: max}
}

func (c *peekConn) Read(b []byte) (int, error) {
	if c.lateHello {
		hello, err := c.clientHello()
		if hello {
			return 0, errLateClientHello
		}
		if isTimeout(err) {
			// A read that times out before the first bytes decides nothing.
			return 0, err
		}
		// The bytes buffered are delivered first, then the error of the peek.
		c.lateHello = false
	}
	if len(c.buf) == 0 {
		if err := c.err; err != nil {
			c.err = nil
			return 0, err
		}
		return c.Conn.Read(b)
	}
	n := copy(b, c.buf)
	c.buf = c.buf[n:]
	if len(c.buf) == 0 {
		c.buf = nil
	}
	return n, nil
}

// clientHello reports whether the next bytes are the record header of a TLS ClientHello, with
// the error of the read that left the question open.
func (c *peekConn) clientHello() (bool, error) {
	head, err := c.Peek(1)
	if err != nil || head[0] != tlsHandshakeRecord {
		return false, err
	}
	head, err = c.Peek(6)
	if err != nil {
		return false, err
	}
	return head[1] == 0x03 && head[5] == tlsClientHello, nil
}

func (c *peekConn) Buffered() int { return len(c.buf) }

// peerFailure returns the error of a peek the peer failed, nil for none.
func (c *peekConn) peerFailure() error {
	if peerEndIn(c.err) == peerFailed {
		return c.err
	}
	return nil
}

// Peek returns the next n bytes without consuming them, [bufio.ErrBufferFull] past max, and
// what arrived before a read error.
func (c *peekConn) Peek(n int) ([]byte, error) {
	if n > c.max {
		return c.buf, bufio.ErrBufferFull
	}
	empty := 0
	for len(c.buf) < n {
		if c.err != nil {
			return c.buf, c.err
		}
		if cap(c.buf) < n {
			grown := make([]byte, len(c.buf), min(c.max, max(n, 2*cap(c.buf), defaultPeekSize)))
			copy(grown, c.buf)
			c.buf = grown
		}
		m, err := c.Conn.Read(c.buf[len(c.buf):cap(c.buf)])
		c.buf = c.buf[:len(c.buf)+m]
		if err != nil {
			if !isTimeout(err) {
				c.err = err
			}
			return c.buf, err
		}
		if m == 0 {
			empty++
			if empty == 100 {
				return c.buf, io.ErrNoProgress
			}
		}
	}
	return c.buf[:n], nil
}

// CloseWrite forwards the half-close, which the embedded net.Conn does not promote.
func (c *peekConn) CloseWrite() error { return closeWrite(c.Conn) }

func (c *peekConn) Abort() { abort(c.Conn) }

// closeWriter is implemented by connections that can be half-closed, which is how a relay
// tells the far end that one direction is done without tearing down the other.
type closeWriter interface {
	CloseWrite() error
}

type singleConnListener struct {
	conn     net.Conn
	addr     net.Addr
	done     chan struct{}
	connDone chan struct{}
	once     sync.Once
	mu       sync.Mutex
	taken    bool
}

func servedOf(c net.Conn) *servedConn {
	if t, ok := c.(*tlsServedConn); ok {
		return t.servedConn
	}
	return c.(*servedConn)
}

func newSingleConnListener(c net.Conn, sess *Session, state *tls.ConnectionState) *singleConnListener {
	l := &singleConnListener{
		addr:     c.LocalAddr(),
		done:     make(chan struct{}),
		connDone: make(chan struct{}),
	}
	sc := &servedConn{Conn: c, sess: sess, l: l}
	sc.connEnd.sess.Store(sess)
	l.conn = sc
	if state != nil {
		l.conn = &tlsServedConn{servedConn: sc, state: state}
	}
	return l
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	if c != nil {
		l.taken = true
	}
	l.mu.Unlock()

	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }

func (l *singleConnListener) wait() {
	l.mu.Lock()
	taken := l.taken
	l.mu.Unlock()
	if taken {
		<-l.connDone
	}
}

type servedConn struct {
	net.Conn
	sess *Session
	l    *singleConnListener
	connEnd
	once sync.Once
}

func (c *servedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.noteRead(err)
	return n, err
}

func (c *servedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.noteWrite(err)
	}
	return n, err
}

func (c *servedConn) Close() error {
	if c.headerTimedOut() {
		c.Abort()
		return nil
	}
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *servedConn) CloseWrite() error { return closeWrite(c.Conn) }

func (c *servedConn) Abort() {
	abort(c.Conn)
	c.release()
}

func (c *servedConn) release() {
	c.once.Do(func() {
		close(c.l.connDone)
		_ = c.l.Close()
	})
}

type tlsServedConn struct {
	*servedConn
	state *tls.ConnectionState
}

func (c *tlsServedConn) ConnectionState() tls.ConnectionState { return *c.state }

func servedConnOf(c net.Conn) *servedConn {
	switch c := c.(type) {
	case *servedConn:
		return c
	case *tlsServedConn:
		return c.servedConn
	}
	return nil
}

type connEnd struct {
	sess       atomic.Pointer[Session]
	failure    atomic.Pointer[error]
	timedOut   atomic.Bool
	ending     atomic.Bool
	peer       atomic.Uint32
	halfClosed atomic.Bool
}

const (
	peerClean uint32 = 1 + iota
	peerFailed
)

func (s *connEnd) noteRead(err error) {
	if err == nil || s.ending.Load() {
		return
	}
	if isTimeout(err) {
		s.timedOut.Store(true)
		return
	}
	if peerEndIn(err) == peerFailed {
		s.fail(err)
	}
	notePeerEnd(&s.peer, err)
}

func (s *connEnd) fail(err error) {
	if s.failure.Load() == nil {
		e := err
		s.failure.CompareAndSwap(nil, &e)
	}
}

func (s *connEnd) noteWrite(err error) {
	if peerEndIn(err) == 0 || s.ending.Load() || s.halfClosed.Load() {
		return
	}
	s.fail(err)
	s.peer.CompareAndSwap(0, peerFailed)
}

func notePeerEnd(peer *atomic.Uint32, err error) {
	if p := peerEndIn(err); p != 0 {
		peer.CompareAndSwap(0, p)
	}
}

func peerEndIn(err error) uint32 {
	switch {
	case err == nil, isTimeout(err), errors.Is(err, net.ErrClosed):
		return 0
	case errors.Is(err, io.EOF):
		return peerClean
	}
	return peerFailed
}

func peerEndOf(c net.Conn) uint32 {
	for range 8 {
		if c == nil {
			return 0
		}
		switch w := c.(type) {
		case *tlsConn:
			if p := w.peer.Load(); p != 0 {
				return p
			}
		case *cancelConn:
			return w.peer.Load()
		case cancelTLSConn:
			return w.peer.Load()
		case *boundedTLSConn:
			return w.peer.Load()
		}
		c = inner(c)
	}
	return 0
}

func (s *connEnd) causeOfEnd() cause {
	peer := s.peer.Load()
	switch {
	case s.headerTimedOut():
		return causeTimeout
	case peer == peerFailed:
		return causePeerFailed
	case peer == peerClean:
		return causePeer
	case s.timedOut.Load():
		return causeIdle
	}
	return causeReturned
}

func (s *connEnd) headerTimedOut() bool {
	if !s.timedOut.Load() || s.ending.Load() {
		return false
	}
	sess := s.sess.Load()
	return sess == nil || !sess.requested.Load() && sess.end.first() == causeNone
}

func (s *connEnd) closed() {
	sess := s.sess.Load()
	switch {
	case sess == nil:
	case sess.end.first() != causeNone:
		sess.cancel()
	default:
		go func() { _ = sess.endBy(s.causeOfEnd(), time.Now().Add(flushTimeout)) }()
	}
}

type cancelConn struct {
	net.Conn
	connEnd
}

func (c *cancelConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.noteRead(err)
	return n, err
}

func (c *cancelConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.noteWrite(err)
	}
	return n, err
}

func (c *cancelConn) Close() error {
	if c.headerTimedOut() {
		lingerZero(c.Conn)
	}
	err := c.Conn.Close()
	c.closed()
	return err
}

func (c *cancelConn) Abort() {
	lingerZero(c.Conn)
	_ = c.Close()
}

func (c *cancelConn) CloseWrite() error {
	c.halfClosed.Store(true)
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

type cancelListener struct {
	net.Listener
}

func (l cancelListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*tls.Conn); ok {
		return &boundedTLSConn{Conn: tc, done: make(chan struct{})}, nil
	}
	if _, ok := c.(connectionStater); ok {
		return cancelTLSConn{&cancelConn{Conn: c}}, nil
	}
	return &cancelConn{Conn: c}, nil
}

type cancelTLSConn struct{ *cancelConn }

func (c cancelTLSConn) ConnectionState() tls.ConnectionState {
	return c.Conn.(connectionStater).ConnectionState()
}

func (c cancelTLSConn) HandshakeContext(ctx context.Context) error {
	if h, ok := c.Conn.(interface{ HandshakeContext(context.Context) error }); ok {
		return h.HandshakeContext(ctx)
	}
	return nil
}

// boundedTLSConn bounds the close of a TLS connection the caller's listener established, as
// tlsConn does for the connections the proxy creates: its close_notify is written within
// flushTimeout, none after a failed write, and a later Close returns once the first ended.
type boundedTLSConn struct {
	*tls.Conn
	done chan struct{}
	connEnd
	once   sync.Once
	failed atomic.Bool
	// noNotify is set once the connection half-closed with a FIN and no close_notify, which its
	// Close then writes neither.
	noNotify atomic.Bool
}

func (c *boundedTLSConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.failed.Store(true)
		c.noteWrite(err)
	}
	return n, err
}

func (c *boundedTLSConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.noteRead(err)
	return n, err
}

func (c *boundedTLSConn) Close() error {
	c.once.Do(func() {
		defer close(c.done)
		switch {
		case c.headerTimedOut():
			abort(c.NetConn())
			return
		case c.noNotify.Load():
			_ = c.NetConn().Close()
			return
		}
		c.bounded(c.Conn.Close)
	})
	<-c.done
	c.closed()
	return nil
}

// CloseWrite half-closes the connection as tlsConn does, close_notify then the half-close of its
// socket on TLS 1.3, nothing before Close on TLS 1.2.
func (c *boundedTLSConn) CloseWrite() error {
	if c.ConnectionState().Version < tls.VersionTLS13 {
		return nil
	}
	c.halfClosed.Store(true)
	c.bounded(c.Conn.CloseWrite)
	return closeWrite(c.NetConn())
}

// bounded runs a close that writes a close_notify, and resets the socket instead after a
// failed write or once flushTimeout has passed.
func (c *boundedTLSConn) bounded(close func() error) {
	c.boundedBy(time.Now().Add(flushTimeout), close)
}

// boundedBy is bounded ending at deadline.
func (c *boundedTLSConn) boundedBy(deadline time.Time, close func() error) {
	if c.failed.Load() {
		abort(c.NetConn())
		return
	}
	closed := make(chan struct{})
	go func() {
		_ = close()
		closed <- struct{}{}
	}()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-closed:
	case <-t.C:
		abort(c.NetConn())
		<-closed
	}
}

func (c *boundedTLSConn) Abort() { abort(c.NetConn()) }

// idleTracker resets both ends of a relay once neither direction has moved a byte for the
// configured duration. A zero duration leaves it disarmed.
type idleTracker struct {
	timer   *time.Timer
	conns   []net.Conn
	timeout time.Duration
	armed   atomic.Bool
	// expired is set once the timer fired, its failed ends replacing the end of each copy.
	expired atomic.Bool
	mu      sync.Mutex
	stopped bool
}

func newIdleTracker(timeout time.Duration, conns ...net.Conn) *idleTracker {
	t := &idleTracker{timeout: timeout, conns: conns}
	if timeout > 0 {
		t.start(timeout)
	}
	return t
}

// start must be called with the lock held, or before the tracker is shared.
func (t *idleTracker) start(d time.Duration) {
	t.timeout = d
	t.timer = time.AfterFunc(d, func() {
		t.expired.Store(true)
		var wg sync.WaitGroup
		for _, c := range t.conns {
			wg.Go(func() { abortAfterFlush(c) })
		}
		wg.Wait()
	})
	t.armed.Store(true)
}

// touch is a no-op on a nil tracker, which is what a copy with no idleness to track passes.
func (t *idleTracker) touch() {
	if t == nil || !t.armed.Load() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.stopped {
		t.timer.Reset(t.timeout)
	}
}

func (t *idleTracker) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = true
	if t.timer != nil {
		t.timer.Stop()
	}
}

// h2Stream adapts an HTTP/2 or HTTP/3 CONNECT stream to a net.Conn, so the same termination
// code serves it as an HTTP/1.1 hijacked connection.
//
// Writes are serialized and refused once the stream is closed. A response writer is only
// valid while its handler runs, and the HTTP/2 server writes some frames from goroutines it
// does not wait for: without the guard, one of those could reach the writer after the
// CONNECT handler returned.
type h2Stream struct {
	r        *deadlineReader
	body     io.ReadCloser
	w        http.ResponseWriter
	flushErr flushErrorer
	flusher  http.Flusher
	local    net.Addr
	remote   net.Addr
	// h3 is the response writer of an HTTP/3 stream, nil on HTTP/2.
	h3 http3.HTTPStreamer
	// str is the HTTP/3 stream once taken from its response writer, which is not safe for
	// concurrent use, guarded by wmu.
	str *http3.Stream

	// wdeadline is the HTTP/2 write deadline. net/http resets the stream when its own deadline
	// passes, a write in flight or not.
	wdeadline time.Time   // guarded by dmu
	wtimer    *time.Timer // guarded by dmu

	cmu      sync.Mutex
	wmu      sync.Mutex
	dmu      sync.Mutex
	closed   atomic.Bool
	aborted  atomic.Bool
	expired  atomic.Bool
	answered bool // guarded by wmu
	sent     bool // guarded by wmu
	finished bool // guarded by cmu
}

func newH2Stream(w http.ResponseWriter, r *http.Request, local, remote net.Addr) *h2Stream {
	s := &h2Stream{r: newDeadlineReader(r.Body), body: r.Body, w: w, local: local, remote: remote}
	s.h3, _ = w.(http3.HTTPStreamer)
	if f, ok := w.(flushErrorer); ok {
		s.flushErr = f
	} else if f, ok := w.(http.Flusher); ok {
		s.flusher = f
	}
	return s
}

// flushErrorer is the flush with an error that http.ResponseController looks for first.
type flushErrorer interface{ FlushError() error }

func (s *h2Stream) flush() error {
	if s.flushErr != nil {
		return s.flushErr.FlushError()
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

func (s *h2Stream) Read(b []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := s.r.Read(b)
	if err != nil {
		if se, ok := errors.AsType[*quic.StreamError](err); ok && se.Remote {
			// RFC 9114 4.4, a client resetting its direction has the proxy reset the other.
			if s.h3 != nil {
				s.reset(http3.ErrCodeConnectError)
			}
		}
	}
	return n, err
}

// writeHeader writes and flushes the response header under the write lock, so a stream closed
// first gets no header and a reset waits for a header being written. An HTTP/3 stream is taken
// with its header, since quic-go hands over no stream once a body byte went through the writer.
func (s *h2Stream) writeHeader(code int) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() || s.str != nil {
		return
	}
	s.w.WriteHeader(code)
	s.answered = true
	if s.h3 != nil {
		// A header that failed to go out is retried by the next write.
		_, _ = s.takeLocked()
		return
	}
	_ = s.flush()
}

func (s *h2Stream) Write(b []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() || s.sent {
		return 0, net.ErrClosed
	}
	if s.h3 != nil {
		str, err := s.takeLocked()
		if err != nil {
			return 0, err
		}
		n, err := str.Write(b)
		if err != nil {
			// The write may have left its DATA frame unfinished, which a FIN would truncate.
			str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
		}
		return n, err
	}
	if s.expired.Load() {
		return 0, os.ErrDeadlineExceeded
	}

	n, err := s.w.Write(b)
	// A CONNECT stream is a byte pipe with no framing of its own: without an explicit
	// flush the data sits in the response buffer until enough of it accumulates. Bytes a
	// failed flush left in the buffer were not sent.
	if ferr := s.flush(); err == nil && ferr != nil {
		return 0, ferr
	}
	return n, err
}

func (s *h2Stream) Close() error {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if !s.stop(false) {
		return nil
	}
	return s.endReads()
}

// endReads ends the reads of the request body. The Close of an HTTP/3 body sends STOP_SENDING
// H3_REQUEST_CANCELLED, so the reads end with a read deadline there, and quic-go sends
// STOP_SENDING H3_NO_ERROR, or its own code, as the handler returns. Called with cmu locked.
func (s *h2Stream) endReads() error {
	if s.h3 == nil {
		return s.body.Close()
	}
	s.wmu.Lock()
	str := s.str
	s.wmu.Unlock()
	if str != nil {
		// quic-go leaves a stream it handed over alone as the handler returns.
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		return nil
	}
	return http.NewResponseController(s.w).SetReadDeadline(time.Unix(1, 0))
}

// takeLocked returns the HTTP/3 stream, taken once, with the response header when one was
// written and with none otherwise. The caller holds wmu.
func (s *h2Stream) takeLocked() (*http3.Stream, error) {
	if s.str == nil {
		// quic-go sends the header on a flush alone, which would answer 200 with none written.
		if s.answered {
			if err := s.flush(); err != nil {
				return nil, err
			}
		}
		s.str = s.h3.HTTPStream()
	}
	return s.str, nil
}

func (s *h2Stream) stop(reset bool) bool {
	if s.closed.Swap(true) {
		return false
	}
	if reset || !s.wmu.TryLock() {
		_ = http.NewResponseController(s.w).SetWriteDeadline(time.Now())
		return true
	}
	s.wmu.Unlock()
	return true
}

func (s *h2Stream) Abort() {
	if s.h3 != nil {
		s.reset(http3.ErrCodeConnectError)
		return
	}
	s.aborted.Store(true)
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if s.finished || !s.stop(true) {
		return
	}
	_ = s.body.Close()
}

type connectStreamCloser struct{ s *h2Stream }

func (c connectStreamCloser) endBy(cs cause, _ time.Time) error {
	if formOf(byteStream, cs) == formNormal {
		_ = c.s.Close()
	} else {
		c.s.Abort()
	}
	return nil
}

func (s *h2Stream) reset(code http3.ErrCode) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if s.finished {
		return
	}
	s.stop(false)
	s.wmu.Lock()
	if s.str == nil {
		s.str = s.h3.HTTPStream()
	}
	str := s.str
	s.wmu.Unlock()
	str.CancelWrite(quic.StreamErrorCode(code))
	str.CancelRead(quic.StreamErrorCode(code))
}

func (s *h2Stream) finish() {
	s.cmu.Lock()
	s.finished = true
	if s.stop(false) {
		_ = s.endReads()
	}
	s.cmu.Unlock()
	s.dmu.Lock()
	if s.wtimer != nil {
		s.wtimer.Stop()
	}
	s.dmu.Unlock()
	s.wmu.Lock()
	if s.str != nil && !s.sent {
		s.sent = true
		_ = s.str.Close()
	}
	s.wmu.Unlock()
}

func (s *h2Stream) http3() bool { return s.h3 != nil }

// CloseWrite ends the proxy-to-client direction of an HTTP/3 stream, which goes on receiving. An
// HTTP/2 handler cannot end its half of a stream alone, so on HTTP/2 the stream stops reading,
// its reads return io.EOF, and the end of the handler ends the stream.
func (s *h2Stream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	if s.sent {
		return nil
	}
	s.sent = true
	if s.h3 == nil {
		s.r.end(io.EOF)
		return s.body.Close()
	}
	str, err := s.takeLocked()
	if err != nil {
		return err
	}
	return str.Close()
}

func (s *h2Stream) LocalAddr() net.Addr  { return s.local }
func (s *h2Stream) RemoteAddr() net.Addr { return s.remote }

func (s *h2Stream) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

// SetReadDeadline bounds a read the way a socket would. An HTTP/2 request body has no
// deadline of its own, and the protocol sniff needs one: without it a stream carrying a
// server-first protocol parks the read forever instead of being served as the byte stream it
// is.
func (s *h2Stream) SetReadDeadline(t time.Time) error {
	s.r.setDeadline(t)
	return nil
}

// SetWriteDeadline bounds the writes that follow, as on a socket. On HTTP/2 a write still
// blocked when the deadline passes resets the stream, the only way it returns.
func (s *h2Stream) SetWriteDeadline(t time.Time) error {
	if s.h3 != nil {
		s.cmu.Lock()
		defer s.cmu.Unlock()
		if s.closed.Load() {
			return net.ErrClosed
		}
		return http.NewResponseController(s.w).SetWriteDeadline(t)
	}
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.wdeadline = t
	s.expired.Store(false)
	if s.wtimer != nil {
		s.wtimer.Stop()
	}
	if t.IsZero() {
		return nil
	}
	if d := time.Until(t); d > 0 {
		if s.wtimer == nil {
			s.wtimer = time.AfterFunc(d, s.expire)
		} else {
			s.wtimer.Reset(d)
		}
		return nil
	}
	s.expireLocked()
	return nil
}

// expire runs when the write deadline passes, and does nothing when the deadline moved after
// the timer was armed.
func (s *h2Stream) expire() {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if s.wdeadline.IsZero() || time.Now().Before(s.wdeadline) {
		return
	}
	s.expireLocked()
}

// expireLocked fails the writes that follow and resets the stream under the one in flight. dmu
// must be held.
func (s *h2Stream) expireLocked() {
	s.expired.Store(true)
	if s.wmu.TryLock() {
		s.wmu.Unlock()
		return
	}
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if !s.closed.Load() {
		_ = http.NewResponseController(s.w).SetWriteDeadline(time.Now())
	}
}

// deadlineReader gives a reader that has no deadline of its own one, by keeping at most one
// read outstanding and handing back what it produced on the next call. A read the deadline cut
// short is not lost: it is still running, and its result is the first thing the next read
// sees.
type deadlineReader struct {
	r        io.Reader
	err      error
	res      chan readResult
	deadline time.Time
	// changed is closed when the deadline moves under a blocked read.
	changed chan struct{}
	// buf is the one buffer the reading goroutine fills. It is handed out again only once
	// that goroutine has delivered and rest is drained, so a read never writes into bytes a
	// caller is still holding.
	buf  []byte
	rest []byte
	mu   sync.Mutex
	// pending is set while a read goroutine is still running for this reader.
	pending bool
	// ended keeps the error end set past a read in flight.
	ended   bool
	waiting int
}

type readResult struct {
	err error
	b   []byte
}

func newDeadlineReader(r io.Reader) *deadlineReader {
	return &deadlineReader{r: r, res: make(chan readResult, 1)}
}

// end makes every later read return err, the bytes not yet read dropped.
func (d *deadlineReader) end(err error) {
	d.mu.Lock()
	d.ended, d.err, d.rest = true, err, nil
	d.wakeLocked()
	d.mu.Unlock()
}

func (d *deadlineReader) setDeadline(t time.Time) {
	d.mu.Lock()
	d.deadline = t
	d.wakeLocked()
	d.mu.Unlock()
}

// wakeLocked wakes the blocked reads, which look again at the deadline, the bytes left and the
// error. d.mu must be held.
func (d *deadlineReader) wakeLocked() {
	if d.waiting > 0 && d.changed != nil {
		close(d.changed)
		d.changed = nil
	}
}

func (d *deadlineReader) Read(b []byte) (int, error) {
	d.mu.Lock()
	for {
		if len(d.rest) > 0 {
			n := copy(b, d.rest)
			d.rest = d.rest[n:]
			d.mu.Unlock()
			return n, nil
		}
		if d.err != nil {
			err := d.err
			d.mu.Unlock()
			return 0, err
		}
		if !d.pending {
			d.pending = true
			if cap(d.buf) < len(b) {
				d.buf = make([]byte, max(len(b), copyBufSize))
			}
			buf := d.buf[:cap(d.buf)]
			go func() {
				n, err := d.r.Read(buf)
				d.res <- readResult{b: buf[:n], err: err}
			}()
		}

		deadline := d.deadline
		if d.changed == nil {
			d.changed = make(chan struct{})
		}
		changed := d.changed
		d.waiting++
		d.mu.Unlock()

		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}

		var res readResult
		got := false
		select {
		case res = <-d.res:
			got = true
		case <-timeout:
		case <-changed:
		}
		if timer != nil {
			timer.Stop()
		}
		d.mu.Lock()
		d.waiting--
		if !got {
			if changed != d.changed {
				continue
			}
			d.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}

		d.pending = false
		if d.ended {
			err := d.err
			d.mu.Unlock()
			return 0, err
		}
		d.err = res.err
		n := copy(b, res.b)
		d.rest = res.b[n:]
		d.wakeLocked()
		err := d.err
		if n > 0 {
			// The bytes come first; the error is reported on the read that finds nothing
			// left, which is what a socket does.
			err = nil
		}
		d.mu.Unlock()
		return n, err
	}
}

type emptyAddr struct{}

func (emptyAddr) Network() string { return "peek" }
func (emptyAddr) String() string  { return "peek" }

func getCopyBuf() []byte  { return copyBufPool.Get().(*[copyBufSize]byte)[:] }
func putCopyBuf(b []byte) { copyBufPool.Put((*[copyBufSize]byte)(b[:copyBufSize])) }

func cancelConnOf(c net.Conn) *connEnd {
	for {
		switch cc := c.(type) {
		case *cancelConn:
			return &cc.connEnd
		case cancelTLSConn:
			return &cc.connEnd
		case *boundedTLSConn:
			return &cc.connEnd
		case interface{ NetConn() net.Conn }:
			c = cc.NetConn()
		default:
			return nil
		}
	}
}

// writeError is an error of the destination of a copy, which is how the end of a copy is
// passed to the side that did not fail.
type writeError struct{ error }

func (e writeError) Unwrap() error { return e.error }

func copyStream(dst io.Writer, src io.Reader, idle *idleTracker) (int64, error) {
	buf := getCopyBuf()
	defer putCopyBuf(buf)

	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			idle.touch()
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				return total, writeError{werr}
			}
			if w != n {
				return total, writeError{io.ErrShortWrite}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func halfClose(c net.Conn) { _ = closeWrite(c) }

// endCopy passes the end of a copy from src to dst on. The peer's end of src half-closes dst,
// and any other end of either side resets the other, a close or a deadline on this side
// included.
func endCopy(src, dst net.Conn, err error) {
	switch {
	case err == nil || errors.Is(err, io.EOF):
		if t := tlsOf(src); t != nil && t.socket.eof.Load() {
			// The peer ended its socket without close_notify, which the other side reads as
			// such too.
			finWithoutNotify(dst)
			return
		}
		halfClose(dst)
	case errors.As(err, new(writeError)):
		// What src was sent before still reaches it.
		abortAfterFlush(src)
	default:
		abortAfterFlush(dst)
	}
}

func abortAfterFlush(c net.Conn) { abortBy(c, time.Now().Add(flushTimeout)) }

func abortBy(c net.Conn, deadline time.Time) {
	if sock := socketOf(c); sock != nil {
		for time.Now().Before(deadline) {
			if n, err := netutil.UnsentBytes(sock); err != nil || n == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	abort(c)
}

// socketOf returns the socket under the wrappers of c, nil when there is none.
func socketOf(c net.Conn) net.Conn {
	for range 8 {
		if _, ok := c.(syscall.Conn); ok || c == nil {
			return c
		}
		c = inner(c)
	}
	return nil
}

// inner returns the connection c wraps, nil when c wraps none or is not a wrapper of this
// package.
func inner(c net.Conn) net.Conn {
	switch w := c.(type) {
	case *peekConn:
		return w.Conn
	case *heldConn:
		return w.Conn
	case bufferedConn:
		return w.Conn
	case *servedConn:
		return w.Conn
	case *tlsServedConn:
		return w.Conn
	case *cancelConn:
		return w.Conn
	case cancelTLSConn:
		return w.Conn
	case transparentConn:
		return w.Conn
	case *shapedConn:
		return w.Conn
	case *ownConn:
		return w.Conn
	case *gatedConn:
		return w.Conn
	case httpCloser:
		return w.Conn
	case tlsSchemeConn:
		return w.Conn
	case pipeConn:
		if w.top != nil {
			return w.top
		}
		return w.raw
	case interface{ NetConn() net.Conn }:
		return w.NetConn()
	}
	return nil
}

// tlsOf returns the TLS connection of the proxy under the wrappers of c, nil when there is none.
func tlsOf(c net.Conn) *tlsConn {
	for range 8 {
		if t, ok := c.(*tlsConn); ok || c == nil {
			return t
		}
		c = inner(c)
	}
	return nil
}

// boundedTLSOf returns the TLS connection of a caller's listener under the wrappers of c, nil
// when there is none.
func boundedTLSOf(c net.Conn) *boundedTLSConn {
	for range 8 {
		if t, ok := c.(*boundedTLSConn); ok || c == nil {
			return t
		}
		c = inner(c)
	}
	return nil
}

func finWithoutNotify(c net.Conn) {
	if b := boundedTLSOf(c); b != nil {
		b.noNotify.Store(true)
		halfClose(b.NetConn())
		return
	}
	t := tlsOf(c)
	if t == nil {
		halfClose(c)
		return
	}
	t.noNotify.Store(true)
	halfClose(t.socket.Conn)
}

type aborter interface {
	Abort()
}

func abort(c net.Conn) {
	switch c := c.(type) {
	case aborter:
		c.Abort()
	case *tls.Conn:
		abort(c.NetConn())
	case *net.TCPConn:
		_ = c.SetLinger(0)
		_ = c.Close()
	default:
		_ = c.Close()
	}
}

// tlsConn wraps the TLS connections the proxy serves and dials itself. crypto/tls gives its
// close_notify a write deadline of five seconds, and a peer that stopped reading makes a close
// last that long.
type tlsConn struct {
	*tls.Conn
	socket tlsSocket
	once   sync.Once
	// noNotify closes the connection with no close_notify, its peer having ended without one.
	noNotify atomic.Bool
	// peer is how the peer ended the connection as a read of the TLS layer reported it,
	// peerClean or peerFailed, zero before. Over the socket of a front, the TLS layer writes the
	// record of that socket instead.
	peer atomic.Uint32
}

func (c *tlsConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil {
		return n, nil
	}
	peer := frontPeerOf(c.socket.Conn)
	if peer == nil {
		notePeerEnd(&c.peer, err)
		return n, err
	}
	// A failed end of TLS replaces the FIN under it, and a failed end the socket observed first
	// stays.
	if p := peerEndIn(err); p == peerFailed {
		peer.Store(p)
	} else if p != 0 {
		peer.CompareAndSwap(0, p)
	}
	return n, err
}

// frontPeerOf returns the record of the end of the peer the socket of a front under c keeps, nil
// when c is over no such socket.
func frontPeerOf(c net.Conn) *atomic.Uint32 {
	for range 8 {
		switch w := c.(type) {
		case nil:
			return nil
		case *cancelConn:
			return &w.peer
		case cancelTLSConn:
			return &w.peer
		case *boundedTLSConn:
			return &w.peer
		}
		c = inner(c)
	}
	return nil
}

func tlsServer(c net.Conn, cfg *tls.Config) *tlsConn {
	tc := &tlsConn{socket: tlsSocket{Conn: c}}
	tc.Conn = tls.Server(&tc.socket, cfg)
	return tc
}

func tlsClient(c net.Conn, cfg *tls.Config) *tlsConn {
	tc := &tlsConn{socket: tlsSocket{Conn: c}}
	tc.Conn = tls.Client(&tc.socket, cfg)
	return tc
}

func (c *tlsConn) Close() error {
	err := net.ErrClosed
	c.once.Do(func() {
		if sc := cancelConnOf(c.socket.Conn); sc != nil && sc.headerTimedOut() {
			err = c.socket.Close()
			return
		}
		if c.noNotify.Load() {
			err = c.socket.Close()
			return
		}
		if !c.socket.closing.Swap(true) {
			_ = c.socket.SetWriteDeadline(time.Time{})
		}
		err = c.Conn.Close()
	})
	return err
}

func (c *tlsConn) CloseWrite() error {
	if c.ConnectionState().Version < tls.VersionTLS13 {
		return nil
	}
	if err := c.closeNotify(); err != nil {
		return err
	}
	if s := h2StreamOf(c.socket.Conn); s != nil && !s.http3() {
		return nil
	}
	return closeWrite(c.socket.Conn)
}

// h2StreamOf returns the stream under c, or nil when c is not one.
func h2StreamOf(c net.Conn) *h2Stream {
	for range 8 {
		if s, ok := c.(*h2Stream); ok || c == nil {
			return s
		}
		c = inner(c)
	}
	return nil
}

func (c *tlsConn) closeNotify() error {
	if !c.socket.closing.Swap(true) {
		_ = c.socket.SetWriteDeadline(time.Time{})
	}
	return c.Conn.CloseWrite()
}

func (c *tlsConn) Abort() { abort(c.socket.Conn) }

func (c *tlsConn) NetConn() net.Conn { return c.socket.Conn }

type tlsSocket struct {
	net.Conn
	closing atomic.Bool
	failed  atomic.Bool
	cut     atomic.Bool
	eof     atomic.Bool
	limit   atomic.Int64
}

func (s *tlsSocket) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if errors.Is(err, io.EOF) {
		s.eof.Store(true)
	}
	return n, err
}

func (s *tlsSocket) Close() error {
	if s.cut.Load() {
		abort(s.Conn)
		return nil
	}
	return s.Conn.Close()
}

func (s *tlsSocket) Write(b []byte) (int, error) {
	n, err := s.Conn.Write(b)
	if err != nil {
		s.failed.Store(true)
		if n > 0 && n < len(b) {
			s.cut.Store(true)
		}
	}
	return n, err
}

func (s *tlsSocket) SetWriteDeadline(t time.Time) error {
	if s.closing.Load() {
		now := time.Now()
		bound := now.Add(flushTimeout)
		if limit := s.limit.Load(); limit != 0 && limit < bound.UnixNano() {
			bound = time.Unix(0, limit)
		}
		switch {
		case s.failed.Load():
			t = now
		case t.IsZero() || t.After(bound):
			t = bound
		}
	}
	return s.Conn.SetWriteDeadline(t)
}

// SetDeadline keeps the write deadline under the cap of SetWriteDeadline.
func (s *tlsSocket) SetDeadline(t time.Time) error {
	if !s.closing.Load() {
		return s.Conn.SetDeadline(t)
	}
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

// tlsListener is [tls.NewListener] for a [tlsConn].
type tlsListener struct {
	net.Listener
	cfg *tls.Config
}

func (l tlsListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return tlsServer(c, l.cfg), nil
}

func lingerZero(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
}

func closeNormally(c net.Conn) { closeNormallyBy(c, time.Now().Add(flushTimeout)) }

func closeNormallyBy(c net.Conn, deadline time.Time) {
	if sock, t, half := beginNormalEnd(c, deadline); sock != nil {
		finishNormalEnd(sock, t, half, deadline)
	}
}

func beginNormalEnd(c net.Conn, deadline time.Time) (net.Conn, *time.Timer, bool) {
	w := c
	for range 8 {
		if w == nil {
			break
		}
		if sc := servedConnOf(w); sc != nil {
			sc.ending.Store(true)
		}
		if sc := cancelConnOf(w); sc != nil {
			sc.ending.Store(true)
			break
		}
		w = inner(w)
	}
	for range 4 {
		switch w := c.(type) {
		case *peekConn:
			c = w.Conn
			continue
		case *schemeConn:
			c = w.Conn
			continue
		case tlsSchemeConn:
			c = w.Conn
			continue
		}
		break
	}
	switch tc := c.(type) {
	case *tlsConn:
		if !tc.noNotify.Load() && !tc.socket.failed.Load() {
			tc.socket.limit.Store(deadline.UnixNano())
			_ = tc.closeNotify()
		}
		if tc.socket.cut.Load() {
			abort(tc.socket.Conn)
			return nil, nil, false
		}
		c = tc.NetConn()
	case *boundedTLSConn:
		if !tc.noNotify.Load() {
			tc.boundedBy(deadline, tc.Conn.CloseWrite)
		}
		c = tc.NetConn()
	default:
		if bc := boundedTLSOf(c); bc != nil {
			if !bc.noNotify.Load() {
				bc.boundedBy(deadline, bc.Conn.CloseWrite)
			}
			return finWith(c, bc.NetConn(), deadline)
		} else if tc := tlsOf(c); tc != nil {
			if !tc.noNotify.Load() && !tc.socket.failed.Load() {
				tc.socket.limit.Store(deadline.UnixNano())
				_ = tc.closeNotify()
			}
			if tc.socket.cut.Load() {
				abort(c)
				return nil, nil, false
			}
			return finWith(c, tc.NetConn(), deadline)
		}
	}
	return finWith(c, c, deadline)
}

func finWith(c, sock net.Conn, deadline time.Time) (net.Conn, *time.Timer, bool) {
	cw, ok := sock.(closeWriter)
	if !ok {
		return c, nil, false
	}
	t := time.AfterFunc(time.Until(deadline), func() { _ = c.Close() })
	return c, t, cw.CloseWrite() == nil
}

func finishNormalEnd(c net.Conn, t *time.Timer, half bool, deadline time.Time) {
	if half {
		_ = c.SetReadDeadline(deadline)
		_, _ = io.Copy(io.Discard, c)
	}
	if t != nil {
		t.Stop()
	}
	_ = c.Close()
}

func closeWrite(c net.Conn) error {
	if cw, ok := c.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// filterCopyErr drops the end of a relay that is the peer's normal end. A close or a deadline
// on this side reset the other leg, and is reported.
func filterCopyErr(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

var _ net.Conn = (*h2Stream)(nil)

// temporaryAccept reports an accept failure the listener recovers from, the file descriptor
// limit or a connection aborted before it was accepted, on which net/http backs off.
func temporaryAccept(err error) bool {
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ECONNABORTED)
}

type httpCloser struct{ net.Conn }

func (c httpCloser) endBy(cs cause, deadline time.Time) error {
	endConn(c.Conn, framed, cs, deadline)
	_ = c.Close()
	return nil
}

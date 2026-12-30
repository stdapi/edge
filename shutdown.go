// Copyright 2025 Sylvain Müller. All rights reserved.
// Mount of this source code is governed by a Apache-2.0 license that can be found
// at https://github.com/stdapi/edge/blob/main/LICENSE.txt.

package edge

import (
	"context"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	flushTimeout        = time.Second
	closeTimeout        = 250 * time.Millisecond
	shutdownPollMinimum = time.Millisecond
	shutdownPollMaximum = 500 * time.Millisecond
)

// Shutdown gracefully shuts down the proxy without interrupting any active
// handler. It stops accepting new traffic, waits for active handlers to return
// and for buffered data to be flushed, then closes all connections.
//
// The context bounds how long Shutdown waits. If it is done before the graceful
// shutdown completes, Shutdown closes the proxy as Close does and returns the
// context's error. Without a deadline or cancellation, Shutdown may wait
// indefinitely.
func (p *Proxy) Shutdown(ctx context.Context) error {
	if p.srv.isClosed() {
		return nil
	}
	err := p.srv.stopAccepting()
	p.srv.announceShutdown()
	werr := p.srv.waitIdle(ctx)
	if werr == nil {
		werr = p.srv.shutdownUpstream(ctx)
	}
	p.srv.close()
	if werr != nil {
		return werr
	}
	return err
}

// Close immediately closes the proxy. It stops accepting new traffic, cancels
// the context of active handlers and closes all connections. It does not wait
// for handlers to return or for buffered data to be flushed, so data in flight
// may be lost. For a graceful shutdown, use Shutdown.
func (p *Proxy) Close() error {
	err := p.srv.stopAccepting()
	p.srv.close()
	return err
}

func (s *server) stopAccepting() error {
	s.mu.Lock()
	s.stopping.Store(true)
	listeners := slices.Collect(maps.Keys(s.listeners))
	demuxes := slices.Collect(maps.Keys(s.demuxes))
	s.mu.Unlock()

	var err error
	for _, ln := range listeners {
		if cerr := (*ln).Close(); !errors.Is(cerr, net.ErrClosed) {
			err = errors.Join(err, cerr)
		}
	}
	for _, d := range demuxes {
		d.stopAccepting()
	}
	return err
}

func (s *server) announceShutdown() {
	s.closeIdleHTTP()
	go func() { _ = s.frontH3.Shutdown(s.ctx) }()
	go func() { _ = s.terminatedH3.Shutdown(s.ctx) }()
}

func (s *server) closeIdleHTTP() {
	noWait, cancel := context.WithCancel(context.Background())
	cancel()
	_ = s.front.Shutdown(noWait)
	_ = s.terminated.Shutdown(noWait)
}

func (s *server) waitIdle(ctx context.Context) error {
	since := time.Now()
	poll := shutdownPollMinimum
	timer := time.NewTimer(poll)
	defer timer.Stop()
	for !s.closeIdle(since) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closed:
			if s.closeIdle(since) {
				return nil
			}
			return ErrProxyClosed
		case <-timer.C:
			poll = min(2*poll, shutdownPollMaximum)
			timer.Reset(poll)
		}
	}
	return nil
}

func (s *server) closeIdle(since time.Time) (allClosed bool) {
	s.closeIdleHTTP()

	s.mu.Lock()
	allClosed = len(s.sessions) == 0 && len(s.conns) == 0
	conns := slices.Collect(maps.Keys(s.conns))
	clear(s.conns)
	var sessions []*Session
	for sess := range s.sessions {
		if !sess.ended && sess.takeIdleLocked(since) {
			sess.ended = true
			sessions = append(sessions, sess)
		}
	}
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	for _, sess := range sessions {
		go func() { _ = sess.endBy(causeShutdown, time.Now().Add(flushTimeout)) }()
	}
	return allClosed
}

func (s *server) shutdownUpstream(ctx context.Context) error {
	s.upstreamOnce.Do(func() {
		s.cancel()
		go func() {
			s.fwd.close(causeShutdown, time.Now().Add(flushTimeout))
			if !s.isClosed() {
				close(s.upstreamFlushed)
			}
		}()
	})
	select {
	case <-s.upstreamFlushed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closed:
		select {
		case <-s.upstreamFlushed:
			return nil
		default:
			return ErrProxyClosed
		}
	}
}

func (s *server) close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		close(s.closed)
		var sessions []*Session
		for sess := range s.sessions {
			if sess.carrier == nil {
				sessions = append(sessions, sess)
			}
		}
		conns := slices.Collect(maps.Keys(s.conns))
		clear(s.conns)
		quicFronts := slices.Collect(maps.Keys(s.quicFronts))
		demuxes := slices.Collect(maps.Keys(s.demuxes))
		s.mu.Unlock()

		var closing sync.WaitGroup
		for _, c := range conns {
			closing.Go(func() { abort(c) })
		}
		for _, sess := range sessions {
			closing.Go(func() { _ = sess.Close() })
		}
		closing.Wait()

		s.cancel()
		_ = s.front.Close()
		_ = s.terminated.Close()
		go func() { _ = s.frontH3.Close() }()
		go func() { _ = s.terminatedH3.Close() }()
		for _, f := range quicFronts {
			closing.Go(func() { _ = f.Close() })
		}
		for _, d := range demuxes {
			closing.Go(d.close)
		}
		closing.Wait()
		s.fwd.close(causeClosed, time.Now().Add(closeTimeout))
	})
}

func (s *server) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func (s *server) trackListener(ln *net.Listener) bool { return track(s, s.listeners, ln) }

func (s *server) trackConn(c net.Conn) bool { return track(s, s.conns, c) }

func (s *server) trackQUICFront(f *quicFront) bool { return track(s, s.quicFronts, f) }

func (s *server) trackDemux(d *quicDemux) bool { return track(s, s.demuxes, d) }

func track[T comparable](s *server, tracked map[T]struct{}, v T) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping.Load() {
		return false
	}
	tracked[v] = struct{}{}
	return true
}

func untrack[T comparable](s *server, tracked map[T]struct{}, v T) {
	s.mu.Lock()
	delete(tracked, v)
	s.mu.Unlock()
}

func (s *server) tunnelDemux() (*quicDemux, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping.Load() {
		return nil, ErrProxyClosed
	}
	if s.tunnels == nil {
		d, err := newQUICDemux(s.p, newTunnelPacketConn())
		if err != nil {
			return nil, err
		}
		s.demuxes[d] = struct{}{}
		s.tunnels = d
	}
	return s.tunnels, nil
}

func (s *server) registerSession(sess *Session, closer sessionCloser) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registerLocked(sess, closer)
}

func (s *server) registerConn(sess *Session, c net.Conn, closer sessionCloser) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.conns[c]; !ok {
		return false
	}
	delete(s.conns, c)
	return s.registerLocked(sess, closer)
}

func (s *server) registerLocked(sess *Session, closer sessionCloser) bool {
	if sess.ended || s.isClosed() || sess.carrier != nil && sess.carrier.ended {
		return false
	}
	sess.closer = closer
	s.sessions[sess] = struct{}{}
	if c := sess.carrier; c != nil {
		if c.carried == nil {
			c.carried = make(map[*Session]struct{})
		}
		c.carried[sess] = struct{}{}
	}
	return true
}

func (s *server) admitSession(sess *Session, closer sessionCloser) error {
	s.mu.Lock()
	if _, ok := s.sessions[sess]; !ok && !s.registerLocked(sess, sess.closer) || sess.ended {
		s.mu.Unlock()
		return errSessionEnded
	}
	if closer != nil {
		sess.closer = closer
	}
	sess.admitted = true
	s.mu.Unlock()
	if !sess.perRequest && sess.Stale() {
		s.mu.Lock()
		sess.admitted = false
		s.mu.Unlock()
		return ErrConnectionRejected
	}
	return nil
}

var errSessionEnded = errors.New("edge: the session ended before its admission")

func (s *server) startEnding(sess *Session) (sessionCloser, []*Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.ended = true
	return sess.closer, slices.Collect(maps.Keys(sess.carried))
}

func (s *server) forget(sess *Session) {
	handedOver := sess.end.first() == causeHandedOver
	if !sess.end.isDone() || sess.handlers.active() && !handedOver {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sess)
	if sess.carrier != nil {
		delete(sess.carrier.carried, sess)
	}
}

func (s *server) finish(sess *Session, conn io.Closer) {
	if sess.end.begin(causeReturned, time.Now()) {
		s.startEnding(sess)
		_ = conn.Close()
		close(sess.end.done)
	}
	<-sess.end.done
	_ = conn.Close()
	s.forget(sess)
}

type handlerCount struct{ n atomic.Int64 }

const noMoreHandlers = math.MinInt64

func (h *handlerCount) enter() bool {
	for {
		n := h.n.Load()
		if n < 0 {
			return false
		}
		if h.n.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (h *handlerCount) leave() { h.n.Add(-1) }

func (h *handlerCount) active() bool { return h.moreThan(0) }

func (h *handlerCount) moreThan(n int) bool { return h.n.Load() > int64(n) }

func (h *handlerCount) stopIfNone() bool { return h.n.CompareAndSwap(0, noMoreHandlers) }

// Copyright 2025 Sylvain Müller. All rights reserved.
// Mount of this source code is governed by a Apache-2.0 license that can be found
// at https://github.com/stdapi/edge/blob/main/LICENSE.txt.

package edge

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"iter"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stdapi/edge/internal/stringsutil"
	"golang.org/x/net/http/httpguts"
)

type sessionKey struct{}

type serverConfig struct {
	readHeaderTimeout    time.Duration
	readTimeout          time.Duration
	writeTimeout         time.Duration
	idleTimeout          time.Duration
	sniffTimeout         time.Duration
	maxHeaderBytes       int
	maxFrameBytes        int
	maxMessageBytes      int
	maxConcurrentStreams int
}

func defaultServerConfig() serverConfig {
	return serverConfig{
		readHeaderTimeout:    10 * time.Second,
		idleTimeout:          90 * time.Second,
		sniffTimeout:         time.Second,
		maxHeaderBytes:       1 << 20,
		maxFrameBytes:        1 << 20,
		maxMessageBytes:      defaultMaxMessageBytes,
		maxConcurrentStreams: 250,
	}
}

type server struct {
	p      *Proxy
	fwd    *forwarder
	ctx    context.Context
	cancel context.CancelFunc

	front        *http.Server
	frontH3      *http3.Server
	terminated   *http.Server
	terminatedH3 *http3.Server

	listeners  map[*net.Listener]struct{}
	conns      map[net.Conn]struct{}
	sessions   map[*Session]struct{}
	quicFronts map[*quicFront]struct{}
	demuxes    map[*quicDemux]struct{}
	tunnels    *quicDemux

	closed          chan struct{}
	upstreamFlushed chan struct{}
	mu              sync.Mutex
	closeOnce       sync.Once
	upstreamOnce    sync.Once
	stopping        atomic.Bool
}

func newServer(p *Proxy) (*server, error) {
	fwd, err := newForwarder(p)
	if err != nil {
		return nil, err
	}
	s := &server{
		p:               p,
		fwd:             fwd,
		listeners:       make(map[*net.Listener]struct{}),
		conns:           make(map[net.Conn]struct{}),
		sessions:        make(map[*Session]struct{}),
		quicFronts:      make(map[*quicFront]struct{}),
		demuxes:         make(map[*quicDemux]struct{}),
		closed:          make(chan struct{}),
		upstreamFlushed: make(chan struct{}),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.front = s.newHTTPServer(p.serveProxyRequest, s.frontConnContext)
	// One value more for the field a schemeConn adds.
	s.front.MaxHeaderValueCount = http.DefaultMaxHeaderValueCount + 1
	s.front.ConnState = frontConnState
	s.terminated = s.newHTTPServer(p.serveTerminatedRequest, terminatedConnContext)
	// An OPTIONS * through a tunnel is about the origin, so it is routed like any request.
	s.terminated.DisableGeneralOptionsHandler = true
	s.frontH3 = s.newHTTP3Server(p.serveProxyRequest, s.frontQUICContext)
	s.frontH3.EnableDatagrams = true
	s.terminatedH3 = s.newHTTP3Server(p.serveTerminatedRequest, terminatedQUICContext)
	return s, nil
}

func (s *server) newHTTPServer(serve http.HandlerFunc, connContext func(context.Context, net.Conn) context.Context) *http.Server {
	cfg := s.p.cfg.server
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Server{
		Handler:   serve,
		Protocols: protocols,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:      cfg.maxConcurrentStreams,
			MaxReadFrameSize:          h2MaxReadFrameSize,
			MaxDecoderHeaderTableSize: h2HeaderTableSize,
		},
		ReadHeaderTimeout: cfg.readHeaderTimeout,
		ReadTimeout:       cfg.readTimeout,
		WriteTimeout:      cfg.writeTimeout,
		IdleTimeout:       cfg.idleTimeout,
		MaxHeaderBytes:    cfg.maxHeaderBytes,
		ErrorLog:          log.New(slogWriter{s.p.cfg.logger}, "", 0),
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
		ConnContext:       connContext,
	}
}

func (s *server) newHTTP3Server(serve http.HandlerFunc, connContext func(context.Context, *quic.Conn) context.Context) *http3.Server {
	return &http3.Server{
		Handler:        serve,
		MaxHeaderBytes: s.p.cfg.server.maxHeaderBytes,
		IdleTimeout:    s.p.cfg.server.idleTimeout,
		Logger:         s.p.cfg.logger,
		ConnContext:    connContext,
	}
}

func (s *server) frontConnContext(ctx context.Context, c net.Conn) context.Context {
	ctx, cancel := context.WithCancel(ctx)
	sess := newSession(s.p, ctx, c, Target{}, KindHTTP, HTTP11)
	sess.cancel = cancel
	sess.httpConn = c
	if sc := cancelConnOf(c); sc != nil {
		sc.sess.Store(sess)
	}
	if !s.registerSession(sess, httpCloser{c}) {
		cancel()
		abort(c)
	}
	return context.WithValue(ctx, sessionKey{}, sess)
}

func terminatedConnContext(ctx context.Context, c net.Conn) context.Context {
	if sc := servedConnOf(c); sc != nil {
		return sc.sess.requestContext(ctx)
	}
	return ctx
}

func (s *server) frontQUICContext(ctx context.Context, c *quic.Conn) context.Context {
	ctx, cancel := context.WithCancel(ctx)
	sess := newSession(s.p, ctx, nil, Target{}, KindHTTP, HTTP3)
	sess.cancel = cancel
	sess.remoteAddr, sess.localAddr = c.RemoteAddr(), c.LocalAddr()
	state := c.ConnectionState().TLS
	sess.tlsState.Store(&state)
	if !s.registerSession(sess, quicCloser{c}) {
		cancel()
		_ = closeNoError(c)
	}
	context.AfterFunc(c.Context(), func() {
		_ = sess.endBy(causeOfQUIC(c), time.Now().Add(flushTimeout))
	})
	return context.WithValue(ctx, sessionKey{}, sess)
}

func terminatedQUICContext(ctx context.Context, c *quic.Conn) context.Context {
	carrier, _ := c.Context().Value(quicCarrierKey{}).(*quicCarrier)
	if carrier == nil || carrier.sess == nil {
		return ctx
	}
	return carrier.sess.requestContext(ctx)
}

func frontConnState(c net.Conn, state http.ConnState) {
	if state != http.StateActive {
		return
	}
	if sc := schemeConnOf(c); sc != nil {
		sc.boundHeader(time.Time{})
	}
	if cc := cancelConnOf(c); cc != nil {
		if sess := cc.sess.Load(); sess != nil && sess.ALPN() == HTTP2.ALPN() {
			sess.setProtocol(HTTP2)
		}
	}
}

// ListenAndServe listens on addr and serves as an explicit forward proxy. Clients point at
// it with their proxy setting: plain HTTP requests carry an absolute target, HTTPS requests
// start with CONNECT, and UDP goes through a CONNECT-UDP tunnel, RFC 9298, an Upgrade over
// HTTP/1.1 or an extended CONNECT over HTTP/2. The HTTP/2 form needs GODEBUG=http2xconnect=1
// in the environment of the process.
//
// ListenAndServe always returns a non-nil error. After [Proxy.Shutdown] or [Proxy.Close] it
// returns [ErrProxyClosed].
func (p *Proxy) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// This call built the listener, and a refused Serve never takes it over.
	defer func() { _ = ln.Close() }()
	return p.Serve(ln)
}

// Serve accepts connections on ln and serves them as an explicit forward proxy.
// It always returns a non-nil error and closes ln. After [Proxy.Shutdown] or [Proxy.Close] has
// begun, the returned error is [ErrProxyClosed], once ln is closed.
func (p *Proxy) Serve(ln net.Listener) error {
	return p.serveFront(cancelListener{ln})
}

func (p *Proxy) serveFront(ln net.Listener) error {
	ln = &onceCloseListener{Listener: ln}
	defer func() { _ = ln.Close() }()
	if !p.srv.trackListener(&ln) {
		return ErrProxyClosed
	}
	defer untrack(p.srv, p.srv.listeners, &ln)

	err := p.srv.front.Serve(schemeListener{Listener: ln, p: p, maxHeaderBytes: p.cfg.server.maxHeaderBytes + 64<<10})
	if p.srv.stopping.Load() {
		return ErrProxyClosed
	}
	return err
}

type onceCloseListener struct {
	net.Listener
	once sync.Once
}

func (l *onceCloseListener) Close() error {
	var err error
	l.once.Do(func() { err = l.Listener.Close() })
	return err
}

// ListenAndServeTLS listens on addr and serves as an explicit forward proxy reached over
// TLS. The certificate authenticates the proxy itself, not the authorities it intercepts,
// so it must be one the client already trusts for that name.
func (p *Proxy) ListenAndServeTLS(addr string, cert tls.Certificate) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	return p.ServeTLS(ln, cert)
}

// ServeTLS accepts TLS connections on ln and serves them as an explicit forward proxy.
// It always returns a non-nil error and closes ln. After [Proxy.Shutdown] or [Proxy.Close] has
// begun, the returned error is [ErrProxyClosed], once ln is closed.
func (p *Proxy) ServeTLS(ln net.Listener, cert tls.Certificate) error {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	// The cancel wrapper sits under the TLS listener, where it cannot hide the handshake
	// from net/http.
	return p.serveFront(tlsListener{Listener: cancelListener{ln}, cfg: cfg})
}

// ListenAndServeQUIC listens for UDP on addr and serves as an explicit forward proxy reached
// over HTTP/3. Like [Proxy.ListenAndServeTLS], the certificate authenticates the proxy itself.
//
// A client configured with it sends plain requests with an absolute target, CONNECT for a TCP
// origin, and CONNECT-UDP (RFC 9298) for a UDP origin, HTTP/3 origins included.
func (p *Proxy) ListenAndServeQUIC(addr string, cert tls.Certificate) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = pc.Close() }()
	return p.ServeQUIC(pc, cert)
}

// ServeQUIC serves as an explicit forward proxy on the QUIC connections arriving on pc, see
// [Proxy.ListenAndServeQUIC]. It always returns a non-nil error and closes pc. After
// [Proxy.Shutdown] or [Proxy.Close] has begun, the returned error is [ErrProxyClosed], once pc
// is closed.
func (p *Proxy) ServeQUIC(pc net.PacketConn, cert tls.Certificate) error {
	tr := &quic.Transport{Conn: pc, ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
		if p.srv.stopping.Load() {
			return nil, ErrProxyClosed
		}
		return ctx, nil
	}}
	ln, err := tr.Listen(http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}), &quic.Config{
		MaxIdleTimeout:     p.cfg.server.idleTimeout,
		EnableDatagrams:    true,
		MaxIncomingStreams: int64(p.cfg.server.maxConcurrentStreams),
	})
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return err
	}
	front := &quicFront{p: p, pc: pc, tr: tr, ln: ln, closed: make(chan struct{})}
	if !p.srv.trackQUICFront(front) {
		_ = front.Close()
		return ErrProxyClosed
	}
	defer untrack(p.srv, p.srv.quicFronts, front)

	err = front.accept()
	if p.srv.stopping.Load() {
		<-front.closed
		return ErrProxyClosed
	}
	_ = front.Close()
	return err
}

type quicFront struct {
	p         *Proxy
	pc        net.PacketConn
	tr        *quic.Transport
	ln        *quic.Listener
	closed    chan struct{}
	closeOnce sync.Once
}

func (f *quicFront) accept() error {
	logger := f.p.cfg.logger
	for {
		c, err := f.ln.Accept(context.Background())
		if err != nil {
			return err
		}
		if f.p.srv.stopping.Load() {
			_ = closeNoError(c)
			continue
		}
		if f.p.srv.fwd.up.own.datagram(addrPort(c.RemoteAddr())) {
			logger.Debug("edge: HTTP/3 connection refused", slog.String("client", c.RemoteAddr().String()),
				slog.String("reason", "the proxy opened it upstream, a request loop"))
			_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
			continue
		}
		go func() {
			err := f.p.srv.frontH3.ServeQUICConn(c)
			_ = closeNoError(c)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Debug("edge: HTTP/3 connection closed", slog.String("error", err.Error()))
			}
		}()
	}
}

func (f *quicFront) Close() error {
	f.closeOnce.Do(func() {
		closeListener(f.ln)
		_ = f.tr.Close()
		_ = f.pc.Close()
		close(f.closed)
	})
	return nil
}

// Sessions returns an iterator over a point-in-time snapshot of the connections the proxy is
// serving. Each [Session] is one client connection, a connection opened by CONNECT, a
// redirected TLS or QUIC connection, or a datagram flow, and covers every request or stream
// multiplexed on it. A protocol upgrade is reported as a session of its own, under the
// authority its request was routed on, and so is a CONNECT-UDP tunnel, beside the
// connections and datagram flows inside it. Connections addressed to the proxy itself are
// not reported, and neither is a plaintext connection nothing admits.
//
// Changing an entry does not close the connections already open. Use Sessions with
// [Session.Stale] and [Session.Close] to end the ones that would be served differently now.
//
//	p.Delete[edge.TCP]("example.com")
//	for s := range p.Sessions() {
//		if s.Stale() {
//			s.Close()
//		}
//	}
func (p *Proxy) Sessions() iter.Seq[*Session] {
	p.srv.mu.Lock()
	defer p.srv.mu.Unlock()
	sessions := make([]*Session, 0, len(p.srv.sessions))
	for sess := range p.srv.sessions {
		if sess.admitted && !sess.ended && !sess.perRequest && sess.ctx.Err() == nil {
			sessions = append(sessions, sess)
		}
	}
	return slices.Values(sessions)
}

// serveProxyRequest is the explicit forward proxy entry point: a CONNECT opens a connection,
// anything else is a plain HTTP request carrying an absolute target.
func (p *Proxy) serveProxyRequest(w http.ResponseWriter, r *http.Request) {
	// Taken from every request, so the field never outlives the front.
	scheme := takeScheme(r)

	// ConnContext builds the session before ALPN or the h2c preface has set the protocol.
	sess := sessionFromRequest(r)
	sess.setProtocol(protoOfRequest(r))
	if !sess.enterRequest() {
		panic(http.ErrAbortHandler)
	}
	defer sess.leave()
	rq := newRequest(w)
	defer rq.release()

	// Before anything else, including the origin-form refusal below, so that an
	// unauthenticated client learns nothing from the answer it gets.
	identity, ok := p.authenticate(w, r)
	if !ok {
		return
	}

	if r.Method == http.MethodConnect {
		switch extendedConnectProtocol(r) {
		case "":
			p.serveConnect(w, r, identity)
		case "connect-udp":
			p.serveConnectUDP(w, r, identity)
		default:
			p.writeStatus(w, r, http.StatusNotImplemented, "extended CONNECT is not served, WebSocket goes over HTTP/1.1")
		}
		return
	}

	if isConnectUDPUpgrade(r) {
		p.serveConnectUDP(w, r, identity)
		return
	}

	if !validRequestTarget(r) {
		p.writeStatus(w, r, http.StatusBadRequest, errRequestTargetForm.Error())
		return
	}
	target, err := proxyTarget(r, scheme)
	if err != nil {
		p.writeStatus(w, r, http.StatusBadRequest, err.Error())
		return
	}

	p.dispatchRequest(w, r, sess, target, identity, rq)
}

// authenticate runs the configured proxy authenticator and answers the client itself when it
// refuses. It reports the identity and whether the request may go on.
func (p *Proxy) authenticate(w http.ResponseWriter, r *http.Request) (string, bool) {
	auth := p.cfg.proxyAuth
	if auth == nil {
		return "", true
	}

	if identity, ok := auth.Authenticate(r); ok {
		return identity, true
	}

	header := w.Header()
	for _, challenge := range auth.Challenges(r) {
		if !httpguts.ValidHeaderFieldValue(challenge) {
			p.cfg.logger.LogAttrs(r.Context(), slog.LevelDebug, "edge: challenge dropped, invalid as a field value",
				slog.String("challenge", challenge))
			continue
		}
		header.Add(HeaderProxyAuthenticate, challenge)
	}
	if len(header[HeaderProxyAuthenticate]) == 0 {
		// Nothing the client could present would change the answer, so asking it to
		// authenticate would be a lie, and a 407 carrying no challenge is malformed.
		p.writeStatus(w, r, http.StatusForbidden, "proxy access denied")
		return "", false
	}
	p.writeStatus(w, r, http.StatusProxyAuthRequired, "proxy authentication required")
	return "", false
}

// isUpgrade reports whether r requests a switch to a protocol other than h2c, which the
// HTTP/2 server serves as a request.
func isUpgrade(r *http.Request) bool {
	upgrade := r.Header.Get("Upgrade")
	return upgrade != "" && !strings.EqualFold(upgrade, "h2c")
}

// writeStatus answers the client with the status text of code and logs reason with the
// request, so the client reads the status and nothing else. On HTTP/1.1, a 400 and a refused
// CONNECT or upgrade end the connection before its next bytes, which may not be a request.
func (p *Proxy) writeStatus(w http.ResponseWriter, r *http.Request, code int, reason string) {
	if r.ProtoMajor == 1 && (code == http.StatusBadRequest || r.Method == http.MethodConnect || isUpgrade(r)) {
		w.Header().Set("Connection", "close")
	}
	if p.cfg.logger.Enabled(r.Context(), slog.LevelDebug) {
		request := r.RequestURI
		if r.URL != nil && r.URL.User != nil {
			request = r.URL.Redacted()
		}
		p.cfg.logger.LogAttrs(r.Context(), slog.LevelDebug, "edge: "+reason,
			slog.Int("status", code),
			slog.String("method", r.Method),
			slog.String("host", r.Host),
			slog.String("request", request),
			slog.String("client", r.RemoteAddr),
		)
	}
	if isGRPCRequest(r) {
		// A gRPC client reads a refusal from the status of a trailers-only response.
		grpcCode := grpcCodeOf(code)
		_ = writeResponse(w, r, grpcStatusResponse(grpcCode, grpcCode.String()))
		return
	}
	http.Error(w, http.StatusText(code), code)
}

// grpcCodeOf returns the gRPC status of a refusal with the HTTP status code.
func grpcCodeOf(code int) Code {
	switch code {
	case http.StatusBadRequest:
		return CodeInvalidArgument
	case http.StatusProxyAuthRequired:
		return CodeUnauthenticated
	case http.StatusForbidden:
		return CodePermissionDenied
	case http.StatusMisdirectedRequest, http.StatusBadGateway, http.StatusServiceUnavailable:
		return CodeUnavailable
	case http.StatusNotImplemented:
		return CodeUnimplemented
	case http.StatusInternalServerError:
		return CodeInternal
	}
	return CodeUnknown
}

func (p *Proxy) logf(ctx context.Context, level slog.Level, msg string, sess *Session, err error) {
	if !p.cfg.logger.Enabled(ctx, level) {
		return
	}
	attrs := []any{slog.String("target", sess.target.String())}
	if sess.remoteAddr != nil {
		attrs = append(attrs, slog.String("client", sess.remoteAddr.String()))
	}
	attrs = append(attrs,
		slog.Uint64("session", sess.id),
		slog.String("kind", sess.kind.String()),
	)
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	p.cfg.logger.Log(ctx, level, "edge: "+msg, attrs...)
}

type gauge struct {
	zero chan struct{}
	n    int64
	mu   sync.Mutex
}

func (g *gauge) add() {
	g.mu.Lock()
	g.n++
	g.mu.Unlock()
}

func (g *gauge) done() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n--
	if g.n == 0 && g.zero != nil {
		close(g.zero)
		g.zero = nil
	}
}

func (g *gauge) zeroed() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n == 0 {
		return nil
	}
	if g.zero == nil {
		g.zero = make(chan struct{})
	}
	return g.zero
}

type request struct {
	w        http.ResponseWriter
	callBody *h1CallBody
}

var requestPool = sync.Pool{New: func() any { return new(request) }}

func newRequest(w http.ResponseWriter) *request {
	rq := requestPool.Get().(*request)
	rq.w = w
	return rq
}

func (rq *request) release() {
	rq.w, rq.callBody = nil, nil
	requestPool.Put(rq)
}

type quicCloser struct{ c *quic.Conn }

func (q quicCloser) endBy(c cause, _ time.Time) error {
	if formOf(framed, c) == formFailed {
		return closeFailed(q.c)
	}
	return closeNoError(q.c)
}

func causeOfQUIC(c *quic.Conn) cause {
	if cleanEnd(context.Cause(c.Context())) {
		return causePeer
	}
	return causePeerFailed
}

type pendingSocket peekConn

func (c *pendingSocket) endBy(cs cause, deadline time.Time) error {
	endConn((*peekConn)(c), byteStream, cs, deadline)
	return nil
}

// proxyTarget resolves the target of an explicit proxy request, scheme being what takeScheme
// returned for it.
//
// HTTP/1.1 puts it in an absolute-form request target. HTTP/2 has no absolute form. RFC
// 9113 splits the target across :scheme, :authority and :path, which reach a handler as a
// relative URL and Host, :scheme left to takeScheme. So an HTTP/2 request is
// indistinguishable from an origin-form one, and a proxy connection has proxy requests only,
// so it is read as one.
func proxyTarget(r *http.Request, scheme string) (Target, error) {
	if r.URL != nil && r.URL.IsAbs() {
		return targetFromURL(r.URL)
	}
	if r.ProtoMajor < 2 || r.Host == "" {
		// An origin-form target on the proxy port means the client is not configured to use
		// a proxy. Answering with the target it should have sent is the only useful reply.
		return Target{}, errors.New("expected an absolute request target or CONNECT, this is a forward proxy")
	}

	if scheme == "" {
		return Target{}, errors.New("the request has no scheme")
	}
	host, port, ok := splitAuthority(r.Host)
	if !ok {
		return Target{}, errRequestAuthority
	}
	port = cmp.Or(port, defaultPort(scheme))
	return Target{Scheme: scheme, Host: canonicalHost(stringsutil.ToLowerASCIIString(host)), Port: port}, nil
}

var errRequestAuthority = errors.New("request authority is not a host and a port")

var errRequestTargetForm = errors.New("request target is in no form its method allows")

// validRequestTarget reports whether the target of r is in a form RFC 9112 section 3.2 allows
// for its method. The authority-form is left to CONNECT, which a front serves on its own.
func validRequestTarget(r *http.Request) bool {
	u := r.URL
	switch {
	case r.Method == http.MethodConnect:
		return true
	case u == nil:
		return false
	case u.Scheme == "":
		return u.Path != "*" || r.Method == http.MethodOptions
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func targetFromURL(u *url.URL) (Target, error) {
	scheme := cmp.Or(u.Scheme, "http")
	host, port, ok := splitAuthority(u.Host)
	if !ok {
		return Target{}, errRequestAuthority
	}
	port = cmp.Or(port, defaultPort(scheme))
	return Target{Scheme: scheme, Host: canonicalHost(stringsutil.ToLowerASCIIString(host)), Port: port}, nil
}

func protoOfRequest(r *http.Request) Protocol {
	switch r.ProtoMajor {
	case 3:
		return HTTP3
	case 2:
		return HTTP2
	default:
		return HTTP11
	}
}

func sessionFromRequest(r *http.Request) *Session {
	sess, _ := r.Context().Value(sessionKey{}).(*Session)
	return sess
}

// slogWriter adapts the net/http error log to the configured structured logger.
type slogWriter struct{ l *slog.Logger }

func (w slogWriter) Write(b []byte) (int, error) {
	w.l.Debug("edge: server", slog.String("msg", strings.TrimRight(string(b), "\n")))
	return len(b), nil
}

func (rq *request) markHeader() {
	if rq == nil {
		return
	}
	if rq.callBody != nil && !rq.callBody.eof.Load() {
		rq.w.Header().Set("Connection", "close")
	}
}

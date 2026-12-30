// pqc-gateway puts a quantum-safe TLS connection in front of an existing website.
// All cryptography comes from Go's standard library; nothing here is home-made.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type Config struct {
	Listen       string `json:"listen"`        // e.g. ":443"
	Website      string `json:"website"`       // existing site, e.g. "http://127.0.0.1:8080"
	Certificate  string `json:"certificate"`   // PEM file, full chain
	PrivateKey   string `json:"private_key"`   // PEM file
	RedirectHTTP string `json:"redirect_http"` // optional, e.g. ":80"
	Hostname     string `json:"hostname"`      // needed with redirect_http
	RequireSafe  bool   `json:"require_quantum_safe"`
	Status       string `json:"status"` // optional, local only, e.g. "127.0.0.1:9100"
}

func loadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields() // a misspelt setting must not be ignored silently
	c := &Config{}
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.check()
}

func (c *Config) check() error {
	if c.Listen == "" || c.Website == "" || c.Certificate == "" || c.PrivateKey == "" {
		return errors.New("listen, website, certificate and private_key are all required")
	}
	u, err := url.Parse(c.Website)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("website must look like http://127.0.0.1:8080 or https://host")
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			log.Printf("WARNING: traffic from this gateway to %s is NOT encrypted. Use https unless that network is fully trusted.", u.Host)
		}
	}
	if c.RedirectHTTP != "" && c.Hostname == "" {
		return errors.New("redirect_http needs hostname")
	}
	if c.Status != "" {
		h, _, err := net.SplitHostPort(c.Status)
		if ip := net.ParseIP(h); err != nil || ip == nil || !ip.IsLoopback() {
			return errors.New("status must be a local address such as 127.0.0.1:9100")
		}
	}
	return nil
}

// certs reloads the certificate when the files change, so renewals need no restart.
type certs struct {
	cert, key string
	mu        sync.Mutex
	cur       *tls.Certificate
	stamp     time.Time
	next      time.Time
}

func modified(a, b string) (time.Time, error) {
	x, err := os.Stat(a)
	if err != nil {
		return time.Time{}, err
	}
	y, err := os.Stat(b)
	if err != nil {
		return time.Time{}, err
	}
	if y.ModTime().After(x.ModTime()) {
		return y.ModTime(), nil
	}
	return x.ModTime(), nil
}

func (s *certs) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && time.Now().Before(s.next) {
		return s.cur, nil
	}
	s.next = time.Now().Add(30 * time.Second)
	m, err := modified(s.cert, s.key)
	if err == nil && (s.cur == nil || !m.Equal(s.stamp)) {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(s.cert, s.key); err == nil {
			s.cur, s.stamp = &c, m
		}
	}
	if err != nil && s.cur != nil {
		log.Printf("keeping the old certificate; the new one could not be read: %v", err)
		return s.cur, nil
	}
	return s.cur, err
}

type counts struct{ safe, old, failed atomic.Int64 }

func (n *counts) text() string {
	s, o := n.safe.Load(), n.old.Load()
	p := 0.0
	if s+o > 0 {
		p = 100 * float64(s) / float64(s+o)
	}
	return fmt.Sprintf("quantum-safe connections: %d, older connections: %d (%.1f%% quantum-safe), failed connections: %d", s, o, p, n.failed.Load())
}

func isSafe(c tls.CurveID) bool {
	return c == tls.X25519MLKEM768 || c == 4587 || c == 4589 // SecP256r1MLKEM768, SecP384r1MLKEM1024
}

func tlsConfig(cs *certs, requireSafe bool) *tls.Config {
	t := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cs.get, NextProtos: []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}}
	if requireSafe {
		t.MinVersion = tls.VersionTLS13
		t.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return t
}

// listener finishes each TLS handshake off the accept loop, with a time limit, and counts the result.
type listener struct {
	net.Listener
	cfg  *tls.Config
	n    *counts
	out  chan net.Conn
	done chan struct{}
	once sync.Once
	slot chan struct{}
}

func newListener(l net.Listener, cfg *tls.Config, n *counts) *listener {
	x := &listener{Listener: l, cfg: cfg, n: n, out: make(chan net.Conn), done: make(chan struct{}), slot: make(chan struct{}, 512)}
	go x.loop()
	return x
}
func (l *listener) loop() {
	defer l.once.Do(func() { close(l.done) })
	for {
		l.slot <- struct{}{} // at most 512 unfinished handshakes at once
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.slot
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer func() { <-l.slot }()
			t := tls.Server(c, l.cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := t.HandshakeContext(ctx); err != nil {
				l.n.failed.Add(1)
				c.Close()
				return
			}
			if isSafe(t.ConnectionState().CurveID) {
				l.n.safe.Add(1)
			} else {
				l.n.old.Add(1)
			}
			select {
			case l.out <- t:
			case <-l.done:
				t.Close()
			}
		}()
	}
}
func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.out:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *listener) Close() error { l.once.Do(func() { close(l.done) }); return l.Listener.Close() }

func proxy(site *url.URL, trust *x509.CertPool) http.Handler {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: trust} // the website's certificate is always verified
	tr.ResponseHeaderTimeout = 60 * time.Second
	tr.MaxIdleConnsPerHost = 64
	return &httputil.ReverseProxy{
		Transport: tr, FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(site)
			r.Out.Host = r.In.Host
			r.SetXForwarded() // replaces any forged X-Forwarded-* headers from the visitor
			r.Out.Header.Del("X-Real-Ip")
			r.Out.Header.Del("X-Quantum-Safe")
			if r.In.TLS != nil && isSafe(r.In.TLS.CurveID) {
				r.Out.Header.Set("X-Quantum-Safe", "yes")
			} else {
				r.Out.Header.Set("X-Quantum-Safe", "no")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Printf("website did not answer: %v", err)
			http.Error(w, "The website is not available right now.", http.StatusBadGateway)
		},
	}
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
}

func serve(ctx context.Context, c *Config, trust *x509.CertPool) error {
	site, _ := url.Parse(c.Website)
	cs := &certs{cert: c.Certificate, key: c.PrivateKey}
	if _, err := cs.get(nil); err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	raw, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	n := &counts{}
	l := newListener(raw, tlsConfig(cs, c.RequireSafe), n)
	srv := newServer(proxy(site, trust))
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	servers := []*http.Server{srv}
	fail := make(chan error, 3)
	go func() { fail <- srv.Serve(l) }()
	extra := func(addr string, h http.Handler) error {
		x, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		s := newServer(h)
		servers = append(servers, s)
		go func() { fail <- s.Serve(x) }()
		return nil
	}
	stop := func() {
		sc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, s := range servers {
			s.Shutdown(sc)
		}
	}
	if c.RedirectHTTP != "" {
		err = extra(c.RedirectHTTP, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+c.Hostname+r.URL.RequestURI(), http.StatusPermanentRedirect)
		}))
	}
	if err == nil && c.Status != "" {
		err = extra(c.Status, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, n.text()) }))
	}
	if err != nil {
		stop()
		return err
	}
	log.Printf("gateway ready on %s, protecting %s", raw.Addr(), c.Website)
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			log.Print(n.text())
		case err := <-fail:
			stop()
			return err
		case <-ctx.Done():
			stop()
			log.Print(n.text())
			return nil
		}
	}
}

// ---- demonstration -------------------------------------------------------

func demoCert(dir string) (cert, key string, pool *x509.CertPool, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "pqc-gateway demo"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return
	}
	cert, key = dir+"/cert.pem", dir+"/key.pem"
	if err = os.WriteFile(cert, pemBlock("CERTIFICATE", der), 0o600); err != nil {
		return
	}
	if err = os.WriteFile(key, pemBlock("PRIVATE KEY", kb), 0o600); err != nil {
		return
	}
	leaf, err := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	return
}

func demoPage(w http.ResponseWriter, r *http.Request) {
	title, note, kx, cls := "Not quantum-safe", "You opened the website directly.", "Ordinary only", "no"
	switch r.Header.Get("X-Quantum-Safe") {
	case "yes":
		title, note, kx, cls = "Quantum-safe connection", "You came through the gateway, and your browser supports ML-KEM.", "Ordinary and ML-KEM together", "yes"
	case "no":
		note = "You came through the gateway, but your browser does not support ML-KEM."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, demoHTML, cls, title, note, kx)
}

const demoHTML = `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Demo website</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;font:18px/1.5 "Hanken Grotesk",system-ui,sans-serif;color:#0d2f25;background:#effbf4;display:grid;grid-template-rows:auto 1fr}
header{padding:18px 40px;background:#fff;border-bottom:1px solid #cfe8db;font-weight:650}main{padding:48px 40px;max-width:760px}
h1{font-size:44px;line-height:1.1;letter-spacing:-.025em;margin:0 0 14px}.no h1{color:#b3261e}.yes h1{color:#0b6b4a}p{margin:0 0 26px}
dl{margin:0 0 26px;background:#fff;border:1px solid #cfe8db;border-radius:10px;padding:4px 22px}dl div{display:flex;gap:20px;justify-content:space-between;padding:13px 0}dl div+div{border-top:1px solid #e0f1e8}dt{color:#4d685f}dd{margin:0;font-weight:600}small{color:#4d685f;font-size:15px}</style>
<body><header>Demo website</header><main class="%s"><h1>%s</h1><p>%s</p><dl><div><dt>Key exchange</dt><dd>%s</dd></div><div><dt>Website changed</dt><dd>No</dd></div></dl><small>This describes only the connection to this page. It is not a statement about the security of the website.</small></main></body></html>`

func demo(ctx context.Context, siteAddr, gateAddr string) error {
	dir, err := os.MkdirTemp("", "pqc-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cert, key, pool, err := demoCert(dir)
	if err != nil {
		return err
	}
	cs := &certs{cert: cert, key: key}
	old := tlsConfig(cs, false)
	old.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	raw, err := net.Listen("tcp", siteAddr)
	if err != nil {
		return err
	}
	s := newServer(http.HandlerFunc(demoPage))
	defer s.Close()
	go s.Serve(newListener(raw, old, &counts{}))
	fmt.Printf(`
  BEFORE  https://localhost%[1]s   old website, no quantum-safe option
  AFTER   https://localhost%[2]s   same website, through the gateway

Check both from a second window:
  python pqc_check.py localhost%[1]s localhost%[2]s

Your browser will warn about the certificate, because it was made on this laptop for the demo.
Press Ctrl+C to stop.

`, strings.TrimPrefix(siteAddr, "127.0.0.1"), strings.TrimPrefix(gateAddr, "127.0.0.1"))
	return serve(ctx, &Config{Listen: gateAddr, Website: "https://" + strings.Replace(siteAddr, "127.0.0.1", "localhost", 1), Certificate: cert, PrivateKey: key}, pool)
}

func main() {
	log.SetFlags(log.LstdFlags)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cmd := "demo" // double-clicking the program runs the demo
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "demo":
		err = demo(ctx, "127.0.0.1:9443", "127.0.0.1:8443")
	case "run", "test":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		p := fs.String("config", "config.json", "settings file")
		fs.Parse(os.Args[2:])
		var c *Config
		if c, err = loadConfig(*p); err == nil && cmd == "run" {
			err = serve(ctx, c, nil)
		} else if err == nil {
			if _, err = tls.LoadX509KeyPair(c.Certificate, c.PrivateKey); err == nil {
				fmt.Println("Settings and certificate are fine.")
			}
		}
	default:
		fmt.Println("Use:  pqc-gateway demo | test -config config.json | run -config config.json")
	}
	if err != nil {
		log.Fatal("stopped: ", err)
	}
}

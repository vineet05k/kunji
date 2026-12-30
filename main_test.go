package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func free(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func start(t *testing.T, h http.HandlerFunc, edit func(*Config)) (string, *x509.CertPool, *Config) {
	cert, key, pool, err := demoCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewServer(h)
	c := &Config{Listen: free(t), Website: site.URL, Certificate: cert, PrivateKey: key}
	if edit != nil {
		edit(c)
	}
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, c, nil) }()
	t.Cleanup(func() { stop(); <-done; site.Close() })
	for i := 0; i < 100; i++ {
		if x, err := net.Dial("tcp", c.Listen); err == nil {
			x.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "https://" + c.Listen, pool, c
}

func client(p *x509.CertPool, h2 bool, max uint16, g ...tls.CurveID) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{RootCAs: p, CurvePreferences: g, MaxVersion: max}}}
}

func TestNewAndOldVisitors(t *testing.T) {
	u, p, _ := start(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Header.Get("X-Quantum-Safe")) }, nil)
	for _, x := range []struct {
		c    *http.Client
		want string
	}{{client(p, true, 0, tls.X25519MLKEM768), "yes"}, {client(p, false, 0, tls.X25519MLKEM768), "yes"}, {client(p, true, 0, tls.X25519), "no"}, {client(p, false, tls.VersionTLS12, tls.CurveP256), "no"}} {
		r, err := x.c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		if string(b) != x.want {
			t.Fatalf("got %q want %q", b, x.want)
		}
	}
}
func TestRequireSafeRefusesOldVisitors(t *testing.T) {
	u, p, _ := start(t, func(http.ResponseWriter, *http.Request) {}, func(c *Config) { c.RequireSafe = true })
	if _, err := client(p, true, 0, tls.X25519).Get(u); err == nil {
		t.Fatal("old visitor was let in")
	}
	if _, err := client(p, true, 0, tls.X25519MLKEM768).Get(u); err != nil {
		t.Fatal(err)
	}
}
func TestForgedHeadersAreReplaced(t *testing.T) {
	u, p, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header["X-Forwarded-For"], r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Real-Ip"), r.Header.Get("X-Quantum-Safe"), r.Host)
	}, nil)
	q, _ := http.NewRequest("GET", u, nil)
	q.Host = "shop.example"
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Real-Ip"} {
		q.Header.Set(h, "6.6.6.6")
	}
	q.Header.Set("X-Quantum-Safe", "yes")
	r, err := client(p, true, 0, tls.X25519).Do(q)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != "[127.0.0.1]https no shop.example" && string(b) != "[127.0.0.1]httpsnoshop.example" {
		t.Fatalf("%s", b)
	}
}
func TestLargeUploadUnchanged(t *testing.T) {
	u, p, _ := start(t, func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }, nil)
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
	r, err := client(p, false, 0).Post(u, "x", bytes.NewReader(want))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(r.Body); !bytes.Equal(b, want) {
		t.Fatal("upload changed")
	}
}
func TestWebSocketStyleUpgrade(t *testing.T) {
	u, p, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
		c, b, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		fmt.Fprint(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		s, _ := b.ReadString('\n')
		fmt.Fprint(c, "echo:"+s)
	}, nil)
	c, err := tls.Dial("tcp", strings.TrimPrefix(u, "https://"), &tls.Config{RootCAs: p})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	time.Sleep(200 * time.Millisecond)
	fmt.Fprint(c, "hi\n")
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "echo:hi") {
		t.Fatalf("%s", b)
	}
}
func TestSilentVisitorsDoNotBlockOthers(t *testing.T) {
	u, p, c := start(t, func(w http.ResponseWriter, _ *http.Request) {}, nil)
	for i := 0; i < 100; i++ {
		x, err := net.Dial("tcp", c.Listen)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Close()
	}
	s := time.Now()
	if _, err := client(p, true, 0).Get(u); err != nil || time.Since(s) > 3*time.Second {
		t.Fatal(err, time.Since(s))
	}
}
func TestWebsiteDownAndBadCertificate(t *testing.T) {
	u, p, _ := start(t, nil, func(c *Config) { c.Website = "http://127.0.0.1:1" })
	r, err := client(p, true, 0).Get(u)
	if err != nil || r.StatusCode != 502 {
		t.Fatal(err, r)
	}
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "secret") }))
	defer bad.Close()
	u, p, _ = start(t, nil, func(c *Config) { c.Website = bad.URL })
	if r, err = client(p, true, 0).Get(u); err != nil || r.StatusCode != 502 {
		t.Fatal("unverified website accepted", err)
	}
}
func TestCertificateRenewal(t *testing.T) {
	c1, k1, _, _ := demoCert(t.TempDir())
	s := &certs{cert: c1, key: k1}
	a, _ := s.get(nil)
	c2, k2, _, _ := demoCert(t.TempDir())
	for _, x := range [][2]string{{c2, c1}, {k2, k1}} {
		b, _ := os.ReadFile(x[0])
		os.WriteFile(x[1], b, 0o600)
		os.Chtimes(x[1], time.Now(), time.Now().Add(time.Minute))
	}
	s.next = time.Time{}
	b, err := s.get(nil)
	if err != nil || bytes.Equal(a.Certificate[0], b.Certificate[0]) {
		t.Fatal("not renewed", err)
	}
	os.WriteFile(c1, []byte("broken"), 0o600)
	os.Chtimes(c1, time.Now(), time.Now().Add(time.Hour))
	s.next = time.Time{}
	if d, err := s.get(nil); err != nil || !bytes.Equal(d.Certificate[0], b.Certificate[0]) {
		t.Fatal("old certificate not kept")
	}
}
func TestRedirectAndStatus(t *testing.T) {
	var cfg *Config
	_, _, cfg = start(t, func(http.ResponseWriter, *http.Request) {}, func(c *Config) {
		c.RedirectHTTP, c.Status, c.Hostname = free(t), free(t), "shop.example"
	})
	time.Sleep(100 * time.Millisecond)
	h := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q, _ := http.NewRequest("GET", "http://"+cfg.RedirectHTTP+"/a?b=1", nil)
	q.Host = "evil.example"
	r, err := h.Do(q)
	if err != nil || r.Header.Get("Location") != "https://shop.example/a?b=1" {
		t.Fatal(err, r)
	}
	if r, err = h.Get("http://" + cfg.Status); err != nil || r.StatusCode != 200 {
		t.Fatal(err)
	}
}
func TestBadSettingsRefused(t *testing.T) {
	for _, s := range []string{`{}`, `{"listen":":1","website":"ftp://x","certificate":"a","private_key":"b"}`, `{"listn":":1"}`, `{"listen":":1","website":"https://x","certificate":"a","private_key":"b","status":"0.0.0.0:9"}`} {
		f := t.TempDir() + "/c.json"
		os.WriteFile(f, []byte(s), 0o600)
		if _, err := loadConfig(f); err == nil {
			t.Fatal("accepted", s)
		}
	}
}

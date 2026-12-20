package caddyaccounting

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/keshon/orem/caddyaccounting/certificates"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("orem_accounting", parse)
}

var loginPattern = regexp.MustCompile(`^u[0-9a-f]{16}$`)

type Handler struct {
	Directory string `json:"directory"`
	collector *collector
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.orem_accounting", New: func() caddy.Module { return new(Handler) }}
}

func (h *Handler) Provision(_ caddy.Context) error {
	info, err := os.Stat(h.Directory)
	if err != nil || !info.IsDir() {
		return errors.New("accounting directory unavailable")
	}
	c := &collector{
		directory: h.Directory, epoch: rand.Text(),
		accounts: make(map[string]*atomic.Uint64),
		stop:     make(chan struct{}), done: make(chan struct{}),
	}
	h.collector = c
	go c.run()
	return nil
}

func (h *Handler) Cleanup() error {
	close(h.collector.stop)
	<-h.collector.done
	return h.collector.flush(true)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	login, _ := caddyhttp.GetVar(r.Context(), "orem_login").(string)
	if !loginPattern.MatchString(login) {
		return next.ServeHTTP(w, r)
	}
	counter := h.collector.account(login)
	if r.ProtoMajor > 1 && r.Body != nil {
		r.Body = &meterReader{ReadCloser: r.Body, counter: counter}
	}
	writer := &meterWriter{ResponseWriter: w, counter: counter}
	return next.ServeHTTP(writer, r)
}

func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if !d.NextArg() {
		return d.ArgErr()
	}
	h.Directory = d.Val()
	if d.NextArg() {
		return d.ArgErr()
	}
	return nil
}

func parse(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var handler Handler
	err := handler.UnmarshalCaddyfile(h.Dispenser)
	return &handler, err
}

type collector struct {
	mu        sync.Mutex
	directory string
	epoch     string
	accounts  map[string]*atomic.Uint64
	stop      chan struct{}
	done      chan struct{}
}

func (c *collector) account(login string) *atomic.Uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	counter := c.accounts[login]
	if counter == nil {
		counter = new(atomic.Uint64)
		c.accounts[login] = counter
	}
	return counter
}

func (c *collector) run() {
	defer close(c.done)
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-timer.C:
			if err := c.flush(false); err != nil {
				log.Printf("OREM traffic accounting: %v", err)
			}
		}
	}
}

func (c *collector) flush(closed bool) error {
	c.mu.Lock()
	report := struct {
		Epoch  string            `json:"epoch"`
		Bytes  map[string]uint64 `json:"bytes"`
		Closed bool              `json:"closed,omitempty"`
	}{Epoch: c.epoch, Bytes: make(map[string]uint64, len(c.accounts)), Closed: closed}
	for login, counter := range c.accounts {
		report.Bytes[login] = counter.Load()
	}
	c.mu.Unlock()

	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(c.directory, ".traffic-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(raw)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), filepath.Join(c.directory, c.epoch+".json"))
}

type meterReader struct {
	io.ReadCloser
	counter *atomic.Uint64
}

func (r *meterReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.counter.Add(uint64(n))
	return n, err
}

type meterWriter struct {
	http.ResponseWriter
	counter *atomic.Uint64
}

func (w *meterWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.counter.Add(uint64(n))
	return n, err
}

func (w *meterWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *meterWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *meterWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	// The forward proxy writes the already buffered request bytes to its
	// target before it starts copying the hijacked connection.
	w.counter.Add(uint64(buffered.Reader.Buffered()))
	return &meterConn{Conn: conn, counter: w.counter}, buffered, nil
}

type meterConn struct {
	net.Conn
	counter *atomic.Uint64
}

func (c *meterConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.counter.Add(uint64(n))
	return n, err
}

func (c *meterConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.counter.Add(uint64(n))
	return n, err
}

func (c *meterConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return nil
}

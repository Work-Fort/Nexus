package httpapi

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The page and the API's JSON are sent gzipped to a client that accepts it. The page's files
// (about half a megabyte raw) are what a first visit over a slow link waits for, and the
// queue's lists are sent again at every change.

// acceptsGzip reports whether the request lists gzip among its accepted encodings.
func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") && !strings.Contains(strings.ReplaceAll(params, " ", ""), "q=0") {
			return true
		}
	}
	return false
}

// minGzip is the size under which compressing is not worth the header.
const minGzip = 1024

// compressible names the kinds of file that shrink: text, not fonts or images.
func compressible(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".css", ".html", ".json", ".svg", ".map", ".txt":
		return true
	}
	return false
}

// gzipped compresses b at the best level.
func gzipped(b []byte) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// assetCache holds the gzipped form of each asset, made once: the files are immutable.
type assetCache struct {
	mu   sync.Mutex
	done map[string][]byte
}

func (c *assetCache) get(name string, raw func() ([]byte, error)) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if z, ok := c.done[name]; ok {
		return z, z != nil
	}
	if c.done == nil {
		c.done = map[string][]byte{}
	}
	b, err := raw()
	if err != nil || len(b) < minGzip {
		c.done[name] = nil
		return nil, false
	}
	z := gzipped(b)
	if len(z) >= len(b) {
		z = nil
	}
	c.done[name] = z
	return z, z != nil
}

// serveGzipped sends the compressed form of a file, with the type of the original.
func serveGzipped(w http.ResponseWriter, r *http.Request, name string, z []byte) {
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Add("Vary", "Accept-Encoding")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(z))
}

// gzipJSON compresses the JSON answers of the API's GET routes. The long poll
// (/v1/changes), a forwarded peer answer (the peer compresses its own), a followed log (a follow query) and everything outside /v1/ is left alone.
func gzipJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/v1/") || r.URL.Path == "/v1/changes" || strings.HasPrefix(r.URL.Path, "/v1/peers/") || r.URL.Query().Has("follow") || r.Header.Get("Upgrade") != "" || !acceptsGzip(r) {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipWriter{ResponseWriter: w}
		defer gw.finish()
		next.ServeHTTP(gw, r)
	})
}

// gzipBufferCap bounds what gzipWriter holds back: a JSON answer that grows past it is sent
// as it is, streamed, rather than kept whole in memory.
var gzipBufferCap = 4 << 20

// gzipWriter holds a small JSON body back (to send it as it is, or compressed when large
// enough). Anything else (a download, an error, a body already encoded) passes straight
// through as it is written, so a large file is streamed and never held in memory.
type gzipWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
	sent   bool
}

// mayCompress reports whether the answer, as declared so far, is one finish may compress.
func (g *gzipWriter) mayCompress() bool {
	h := g.Header()
	return h.Get("Content-Encoding") == "" && strings.Contains(h.Get("Content-Type"), "json") &&
		(g.status == 0 || g.status == http.StatusOK)
}

// passthrough sends the status and what was held back, and from then on writes go straight
// to the client.
func (g *gzipWriter) passthrough() error {
	g.sent = true
	status := g.status
	if status == 0 {
		status = http.StatusOK
	}
	g.ResponseWriter.WriteHeader(status)
	if g.buf.Len() == 0 {
		return nil
	}
	_, err := g.ResponseWriter.Write(g.buf.Bytes())
	g.buf = bytes.Buffer{}
	return err
}

func (g *gzipWriter) WriteHeader(code int) {
	if g.sent || (code >= 100 && code < 200) {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	if g.status == 0 {
		g.status = code
	}
	if !g.mayCompress() {
		_ = g.passthrough()
	}
}

func (g *gzipWriter) Write(p []byte) (int, error) {
	if !g.sent && (!g.mayCompress() || g.buf.Len()+len(p) > gzipBufferCap) {
		if err := g.passthrough(); err != nil {
			return 0, err
		}
	}
	if g.sent {
		return g.ResponseWriter.Write(p)
	}
	g.buf.Write(p)
	return len(p), nil
}

// FlushError sends what is held back and flushes: a handler that flushes wants its bytes
// on the way, so the answer is no longer compressed.
func (g *gzipWriter) FlushError() error {
	if !g.sent {
		if err := g.passthrough(); err != nil {
			return err
		}
	}
	return http.NewResponseController(g.ResponseWriter).Flush()
}

// Flush implements http.Flusher.
func (g *gzipWriter) Flush() { _ = g.FlushError() }

func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// finish sends what was written: compressed when it is JSON of a useful size.
func (g *gzipWriter) finish() {
	if g.sent {
		return
	}
	g.sent = true
	h := g.Header()
	status := g.status
	if status == 0 {
		status = http.StatusOK
	}
	body := g.buf.Bytes()
	if len(body) >= minGzip && h.Get("Content-Encoding") == "" && strings.Contains(h.Get("Content-Type"), "json") && status == http.StatusOK {
		z := gzipped(body)
		if len(z) < len(body) {
			h.Set("Content-Encoding", "gzip")
			h.Add("Vary", "Accept-Encoding")
			h.Del("Content-Length")
			body = z
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	g.ResponseWriter.WriteHeader(status)
	_, _ = io.Copy(g.ResponseWriter, bytes.NewReader(body))
}

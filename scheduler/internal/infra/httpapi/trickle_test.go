package httpapi

import (
	"net"
	"time"
)

// TrickleListener wraps a listener so each connection writes at most chunk bytes at a time,
// pausing between pieces: a slow link, which makes a small answer outlast a tiny server
// WriteTimeout without large allocations. The connection's own deadlines still apply.
func TrickleListener(l net.Listener, chunk int, pause time.Duration) net.Listener {
	return trickleListener{Listener: l, chunk: chunk, pause: pause}
}

type trickleListener struct {
	net.Listener
	chunk int
	pause time.Duration
}

func (l trickleListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return trickleConn{Conn: c, chunk: l.chunk, pause: l.pause}, nil
}

type trickleConn struct {
	net.Conn
	chunk int
	pause time.Duration
}

func (c trickleConn) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), c.chunk)
		m, err := c.Conn.Write(p[:k])
		n += m
		if err != nil {
			return n, err
		}
		p = p[k:]
		if len(p) > 0 {
			time.Sleep(c.pause)
		}
	}
	return n, nil
}

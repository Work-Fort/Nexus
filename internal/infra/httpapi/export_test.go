// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"sync"
	"time"
)

// Stream timings are shortened for every test in the package, once, before
// any handler runs.
func init() {
	logFollowPoll = 5 * time.Millisecond
	sseKeepalive = 20 * time.Millisecond
	peerEventRetryFirst = 5 * time.Millisecond
	peerEventRetryMax = 20 * time.Millisecond
}

// tickerWait bounds how long a fake fire waits for its ticker to exist.
const tickerWait = 5 * time.Second

type fakeTicker struct{ c chan time.Time }

func (t fakeTicker) Chan() <-chan time.Time { return t.c }
func (fakeTicker) Stop()                    {}

// FakeLogTickers makes log followers' tickers fire only when the returned
// function is called with the period of the ticker to fire (the poll or the
// keepalive). The period is checked to be at most 15 s for the keepalive.
//
// A follower makes its tickers after the response headers went out, so fire
// first waits (up to tickerWait) until a ticker of the period exists; a fire
// before that would be lost.
func FakeLogTickers(t interface{ Cleanup(func()) }) (fire func(period time.Duration)) {
	prevNew, prevPoll, prevKeep := newTicker, logFollowPoll, sseKeepalive
	logFollowPoll, sseKeepalive = 250*time.Millisecond, 15*time.Second
	var mu sync.Mutex
	chans := map[time.Duration][]chan time.Time{}
	newTicker = func(d time.Duration) ticker {
		c := make(chan time.Time, 1)
		mu.Lock()
		chans[d] = append(chans[d], c)
		mu.Unlock()
		return fakeTicker{c}
	}
	t.Cleanup(func() { newTicker, logFollowPoll, sseKeepalive = prevNew, prevPoll, prevKeep })
	return func(d time.Duration) {
		deadline := time.Now().Add(tickerWait)
		mu.Lock()
		defer mu.Unlock()
		for len(chans[d]) == 0 && time.Now().Before(deadline) {
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
		}
		for _, c := range chans[d] {
			select {
			case c <- time.Time{}:
			default:
			}
		}
	}
}

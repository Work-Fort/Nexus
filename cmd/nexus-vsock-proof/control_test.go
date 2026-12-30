// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

func TestControlSocketCarriesFDs(t *testing.T) {
	l, err := listenControl()
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(l.dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("control dir mode: %v %v", st, err)
	}
	path, dir := l.Path, l.dir
	errc := make(chan error, 1)
	go func() {
		c, err := openControl(path)
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		f, err := os.Open("/dev/null")
		if err != nil {
			errc <- err
			return
		}
		defer f.Close()
		errc <- vsockproof.SendFDs(c, []byte(`{"generation":"g"}`), f)
	}()
	mine, err := l.Accept(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	msg, files, err := vsockproof.RecvFDs(mine, 1)
	if err != nil || string(msg) != `{"generation":"g"}` || len(files) != 1 {
		t.Fatalf("recv: %q %d %v", msg, len(files), err)
	}
	files[0].Close()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("control dir not removed: %v", err)
	}
}

func TestControlAcceptTimeoutAndBadPath(t *testing.T) {
	l, err := listenControl()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Accept(10 * time.Millisecond); err == nil {
		t.Fatal("accept without a helper succeeded")
	}
	for _, p := range []string{"rel/control.sock", "/tmp/x/../control.sock", "/tmp/other.sock"} {
		if _, err := openControl(p); err == nil {
			t.Fatalf("%s accepted", p)
		}
	}
}

func TestRunTokenBindsHello(t *testing.T) {
	tok, err := newRunToken()
	if err != nil || len(tok) != 2*runTokenBytes {
		t.Fatalf("token %q %v", tok, err)
	}
	other, _ := newRunToken()
	if other == tok {
		t.Fatal("tokens repeat")
	}
	got, err := readRunToken(bufio.NewReader(strings.NewReader(tok + "\nrest")))
	if err != nil || got != tok {
		t.Fatalf("read %q %v", got, err)
	}
	for _, in := range []string{"", tok, "zz\n", tok[:10] + "\n", tok + "00\n"} {
		if _, err := readRunToken(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if err := checkHello(childHello{Generation: "g", Token: tok}, "g", tok); err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]childHello{
		"token mismatch":      {Generation: "g", Token: other},
		"empty token":         {Generation: "g"},
		"token prefix":        {Generation: "g", Token: tok[:16]},
		"generation mismatch": {Generation: "h", Token: tok},
	} {
		if err := checkHello(h, "g", tok); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

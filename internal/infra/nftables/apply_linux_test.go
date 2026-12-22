// SPDX-License-Identifier: Apache-2.0
//go:build linux

package nftables

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestSocketBufferSizes(t *testing.T) {
	cases := []struct {
		name    string
		msgs    int
		wantRcv int
		wantSnd int
	}{
		{"zero uses floors", 0, minRcvBuf, minSndBuf},
		{"negative uses floors", -5, minRcvBuf, minSndBuf},
		{"small batch uses floors", 140, minRcvBuf, minSndBuf},
		{"scales above floor", 1000, 1000 * rcvBufPerMessage, 1000 * sndBufPerMessage},
		{"caps receive and send", 100000, maxRcvBuf, maxSndBuf},
		{"huge count does not overflow", int(^uint(0) >> 1), maxRcvBuf, maxSndBuf},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rcv, snd := socketBufferSizes(tc.msgs)
			if rcv != tc.wantRcv || snd != tc.wantSnd {
				t.Fatalf("socketBufferSizes(%d) = (%d, %d), want (%d, %d)", tc.msgs, rcv, snd, tc.wantRcv, tc.wantSnd)
			}
		})
	}
	if minRcvBuf != 4<<20 || maxRcvBuf != 64<<20 || rcvBufPerMessage != 8<<10 {
		t.Fatal("receive buffer constants drifted from spec")
	}
	if minSndBuf != 1<<20 || maxSndBuf != 16<<20 || sndBufPerMessage != 2<<10 {
		t.Fatal("send buffer constants drifted from spec")
	}
}

// recorder captures every netlink batch sent through an nltest socket.
type recorder struct {
	mu      sync.Mutex
	batches [][]netlink.Message
}

func (r *recorder) dial() nftables.ConnOption {
	return nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		if len(req) == 0 {
			return nil, nil
		}
		r.mu.Lock()
		r.batches = append(r.batches, append([]netlink.Message(nil), req...))
		r.mu.Unlock()
		// Table listing (dump): report no tables.
		if req[0].Header.Flags&netlink.Dump == netlink.Dump {
			return nil, nil
		}
		return req, nil
	})
}

func nftMsgType(m netlink.Message) (uint16, bool) {
	t := uint16(m.Header.Type)
	if t>>8 != unix.NFNL_SUBSYS_NFTABLES {
		return 0, false
	}
	return t & 0xff, true
}

// batchKinds returns the nftables message kinds of a batch, excluding the
// batch begin/end markers.
func batchKinds(t *testing.T, batch []netlink.Message) []uint16 {
	t.Helper()
	if len(batch) < 2 {
		t.Fatalf("batch too short: %d messages", len(batch))
	}
	if batch[0].Header.Type != netlink.HeaderType(unix.NFNL_MSG_BATCH_BEGIN) ||
		batch[len(batch)-1].Header.Type != netlink.HeaderType(unix.NFNL_MSG_BATCH_END) {
		t.Fatalf("batch not wrapped in BATCH_BEGIN/BATCH_END")
	}
	var kinds []uint16
	for _, m := range batch[1 : len(batch)-1] {
		k, ok := nftMsgType(m)
		if !ok {
			t.Fatalf("unexpected non-nftables message type %#x", m.Header.Type)
		}
		kinds = append(kinds, k)
	}
	return kinds
}

func assertAtomicSwap(t *testing.T, kinds []uint16, wantChains, wantRules int) {
	t.Helper()
	if len(kinds) < 3 {
		t.Fatalf("batch has %d messages, want table swap prefix", len(kinds))
	}
	want := []uint16{unix.NFT_MSG_NEWTABLE, unix.NFT_MSG_DELTABLE, unix.NFT_MSG_NEWTABLE}
	for i, w := range want {
		if kinds[i] != w {
			t.Fatalf("message %d kind = %d, want %d (sequence %v)", i, kinds[i], w, kinds)
		}
	}
	chains, rules := 0, 0
	for _, k := range kinds[3:] {
		switch k {
		case unix.NFT_MSG_NEWCHAIN:
			chains++
		case unix.NFT_MSG_NEWRULE:
			rules++
		default:
			t.Fatalf("unexpected message kind %d after table swap", k)
		}
	}
	if chains != wantChains || rules != wantRules {
		t.Fatalf("got %d chains / %d rules, want %d / %d", chains, rules, wantChains, wantRules)
	}
}

func TestApplyNetlinkSingleAtomicBatch(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{
			ID: "n1", Name: "one", CIDR: "10.89.1.0/24", BridgeName: "nxv-one",
			Isolation: domain.NetworkIsolationStrict,
		}},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.InputRules) == 0 {
		t.Fatal("expected strict isolation to emit input rules")
	}

	var rec recorder
	if err := applyNetlink(plan, rec.dial()); err != nil {
		t.Fatalf("applyNetlink: %v", err)
	}
	if len(rec.batches) != 1 {
		t.Fatalf("sent %d batches, want exactly 1", len(rec.batches))
	}
	total := len(plan.InputRules) + len(plan.ForwardRules) + len(plan.PostroutingRules)
	assertAtomicSwap(t, batchKinds(t, rec.batches[0]), 3, total)

	// The table must be created without NLM_F_EXCL so the leading add is
	// idempotent when the table does not exist yet.
	first := rec.batches[0][1]
	if first.Header.Flags&netlink.Excl != 0 {
		t.Fatal("leading NEWTABLE must not carry NLM_F_EXCL")
	}
}

func TestApplyNetlinkLargePlanOneBatch(t *testing.T) {
	var nets []NetworkPolicy
	for i := range 6 {
		var rules []domain.FirewallRule
		for j := range 25 {
			rules = append(rules, domain.FirewallRule{
				ID:        fmt.Sprintf("r-%d-%d", i, j),
				Direction: domain.FirewallDirectionIngress,
				Action:    domain.FirewallActionAllow,
				Protocol:  domain.FirewallProtocolTCP,
				Port:      1000 + j,
				CIDR:      "10.0.0.0/8",
			})
		}
		nets = append(nets, NetworkPolicy{
			ID:            fmt.Sprintf("net-%d", i),
			Name:          fmt.Sprintf("net%d", i),
			CIDR:          fmt.Sprintf("10.90.%d.0/24", i),
			BridgeName:    fmt.Sprintf("nxv-net%d", i),
			Isolation:     domain.NetworkIsolationVPC,
			FirewallRules: rules,
		})
	}
	plan, err := BuildPlan(PolicySpec{Networks: nets})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	total := len(plan.InputRules) + len(plan.ForwardRules) + len(plan.PostroutingRules)
	if total < 150 {
		t.Fatalf("plan has %d rules, want at least 150", total)
	}

	var rec recorder
	if err := applyNetlink(plan, rec.dial()); err != nil {
		t.Fatalf("applyNetlink: %v", err)
	}
	if len(rec.batches) != 1 {
		t.Fatalf("sent %d batches, want exactly 1", len(rec.batches))
	}
	wantChains := 2
	if len(plan.InputRules) > 0 {
		wantChains = 3
	}
	assertAtomicSwap(t, batchKinds(t, rec.batches[0]), wantChains, total)
}

func TestApplyNetlinkCompileErrorSendsNothing(t *testing.T) {
	plan := &RulePlan{
		ForwardRules: []CompiledRule{
			{Chain: "forward", Established: true, Verdict: VerdictAccept},
			{Chain: "forward", Comment: "bad", Protocol: "sctp", Verdict: VerdictAccept},
		},
		PostroutingRules: []CompiledRule{{Chain: "postrouting", Verdict: VerdictMasquerade}},
	}
	var rec recorder
	err := applyNetlink(plan, rec.dial())
	if err == nil || !strings.Contains(err.Error(), `compile forward rule "bad"`) {
		t.Fatalf("applyNetlink error = %v, want compile error", err)
	}
	if len(rec.batches) != 0 {
		t.Fatalf("sent %d netlink batches on compile failure, want 0", len(rec.batches))
	}
}

func TestApplyNetlinkEmptyPlanNoTableIsNoop(t *testing.T) {
	var rec recorder
	if err := applyNetlink(&RulePlan{}, rec.dial()); err != nil {
		t.Fatalf("applyNetlink: %v", err)
	}
	for _, b := range rec.batches {
		for _, m := range b {
			if k, ok := nftMsgType(m); ok && k == unix.NFT_MSG_DELTABLE {
				t.Fatal("empty plan with no existing table must not send DELTABLE")
			}
		}
	}
}

func TestCompileExprsMetadataBlockIPv6(t *testing.T) {
	exprs, err := compileExprs(CompiledRule{Chain: "forward", Comment: "metadata-block:fd00:ec2::254", DstCIDR: "fd00:ec2::254/128", Verdict: VerdictDrop})
	if err != nil {
		t.Fatal(err)
	}
	cmp, ok := exprs[1].(*expr.Cmp)
	if !ok || len(cmp.Data) != 1 || cmp.Data[0] != unix.NFPROTO_IPV6 {
		t.Fatalf("want nfproto ipv6 match, got %#v", exprs[1])
	}
	pl, ok := exprs[2].(*expr.Payload)
	if !ok || pl.Offset != 24 || pl.Len != 16 {
		t.Fatalf("want 16-byte ipv6 dst load at offset 24, got %#v", exprs[2])
	}
	addr, ok := exprs[4].(*expr.Cmp)
	if !ok || len(addr.Data) != 16 || addr.Data[0] != 0xfd || addr.Data[15] != 0x54 {
		t.Fatalf("want fd00:ec2::254 compare, got %#v", exprs[4])
	}
}

func TestCompileExprsRejectsMixedFamilies(t *testing.T) {
	if _, err := compileExprs(CompiledRule{SrcCIDR: "10.0.0.0/8", DstCIDR: "fd00::/8", Verdict: VerdictDrop}); err == nil {
		t.Fatal("want error mixing families")
	}
}

func TestApplyNetlinkMetadataOnlyPlanSendsBatch(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{MetadataBlock: domain.DefaultMetadataAddresses})
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	if err := applyNetlink(plan, rec.dial()); err != nil {
		t.Fatal(err)
	}
	if len(rec.batches) == 0 {
		t.Fatal("metadata-only plan sent nothing; the block must be installed with no networks")
	}
}

func TestCompileExprsCgroupMatch(t *testing.T) {
	for _, dst := range []string{"169.254.169.254/32", "fd00:ec2::254/128"} {
		exprs, err := compileExprs(CompiledRule{Chain: "output", DstCIDR: dst, CgroupLevel: 2, CgroupID: 0x1122334455, Verdict: VerdictDrop})
		if err != nil {
			t.Fatal(err)
		}
		var sock *expr.Socket
		var idCmp *expr.Cmp
		for i, e := range exprs {
			if s, ok := e.(*expr.Socket); ok {
				sock = s
				idCmp, _ = exprs[i+1].(*expr.Cmp)
			}
		}
		if sock == nil || sock.Key != expr.SocketKeyCgroupv2 || sock.Level != 2 {
			t.Fatalf("%s: want cgroupv2 socket match at level 2, got %#v", dst, sock)
		}
		if idCmp == nil || idCmp.Op != expr.CmpOpEq || !bytes.Equal(idCmp.Data, binaryutil.NativeEndian.PutUint64(0x1122334455)) {
			t.Fatalf("%s: want native-endian 8-byte id compare, got %#v", dst, idCmp)
		}
		if v, ok := exprs[len(exprs)-1].(*expr.Verdict); !ok || v.Kind != expr.VerdictDrop {
			t.Fatalf("%s: want drop verdict", dst)
		}
	}
	if _, err := compileExprs(CompiledRule{CgroupID: 5, Verdict: VerdictDrop}); err == nil {
		t.Fatal("want error for cgroup id without level")
	}
}

func TestApplyNetlinkAddsOutputChainForCgroups(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{
		MetadataBlock:        domain.DefaultMetadataAddresses,
		MetadataBlockCgroups: []CgroupMatch{{Path: "nexus.slice", Level: 1, ID: 11}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var rec recorder
	if err := applyNetlink(plan, rec.dial()); err != nil {
		t.Fatal(err)
	}
	if len(rec.batches) != 1 {
		t.Fatalf("batches = %d", len(rec.batches))
	}
	// forward, output, postrouting chains; 2 forward + 2 output rules.
	assertAtomicSwap(t, batchKinds(t, rec.batches[0]), 3, len(plan.ForwardRules)+len(plan.OutputRules))

	plan, err = BuildPlan(PolicySpec{MetadataBlock: domain.DefaultMetadataAddresses})
	if err != nil {
		t.Fatal(err)
	}
	rec = recorder{}
	if err := applyNetlink(plan, rec.dial()); err != nil {
		t.Fatal(err)
	}
	assertAtomicSwap(t, batchKinds(t, rec.batches[0]), 2, len(plan.ForwardRules))
}

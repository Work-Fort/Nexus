// SPDX-License-Identifier: Apache-2.0
//go:build linux

package nftables

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const nexusTableName = "nexus"

// Netlink socket buffer sizing. google/nftables requests an ACK for every
// message in a batch and sends the whole batch before draining ACKs, so the
// receive buffer must hold one ACK skb per message or Flush fails with ENOBUFS
// even though the kernel committed the ruleset.
const (
	minRcvBuf        = 4 << 20
	rcvBufPerMessage = 8 << 10
	maxRcvBuf        = 64 << 20

	minSndBuf        = 1 << 20
	sndBufPerMessage = 2 << 10
	maxSndBuf        = 16 << 20
)

// socketBufferSizes returns receive and send buffer sizes for a batch of
// msgCount netlink messages: a floor, linear scaling, and a cap.
func socketBufferSizes(msgCount int) (rcvBuf, sndBuf int) {
	if msgCount < 0 {
		msgCount = 0
	}
	return scaleBuf(msgCount, rcvBufPerMessage, minRcvBuf, maxRcvBuf),
		scaleBuf(msgCount, sndBufPerMessage, minSndBuf, maxSndBuf)
}

func scaleBuf(n, per, floor, ceil int) int {
	if n > ceil/per {
		return ceil
	}
	return min(max(n*per, floor), ceil)
}

// sizeSocketBuffers returns a socket option that enlarges the netlink socket
// buffers. It prefers SO_RCVBUFFORCE/SO_SNDBUFFORCE (allowed with
// CAP_NET_ADMIN beyond net.core.rmem_max/wmem_max) and falls back to the
// regular, sysctl-capped setters when forcing is not permitted.
//
// NETLINK_NO_ENOBUFS is deliberately not set: Flush waits for one ACK per
// message, so silently dropped ACKs would make it block forever.
func sizeSocketBuffers(rcvBuf, sndBuf int) nftables.SockOption {
	return func(nlconn *netlink.Conn) error {
		// Error ACKs carry only the header instead of echoing the request.
		_ = nlconn.SetOption(netlink.CapAcknowledge, true)

		raw, err := nlconn.SyscallConn()
		if err != nil {
			// Test sockets (nltest) expose no file descriptor.
			return nil
		}
		var rcvErr, sndErr error
		if ctrlErr := raw.Control(func(fd uintptr) {
			rcvErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, rcvBuf)
			sndErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sndBuf)
		}); ctrlErr != nil {
			return fmt.Errorf("netlink socket control: %w", ctrlErr)
		}
		if rcvErr != nil {
			if !isPermErr(rcvErr) {
				return fmt.Errorf("set SO_RCVBUFFORCE: %w", rcvErr)
			}
			if err := nlconn.SetReadBuffer(rcvBuf); err != nil {
				return fmt.Errorf("set netlink read buffer: %w", err)
			}
		}
		if sndErr != nil {
			if !isPermErr(sndErr) {
				return fmt.Errorf("set SO_SNDBUFFORCE: %w", sndErr)
			}
			if err := nlconn.SetWriteBuffer(sndBuf); err != nil {
				return fmt.Errorf("set netlink write buffer: %w", err)
			}
		}
		return nil
	}
}

func isPermErr(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

// planMessageCount is the number of netlink messages a non-empty plan queues:
// add/delete/add table, up to four chains, and one message per rule.
func planMessageCount(plan *RulePlan) int {
	return 3 + 5 + len(plan.InputRules) + len(plan.ForwardRules) + len(plan.OutputRules) + len(plan.PostroutingRules) + len(plan.PreroutingRules)
}

// ApplyNetlink atomically replaces the `inet nexus` table and applies plan via netlink.
func ApplyNetlink(plan *RulePlan) error {
	return applyNetlink(plan)
}

func applyNetlink(plan *RulePlan, extraOpts ...nftables.ConnOption) error {
	if plan == nil {
		return fmt.Errorf("nil rule plan")
	}

	empty := len(plan.InputRules) == 0 && len(plan.ForwardRules) == 0 && len(plan.OutputRules) == 0 && len(plan.PostroutingRules) == 0 && len(plan.PreroutingRules) == 0

	// Compile everything before touching the kernel: a compile error must
	// leave the live table untouched.
	var inExprs, fwdExprs, outExprs, natExprs, preExprs []compiledExprs
	if !empty {
		var err error
		if inExprs, err = compileAll("input", plan.InputRules); err != nil {
			return err
		}
		if fwdExprs, err = compileAll("forward", plan.ForwardRules); err != nil {
			return err
		}
		if outExprs, err = compileAll("output", plan.OutputRules); err != nil {
			return err
		}
		if natExprs, err = compileAll("postrouting", plan.PostroutingRules); err != nil {
			return err
		}
		if preExprs, err = compileAll("prerouting", plan.PreroutingRules); err != nil {
			return err
		}
	}

	rcvBuf, sndBuf := socketBufferSizes(planMessageCount(plan))
	opts := append([]nftables.ConnOption{nftables.WithSockOptions(sizeSocketBuffers(rcvBuf, sndBuf))}, extraOpts...)
	conn, err := nftables.New(opts...)
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	if empty {
		return deleteTableIfExists(conn)
	}

	tbl := &nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   nexusTableName,
	}
	// Ensure the table exists (NEWTABLE without NLM_F_EXCL is idempotent),
	// then delete and recreate it in the same batch. nf_tables commits a
	// batch as one transaction, so the swap is atomic and a failure keeps the
	// previous table.
	conn.AddTable(tbl)
	conn.DelTable(tbl)
	tbl = conn.AddTable(tbl)

	acceptPolicy := nftables.ChainPolicyAccept
	if len(inExprs) > 0 {
		inChain := conn.AddChain(&nftables.Chain{
			Name:     "input",
			Table:    tbl,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookInput,
			Priority: nftables.ChainPriorityFilter,
			Policy:   &acceptPolicy,
		})
		addRules(conn, tbl, inChain, inExprs)
	}

	fwdChain := conn.AddChain(&nftables.Chain{
		Name:     "forward",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &acceptPolicy,
	})

	// Host-netns workloads never cross the forward hook; their metadata block
	// matches the sending socket's cgroup in the output hook.
	if len(outExprs) > 0 {
		outChain := conn.AddChain(&nftables.Chain{
			Name:     "output",
			Table:    tbl,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookOutput,
			Priority: nftables.ChainPriorityFilter,
			Policy:   &acceptPolicy,
		})
		addRules(conn, tbl, outChain, outExprs)
	}

	natChain := conn.AddChain(&nftables.Chain{
		Name:     "postrouting",
		Table:    tbl,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
		Policy:   &acceptPolicy,
	})

	// Published ports: DNAT for allowed sources only, in the same
	// transaction as their input drop and forward accept rules.
	if len(preExprs) > 0 {
		preChain := conn.AddChain(&nftables.Chain{
			Name:     "prerouting",
			Table:    tbl,
			Type:     nftables.ChainTypeNAT,
			Hooknum:  nftables.ChainHookPrerouting,
			Priority: nftables.ChainPriorityNATDest,
			Policy:   &acceptPolicy,
		})
		addRules(conn, tbl, preChain, preExprs)
	}

	addRules(conn, tbl, fwdChain, fwdExprs)
	addRules(conn, tbl, natChain, natExprs)

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush inet nexus nftables table: %w", err)
	}
	return nil
}

// compiledExprs is one rule's expressions and its comment.
type compiledExprs struct {
	exprs   []expr.Any
	comment string
}

func compileAll(chain string, rules []CompiledRule) ([]compiledExprs, error) {
	out := make([]compiledExprs, 0, len(rules))
	for _, cr := range rules {
		exprs, err := compileExprs(cr)
		if err != nil {
			return nil, fmt.Errorf("compile %s rule %q: %w", chain, cr.Comment, err)
		}
		out = append(out, compiledExprs{exprs: exprs, comment: cr.Comment})
	}
	return out, nil
}

// addRules adds the rules; the comment goes into the rule's user data (as nft
// writes it), so the live table can be read back (metadata-block status).
func addRules(conn *nftables.Conn, tbl *nftables.Table, chain *nftables.Chain, rules []compiledExprs) {
	for _, r := range rules {
		rule := &nftables.Rule{
			Table: tbl,
			Chain: chain,
			Exprs: r.exprs,
		}
		if r.comment != "" {
			rule.UserData = userdata.AppendString(nil, userdata.TypeComment, r.comment)
		}
		conn.AddRule(rule)
	}
}

// LiveMetadataStatusNetlink reads the live metadata block from the `inet nexus`
// table: the addresses the forward chain drops and the output-hook rules per
// workload cgroup (from the comments Nexus writes on those rules). No table or
// chain means no block there.
func LiveMetadataStatusNetlink() (LiveMetadataStatus, error) {
	var st LiveMetadataStatus
	conn, err := nftables.New()
	if err != nil {
		return st, fmt.Errorf("open nftables netlink: %w", err)
	}
	tbl, err := conn.ListTableOfFamily(nexusTableName, nftables.TableFamilyINet)
	if err != nil || tbl == nil {
		return st, nil
	}
	comments := func(name string) ([]string, error) {
		chain, err := conn.ListChain(tbl, name)
		if err != nil || chain == nil {
			return nil, nil
		}
		rules, err := conn.GetRules(tbl, chain)
		if err != nil {
			return nil, fmt.Errorf("list %s rules: %w", name, err)
		}
		var out []string
		for _, r := range rules {
			if c, ok := userdata.GetString(r.UserData, userdata.TypeComment); ok {
				out = append(out, c)
			}
		}
		return out, nil
	}
	fwd, err := comments("forward")
	if err != nil {
		return st, err
	}
	outc, err := comments("output")
	if err != nil {
		return st, err
	}
	st.Forward = MetadataAddressesFromComments(fwd)
	st.Output = LiveCgroupRulesFromComments(outc)
	return st, nil
}

// TeardownNetlink idempotently removes the `inet nexus` table.
func TeardownNetlink() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}
	return deleteTableIfExists(conn)
}

func deleteTableIfExists(conn *nftables.Conn) error {
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("list inet nftables: %w", err)
	}
	found := false
	for _, t := range tables {
		if t.Name == nexusTableName {
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	conn.DelTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   nexusTableName,
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("delete inet nexus table: %w", err)
	}
	return nil
}

func compileExprs(cr CompiledRule) ([]expr.Any, error) {
	var out []expr.Any

	if cr.Established {
		stateMask := uint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
		maskBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(maskBytes, stateMask)
		out = append(out,
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           maskBytes,
				Xor:            []byte{0, 0, 0, 0},
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
		)
	}

	if cr.CtDNAT {
		mask := make([]byte, 4)
		binary.LittleEndian.PutUint32(mask, ipsDstNAT)
		out = append(out,
			&expr.Ct{Register: 1, Key: expr.CtKeySTATUS},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: []byte{0, 0, 0, 0}},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{0, 0, 0, 0}},
		)
	}

	if cr.InIface != "" {
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(cr.InIface)},
		)
	}
	if cr.OutIface != "" {
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifnameBytes(cr.OutIface)},
		)
	}

	if cr.SrcCIDR != "" || cr.DstCIDR != "" {
		v6, err := ruleIsIPv6(cr)
		if err != nil {
			return nil, err
		}
		nfproto, srcOff, dstOff := byte(unix.NFPROTO_IPV4), uint32(12), uint32(16)
		if v6 {
			nfproto, srcOff, dstOff = unix.NFPROTO_IPV6, 8, 24
		}
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		)
		if cr.SrcCIDR != "" {
			ipExprs, err := matchIPPrefix(srcOff, cr.SrcCIDR, v6)
			if err != nil {
				return nil, err
			}
			out = append(out, ipExprs...)
		}
		if cr.DstCIDR != "" {
			ipExprs, err := matchIPPrefix(dstOff, cr.DstCIDR, v6)
			if err != nil {
				return nil, err
			}
			out = append(out, ipExprs...)
		}
	}

	if cr.CgroupID != 0 {
		if cr.CgroupLevel == 0 {
			return nil, fmt.Errorf("cgroup match needs a level")
		}
		id := binaryutil.NativeEndian.PutUint64(cr.CgroupID)
		out = append(out,
			&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: cr.CgroupLevel, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: id},
		)
	}

	if cr.Protocol != "" {
		var proto byte
		switch cr.Protocol {
		case "tcp":
			proto = unix.IPPROTO_TCP
		case "udp":
			proto = unix.IPPROTO_UDP
		case "icmp":
			proto = unix.IPPROTO_ICMP
		default:
			return nil, fmt.Errorf("unsupported protocol %q", cr.Protocol)
		}
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		)
		if cr.Port > 0 && (cr.Protocol == "tcp" || cr.Protocol == "udp") {
			out = append(out, &expr.Payload{
				OperationType: expr.PayloadLoad,
				DestRegister:  1,
				Base:          expr.PayloadBaseTransportHeader,
				Offset:        2, // TCP/UDP destination port
				Len:           2,
			})
			if cr.PortEnd > cr.Port {
				out = append(out, &expr.Range{
					Op:       expr.CmpOpEq,
					Register: 1,
					FromData: portBE(cr.Port),
					ToData:   portBE(cr.PortEnd),
				})
			} else {
				out = append(out, &expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     portBE(cr.Port),
				})
			}
		}
	}

	switch cr.Verdict {
	case VerdictAccept:
		out = append(out, &expr.Verdict{Kind: expr.VerdictAccept})
	case VerdictDrop:
		out = append(out, &expr.Verdict{Kind: expr.VerdictDrop})
	case VerdictMasquerade:
		out = append(out, &expr.Masq{})
	case VerdictDNAT:
		to, err := netip.ParseAddr(cr.ToAddr)
		if err != nil || cr.ToPort < 1 || cr.ToPort > 65535 {
			return nil, fmt.Errorf("dnat needs an address and a port, got %q:%d", cr.ToAddr, cr.ToPort)
		}
		to = to.Unmap()
		fam := uint32(unix.NFPROTO_IPV4)
		if to.Is6() {
			fam = unix.NFPROTO_IPV6
		}
		out = append(out,
			&expr.Immediate{Register: 1, Data: to.AsSlice()},
			&expr.Immediate{Register: 2, Data: portBE(cr.ToPort)},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: fam, RegAddrMin: 1, RegProtoMin: 2, Specified: true},
		)
	default:
		return nil, fmt.Errorf("unsupported verdict %q", cr.Verdict)
	}
	return out, nil
}

// ruleIsIPv6 reports whether a rule's addresses are IPv6; mixing families in one
// rule is an error.
func ruleIsIPv6(cr CompiledRule) (bool, error) {
	fam := 0
	for _, raw := range []string{cr.SrcCIDR, cr.DstCIDR} {
		if raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return false, fmt.Errorf("invalid cidr %q", raw)
		}
		f := 4
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			f = 6
		}
		if fam != 0 && fam != f {
			return false, fmt.Errorf("rule %q mixes IPv4 and IPv6 addresses", cr.Comment)
		}
		fam = f
	}
	return fam == 6, nil
}

func matchIPPrefix(offset uint32, raw string, v6 bool) ([]expr.Any, error) {
	if !v6 {
		return matchIPv4Prefix(offset, raw)
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is6() {
		return nil, fmt.Errorf("invalid ipv6 cidr %q", raw)
	}
	masked := p.Masked()
	addr := masked.Addr().As16()
	mask := make([]byte, 16)
	for i := 0; i < masked.Bits(); i++ {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	return []expr.Any{
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 16},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 16, Mask: mask, Xor: make([]byte, 16)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr[:]},
	}, nil
}

func matchIPv4Prefix(offset uint32, raw string) ([]expr.Any, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() {
		return nil, fmt.Errorf("invalid ipv4 cidr %q", raw)
	}
	masked := p.Masked()
	addr4 := masked.Addr().As4()
	bits := masked.Bits()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	maskBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(maskBytes, mask)

	return []expr.Any{
		&expr.Payload{
			OperationType: expr.PayloadLoad,
			DestRegister:  1,
			Base:          expr.PayloadBaseNetworkHeader,
			Offset:        offset,
			Len:           4,
		},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            4,
			Mask:           maskBytes,
			Xor:            []byte{0, 0, 0, 0},
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     addr4[:],
		},
	}, nil
}

// ipsDstNAT is the conntrack status bit IPS_DST_NAT.
const ipsDstNAT = 1 << 5

func ifnameBytes(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

func portBE(port int) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(port))
	return b[:]
}

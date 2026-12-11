// SPDX-License-Identifier: Apache-2.0
//go:build linux

package nftables

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const nexusTableName = "nexus"

// ApplyNetlink atomically replaces the `inet nexus` table and applies plan via netlink.
func ApplyNetlink(plan *RulePlan) error {
	if plan == nil {
		return fmt.Errorf("nil rule plan")
	}

	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	if err := deleteTableIfExists(conn); err != nil {
		return err
	}

	if len(plan.InputRules) == 0 && len(plan.ForwardRules) == 0 && len(plan.PostroutingRules) == 0 {
		return nil
	}

	tbl := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   nexusTableName,
	})

	acceptPolicy := nftables.ChainPolicyAccept
	if len(plan.InputRules) > 0 {
		inChain := conn.AddChain(&nftables.Chain{
			Name:     "input",
			Table:    tbl,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookInput,
			Priority: nftables.ChainPriorityFilter,
			Policy:   &acceptPolicy,
		})
		for _, cr := range plan.InputRules {
			exprs, err := compileExprs(cr)
			if err != nil {
				return fmt.Errorf("compile input rule %q: %w", cr.Comment, err)
			}
			conn.AddRule(&nftables.Rule{
				Table: tbl,
				Chain: inChain,
				Exprs: exprs,
			})
		}
	}

	fwdChain := conn.AddChain(&nftables.Chain{
		Name:     "forward",
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &acceptPolicy,
	})

	natChain := conn.AddChain(&nftables.Chain{
		Name:     "postrouting",
		Table:    tbl,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
		Policy:   &acceptPolicy,
	})

	for _, cr := range plan.ForwardRules {
		exprs, err := compileExprs(cr)
		if err != nil {
			return fmt.Errorf("compile forward rule %q: %w", cr.Comment, err)
		}
		conn.AddRule(&nftables.Rule{
			Table: tbl,
			Chain: fwdChain,
			Exprs: exprs,
		})
	}

	for _, cr := range plan.PostroutingRules {
		exprs, err := compileExprs(cr)
		if err != nil {
			return fmt.Errorf("compile postrouting rule %q: %w", cr.Comment, err)
		}
		conn.AddRule(&nftables.Rule{
			Table: tbl,
			Chain: natChain,
			Exprs: exprs,
		})
	}

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush inet nexus nftables table: %w", err)
	}
	return nil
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
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		)
	}
	if cr.SrcCIDR != "" {
		ipExprs, err := matchIPv4Prefix(12, cr.SrcCIDR)
		if err != nil {
			return nil, err
		}
		out = append(out, ipExprs...)
	}
	if cr.DstCIDR != "" {
		ipExprs, err := matchIPv4Prefix(16, cr.DstCIDR)
		if err != nil {
			return nil, err
		}
		out = append(out, ipExprs...)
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
	default:
		return nil, fmt.Errorf("unsupported verdict %q", cr.Verdict)
	}
	return out, nil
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

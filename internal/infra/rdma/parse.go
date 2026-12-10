// SPDX-License-Identifier: Apache-2.0

// Package rdma monitors USB4 RDMA ports, debugfs link telemetry, and ib_write_bw throughput
// without unloading kernel modules or touching unresponsive Thunderbolt router debugfs entries.
package rdma

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ParseIBVDevinfo parses output from `ibv_devinfo` into per-port records.
func ParseIBVDevinfo(raw string) []domain.RDMAPortInfo {
	var out []domain.RDMAPortInfo
	var curDev, curGUID string
	var curPort *domain.RDMAPortInfo

	flushPort := func() {
		if curPort != nil {
			out = append(out, *curPort)
			curPort = nil
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		switch key {
		case "hca_id":
			flushPort()
			curDev = val
			curGUID = ""
		case "node_guid":
			curGUID = val
		case "port":
			flushPort()
			pNum, err := strconv.Atoi(val)
			if err != nil {
				continue
			}
			curPort = &domain.RDMAPortInfo{
				IBDev:    curDev,
				Port:     pNum,
				NodeGUID: curGUID,
			}
		case "state":
			if curPort != nil {
				curPort.State = firstToken(val)
			}
		case "phys_state":
			if curPort != nil {
				curPort.PhysState = val
			}
		case "active_width":
			if curPort != nil {
				curPort.ActiveWidth = val
			}
		case "active_speed":
			if curPort != nil {
				curPort.ActiveSpeed = val
			}
		case "link_layer":
			if curPort != nil {
				curPort.LinkLayer = val
			}
		}
	}
	flushPort()
	return out
}

func firstToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// ParseIBWriteBW extracts the average throughput in Gb/s from `ib_write_bw` output.
// It supports both `BW average[Gb/sec]` and `BW average[MB/sec]` tables.
func ParseIBWriteBW(raw string) (float64, error) {
	var isMB bool
	var sawHeader bool
	var latest float64
	var found bool

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "BW average[") {
			sawHeader = true
			isMB = strings.Contains(trimmed, "BW average[MB/sec]")
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !sawHeader {
			continue
		}
		fields := strings.Fields(trimmed)
		// Expected columns: #bytes #iterations BW_peak BW_average MsgRate
		if len(fields) < 5 {
			continue
		}
		if _, err := strconv.ParseInt(fields[0], 10, 64); err != nil {
			continue
		}
		avg, err := strconv.ParseFloat(fields[3], 64)
		if err != nil {
			continue
		}
		if isMB {
			// 1 MB/s = 0.008 Gb/s (decimal megabytes/sec per perftest output).
			avg = avg * 8.0 / 1000.0
		}
		latest = avg
		found = true
	}
	if !found {
		return 0, fmt.Errorf("no bandwidth summary row found in ib_write_bw output")
	}
	return latest, nil
}

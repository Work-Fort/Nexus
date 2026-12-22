// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package nftables

import "errors"

func statCgroupID(string) (uint64, error) { return 0, errors.New("cgroup v2 needs linux") }

func readSelfCgroup() (string, error) { return "", errors.New("cgroup v2 needs linux") }

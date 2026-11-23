// Command nexus-gpu-clocks is the one privileged piece of nexus's GPU clock feature:
// a small root helper that writes a handful of amdgpu sysfs files, and nothing else.
//
//	nexus-gpu-clocks set <pci-address> <file> <value>
//
// <file> is one of power_dpm_force_performance_level, pp_dpm_sclk, pp_dpm_mclk, pp_dpm_fclk,
// pp_dpm_socclk of the device <pci-address>, which must be driven by amdgpu. The value of the
// level file is auto, manual, high, low or profile_peak; the value of a pp_dpm_* file is a
// list of distinct level indices (0 to 15, separated by spaces or commas), each of which that
// file lists now. It never writes power limits, pp_od_clk_voltage, pp_power_profile_mode,
// hwmon files or firmware, and it takes no flag or environment variable that changes where
// it looks: the sysfs root is the constant below.
//
// Install it root-owned (mode 0755, not writable by the user it serves) and allow only its
// path in sudoers. Exit status: 0 done, 2 usage error or the request was refused, 3 the
// write failed.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// sysRoot is where sysfs is mounted. It is fixed at build time; only the tests call run
// with another root.
const sysRoot = "/sys"

// Exit statuses.
const (
	exitOK      = 0
	exitRefused = 2
	exitWrite   = 3
)

var (
	pciRE   = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	indexRE = regexp.MustCompile(`^[0-9]{1,2}$`)
	// a line of a pp_dpm_* file: "1: 1000Mhz *"
	levelLineRE = regexp.MustCompile(`^\s*([0-9]{1,2}):`)
)

const levelFile = "power_dpm_force_performance_level"

var clockFiles = map[string]bool{"pp_dpm_sclk": true, "pp_dpm_mclk": true, "pp_dpm_fclk": true, "pp_dpm_socclk": true}

var performanceLevels = map[string]bool{"auto": true, "manual": true, "high": true, "low": true, "profile_peak": true}

func main() { os.Exit(run(sysRoot, os.Args[1:], os.Stderr)) }

// refuse reports a refused request and returns its exit status.
func refuse(errOut io.Writer, why string) int {
	fmt.Fprintln(errOut, "nexus-gpu-clocks: refused:", why)
	return exitRefused
}

// run does one request against the sysfs tree at root.
func run(root string, args []string, errOut io.Writer) int {
	if len(args) != 4 || args[0] != "set" {
		fmt.Fprintln(errOut, "usage: nexus-gpu-clocks set <pci-address> <file> <value>")
		return exitRefused
	}
	addr, file, value := args[1], args[2], args[3]
	if !pciRE.MatchString(addr) {
		return refuse(errOut, "bad PCI address")
	}
	if file != levelFile && !clockFiles[file] {
		return refuse(errOut, "not a file this helper writes")
	}
	dir := filepath.Join(root, "bus", "pci", "devices", addr)
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return refuse(errOut, "no such device")
	}
	drv, err := filepath.EvalSymlinks(filepath.Join(dir, "driver"))
	if err != nil || filepath.Base(drv) != "amdgpu" {
		return refuse(errOut, "the device is not driven by amdgpu")
	}
	target, err := filepath.EvalSymlinks(filepath.Join(dir, file))
	if err != nil {
		return refuse(errOut, "the device has no such file")
	}
	if !strings.HasPrefix(target, realDir+string(filepath.Separator)) {
		return refuse(errOut, "the file is outside the device's directory")
	}
	if st, err := os.Stat(target); err != nil || !st.Mode().IsRegular() {
		return refuse(errOut, "not a regular file")
	}
	text, bad := checkValue(file, value, target)
	if bad != "" {
		return refuse(errOut, bad)
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		fmt.Fprintln(errOut, "nexus-gpu-clocks: write failed: cannot open the file")
		return exitWrite
	}
	_, werr := f.WriteString(text + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		fmt.Fprintln(errOut, "nexus-gpu-clocks: write failed")
		return exitWrite
	}
	return exitOK
}

// checkValue validates the value for the file and returns the text to write, or why not.
// path is the file itself, read to learn which levels a pp_dpm_* file lists.
func checkValue(file, value, path string) (string, string) {
	if file == levelFile {
		if !performanceLevels[value] {
			return "", "not a performance level (auto, manual, high, low, profile_peak)"
		}
		return value, ""
	}
	tokens := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' })
	if len(tokens) == 0 {
		return "", "no levels given"
	}
	listed, err := listedLevels(path)
	if err != nil {
		return "", "the file's levels cannot be read"
	}
	seen := map[int]bool{}
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if !indexRE.MatchString(tok) {
			return "", "a level is not an index from 0 to 15"
		}
		n, _ := strconv.Atoi(tok)
		switch {
		case n > 15:
			return "", "a level is not an index from 0 to 15"
		case seen[n]:
			return "", "a level is given twice"
		case !listed[n]:
			return "", "a level is not one the file lists"
		}
		seen[n] = true
		out = append(out, tok)
	}
	return strings.Join(out, " "), ""
}

// listedLevels reads the indices a pp_dpm_* file lists.
func listedLevels(path string) (map[int]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if m := levelLineRE.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[1])
			out[n] = true
		}
	}
	return out, nil
}

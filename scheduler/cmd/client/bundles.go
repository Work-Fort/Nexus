// SPDX-License-Identifier: Apache-2.0
package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

func packDirTarGz(dir string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:    filepath.ToSlash(rel),
			Mode:    int64(fi.Mode() & 0o777),
			Size:    fi.Size(),
			ModTime: fi.ModTime().UTC(),
		}); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, f)
		_ = f.Close()
		return copyErr
	})
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return nil, err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func bundleCmd(c func() *api.Client) *cobra.Command {
	root := &cobra.Command{
		Use:   "bundle",
		Short: "Stage, inspect, and sync tool scripts, wrappers, and input bundles without SSH",
	}

	var listJSON bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List staged bundles on this daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/bundles", nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, listJSON, func() string {
				var out struct {
					Bundles []struct {
						Name  string   `json:"name"`
						Path  string   `json:"path"`
						Files []string `json:"files"`
					} `json:"bundles"`
				}
				if err := json.Unmarshal(b, &out); err != nil {
					return strings.TrimSpace(string(b))
				}
				if len(out.Bundles) == 0 {
					return "no bundles staged"
				}
				lines := make([]string, 0, len(out.Bundles))
				for _, item := range out.Bundles {
					lines = append(lines, fmt.Sprintf("%s\t%s\t(%d files)", item.Name, item.Path, len(item.Files)))
				}
				return strings.Join(lines, "\n")
			})
		},
	}
	listCmd.Flags().BoolVar(&listJSON, "json", false, "print the answer as JSON")

	var showJSON bool
	showCmd := &cobra.Command{
		Use:   "show NAME",
		Short: "Show metadata and host path for a staged bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := c().Do(cmd.Context(), http.MethodGet, "/v1/bundles/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, showJSON, func() string {
				var info struct {
					Name   string   `json:"name"`
					Path   string   `json:"path"`
					SHA256 string   `json:"sha256"`
					Files  []string `json:"files"`
				}
				if err := json.Unmarshal(b, &info); err != nil {
					return strings.TrimSpace(string(b))
				}
				return fmt.Sprintf("bundle %s: path=%s sha256=%s files=%v", info.Name, info.Path, info.SHA256, info.Files)
			})
		},
	}
	showCmd.Flags().BoolVar(&showJSON, "json", false, "print the answer as JSON")

	var filename, chmod, peersCSV string
	var syncAfter, pushJSON bool
	pushCmd := &cobra.Command{
		Use:   "push NAME LOCAL_PATH",
		Short: "Upload a file or directory as a staged bundle (--sync replicates to cluster peers)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, localPath := args[0], args[1]
			st, err := os.Stat(localPath)
			if err != nil {
				return err
			}
			var payload []byte
			var path string
			if st.IsDir() {
				payload, err = packDirTarGz(localPath)
				if err != nil {
					return err
				}
				path = "/v1/bundles/" + url.PathEscape(name) + "?extract=true"
			} else {
				payload, err = os.ReadFile(localPath)
				if err != nil {
					return err
				}
				lower := strings.ToLower(localPath)
				if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar") {
					path = "/v1/bundles/" + url.PathEscape(name) + "?extract=true"
				} else {
					q := url.Values{}
					rel := filename
					if rel == "" {
						rel = filepath.Base(localPath)
					}
					q.Set("filename", rel)
					mode := chmod
					if mode == "" && st.Mode()&0o111 != 0 {
						mode = "0755"
					}
					if mode != "" {
						q.Set("chmod", mode)
					}
					path = "/v1/bundles/" + url.PathEscape(name) + "?" + q.Encode()
				}
			}
			b, err := c().Do(cmd.Context(), http.MethodPut, path, payload)
			if err != nil {
				return err
			}
			if syncAfter {
				var peerList []string
				for _, p := range strings.Split(peersCSV, ",") {
					if p = strings.TrimSpace(p); p != "" {
						peerList = append(peerList, p)
					}
				}
				syncBody, _ := json.Marshal(map[string]any{"peers": peerList})
				syncResp, sErr := c().Do(cmd.Context(), http.MethodPost, "/v1/bundles/"+url.PathEscape(name)+"/sync", syncBody)
				if sErr != nil {
					return sErr
				}
				if pushJSON {
					_, err = fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(syncResp)))
					return err
				}
				b = syncResp
			}
			return writeJSONOrLine(cmd, b, pushJSON, func() string {
				return strings.TrimSpace(string(b))
			})
		},
	}
	pushCmd.Flags().StringVar(&filename, "filename", "", "relative destination filename inside the bundle (single-file upload)")
	pushCmd.Flags().StringVar(&chmod, "chmod", "", "octal permissions for single-file upload (e.g. 0755)")
	pushCmd.Flags().BoolVar(&syncAfter, "sync", false, "also replicate bundle to cluster peers after upload")
	pushCmd.Flags().StringVar(&peersCSV, "peers", "", "comma-separated peer names for --sync (default: all configured peers)")
	pushCmd.Flags().BoolVar(&pushJSON, "json", false, "print the answer as JSON")

	var syncPeersCSV string
	var syncJSON bool
	syncCmd := &cobra.Command{
		Use:   "sync NAME",
		Short: "Replicate an already-staged bundle from this daemon to cluster peers",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var peerList []string
			for _, p := range strings.Split(syncPeersCSV, ",") {
				if p = strings.TrimSpace(p); p != "" {
					peerList = append(peerList, p)
				}
			}
			reqBody, _ := json.Marshal(map[string]any{"peers": peerList})
			b, err := c().Do(cmd.Context(), http.MethodPost, "/v1/bundles/"+url.PathEscape(args[0])+"/sync", reqBody)
			if err != nil {
				return err
			}
			return writeJSONOrLine(cmd, b, syncJSON, func() string {
				return strings.TrimSpace(string(b))
			})
		},
	}
	syncCmd.Flags().StringVar(&syncPeersCSV, "peers", "", "comma-separated peer names (default: all configured peers)")
	syncCmd.Flags().BoolVar(&syncJSON, "json", false, "print the answer as JSON")

	delCmd := &cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a staged bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := c().Do(cmd.Context(), http.MethodDelete, "/v1/bundles/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "deleted bundle "+args[0])
			return err
		},
	}

	root.AddCommand(listCmd, showCmd, pushCmd, syncCmd, delCmd)
	return root
}

// SPDX-License-Identifier: Apache-2.0

package awsfake

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxFormMemory = 32 << 20

func s3Error(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}{Code: code, Message: msg})
}

func writeXML(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(v)
}

func (s *Server) serveS3(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if bucket == "" {
		s3Error(w, r, http.StatusBadRequest, "InvalidRequest", "bucket required")
		return
	}
	q := r.URL.Query()
	switch {
	case key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2":
		s.listObjects(w, bucket, q.Get("prefix"))
	case key == "" && r.Method == http.MethodPost && q.Has("delete"):
		s.deleteObjects(w, r, bucket)
	case key == "" && r.Method == http.MethodPost:
		s.postObject(w, r, bucket)
	case key == "":
		s3Error(w, r, http.StatusNotImplemented, "NotImplemented", "unsupported bucket operation")
	case r.Method == http.MethodPut:
		s.putObject(w, r, bucket, key)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		s.getObject(w, r, bucket, key)
	case r.Method == http.MethodDelete:
		s.mu.Lock()
		delete(s.buckets[bucket], key)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	default:
		s3Error(w, r, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
	}
}

func (s *Server) store(bucket, key string, data []byte, contentType string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[bucket]
	if b == nil {
		b = map[string]object{}
		s.buckets[bucket] = b
	}
	b[key] = object{data: data, contentType: contentType, lastModified: s.opts.Clock()}
}

func (s *Server) putObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	var body io.Reader = r.Body
	if strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") ||
		strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		body = &chunkedReader{r: bufio.NewReader(r.Body)}
	}
	data, err := io.ReadAll(body)
	if err != nil {
		s3Error(w, r, http.StatusBadRequest, "IncompleteBody", err.Error())
		return
	}
	s.store(bucket, key, data, r.Header.Get("Content-Type"))
	w.Header().Set("ETag", etag(data))
	w.WriteHeader(http.StatusOK)
}

func etag(data []byte) string { return fmt.Sprintf("\"%x\"", len(data)) }

func (s *Server) getObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	s.mu.Lock()
	o, ok := s.buckets[bucket][key]
	s.mu.Unlock()
	if !ok {
		s3Error(w, r, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.")
		return
	}
	if o.contentType != "" {
		w.Header().Set("Content-Type", o.contentType)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
	w.Header().Set("ETag", etag(o.data))
	w.Header().Set("Last-Modified", o.lastModified.UTC().Format(http.TimeFormat))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(o.data)
	}
}

type listContent struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int    `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

func (s *Server) listObjects(w http.ResponseWriter, bucket, prefix string) {
	s.mu.Lock()
	var items []listContent
	for k, o := range s.buckets[bucket] {
		if strings.HasPrefix(k, prefix) {
			items = append(items, listContent{
				Key: k, LastModified: o.lastModified.UTC().Format(time.RFC3339),
				ETag: etag(o.data), Size: len(o.data), StorageClass: "STANDARD",
			})
		}
	}
	s.mu.Unlock()
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	writeXML(w, struct {
		XMLName     xml.Name      `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		Name        string        `xml:"Name"`
		Prefix      string        `xml:"Prefix"`
		KeyCount    int           `xml:"KeyCount"`
		MaxKeys     int           `xml:"MaxKeys"`
		IsTruncated bool          `xml:"IsTruncated"`
		Contents    []listContent `xml:"Contents"`
	}{Name: bucket, Prefix: prefix, KeyCount: len(items), MaxKeys: 1000, Contents: items})
}

func (s *Server) deleteObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	var in struct {
		Objects []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&in); err != nil {
		s3Error(w, r, http.StatusBadRequest, "MalformedXML", err.Error())
		return
	}
	type deleted struct {
		Key string `xml:"Key"`
	}
	var out []deleted
	s.mu.Lock()
	for _, o := range in.Objects {
		delete(s.buckets[bucket], o.Key)
		out = append(out, deleted{o.Key})
	}
	s.mu.Unlock()
	writeXML(w, struct {
		XMLName xml.Name  `xml:"http://s3.amazonaws.com/doc/2006-03-01/ DeleteResult"`
		Deleted []deleted `xml:"Deleted"`
	}{Deleted: out})
}

// postObject handles a browser-style POST policy upload. Only the policy's
// content-length-range and $key eq/starts-with conditions are enforced;
// signatures and expiry are ignored.
func (s *Server) postObject(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := r.ParseMultipartForm(maxFormMemory); err != nil {
		s3Error(w, r, http.StatusBadRequest, "MalformedPOSTRequest", err.Error())
		return
	}
	key := r.FormValue("key")
	f, fh, err := r.FormFile("file")
	if err != nil || key == "" {
		s3Error(w, r, http.StatusBadRequest, "InvalidArgument", "key and file are required")
		return
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(f)
	if err != nil {
		s3Error(w, r, http.StatusBadRequest, "IncompleteBody", err.Error())
		return
	}
	key = strings.ReplaceAll(key, "${filename}", fh.Filename)
	if p := r.FormValue("policy"); p != "" {
		if code, msg := checkPolicy(p, key, int64(len(data))); code != "" {
			s3Error(w, r, http.StatusBadRequest, code, msg)
			return
		}
	}
	s.store(bucket, key, data, r.FormValue("Content-Type"))
	status := http.StatusNoContent
	if v, err := strconv.Atoi(r.FormValue("success_action_status")); err == nil && (v == 200 || v == 201) {
		status = v
	}
	w.Header().Set("ETag", etag(data))
	w.WriteHeader(status)
}

func checkPolicy(b64, key string, size int64) (code, msg string) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "InvalidPolicyDocument", "policy is not base64"
	}
	var pol struct {
		Conditions []json.RawMessage `json:"conditions"`
	}
	if err := json.Unmarshal(raw, &pol); err != nil {
		return "InvalidPolicyDocument", "policy is not JSON"
	}
	for _, c := range pol.Conditions {
		var arr []any
		if json.Unmarshal(c, &arr) != nil || len(arr) != 3 {
			continue // object-form conditions ({"bucket": ...}) are not enforced
		}
		op, _ := arr[0].(string)
		switch strings.ToLower(op) {
		case "content-length-range":
			lo, _ := arr[1].(float64)
			hi, _ := arr[2].(float64)
			if size > int64(hi) {
				return "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size"
			}
			if size < int64(lo) {
				return "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size"
			}
		case "eq", "starts-with":
			field, _ := arr[1].(string)
			want, _ := arr[2].(string)
			if field != "$key" {
				continue
			}
			if (op == "eq" && key != want) || (op == "starts-with" && !strings.HasPrefix(key, want)) {
				return "AccessDenied", "Invalid according to Policy: Policy Condition failed: " + op + " $key"
			}
		}
	}
	return "", ""
}

// chunkedReader decodes an aws-chunked body ("<hex>[;ext]\r\n<data>\r\n"...,
// terminated by a zero chunk and optional trailers).
type chunkedReader struct {
	r    *bufio.Reader
	left int64
	done bool
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	for c.left == 0 {
		if c.done {
			return 0, io.EOF
		}
		line, err := c.r.ReadString('\n')
		if err != nil {
			return 0, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue // CRLF after a chunk's data
		}
		sz, _, _ := strings.Cut(line, ";")
		n, err := strconv.ParseInt(sz, 16, 64)
		if err != nil {
			return 0, fmt.Errorf("aws-chunked: bad size %q", line)
		}
		if n == 0 {
			c.done = true
			_, _ = io.Copy(io.Discard, c.r) // trailers
			return 0, io.EOF
		}
		c.left = n
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if err == io.EOF && c.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}


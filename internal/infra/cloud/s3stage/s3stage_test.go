// SPDX-License-Identifier: Apache-2.0
package s3stage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	testBucket = "stage-bucket"
	testRegion = "us-east-1"
	testAKID   = "AKIDEXAMPLE"
	testSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
)

var testNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// fakeS3 is an in-memory S3API.
type fakeS3 struct {
	mu          sync.Mutex
	objs        map[string][]byte
	pageSize    int
	deleteSizes []int
	listCalls   int
}

func newFakeS3() *fakeS3 { return &fakeS3{objs: map[string][]byte{}, pageSize: 1000} }

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	if in.ContentLength == nil || *in.ContentLength != int64(len(b)) {
		return nil, fmt.Errorf("content length mismatch: %v vs %d", in.ContentLength, len(b))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objs[*in.Key] = b
	return &s3.PutObjectOutput{}, nil
}

func (f *fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objs[*in.Key]
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b)), ContentLength: aws.Int64(int64(len(b)))}, nil
}

func (f *fakeS3) HeadObject(_ context.Context, in *s3.HeadObjectInput, _ ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objs[*in.Key]
	if !ok {
		return nil, &types.NotFound{}
	}
	return &s3.HeadObjectOutput{ContentLength: aws.Int64(int64(len(b)))}, nil
}

func (f *fakeS3) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	var keys []string
	for k := range f.objs {
		if strings.HasPrefix(k, aws.ToString(in.Prefix)) && k > aws.ToString(in.ContinuationToken) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := &s3.ListObjectsV2Output{IsTruncated: aws.Bool(false)}
	if len(keys) > f.pageSize {
		keys = keys[:f.pageSize]
		out.IsTruncated = aws.Bool(true)
		out.NextContinuationToken = aws.String(keys[len(keys)-1])
	}
	for _, k := range keys {
		out.Contents = append(out.Contents, types.Object{Key: aws.String(k)})
	}
	return out, nil
}

func (f *fakeS3) DeleteObjects(_ context.Context, in *s3.DeleteObjectsInput, _ ...func(*s3.Options)) (*s3.DeleteObjectsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(in.Delete.Objects) > 1000 {
		return nil, errors.New("MalformedXML: more than 1000 keys")
	}
	f.deleteSizes = append(f.deleteSizes, len(in.Delete.Objects))
	for _, o := range in.Delete.Objects {
		delete(f.objs, *o.Key)
	}
	return &s3.DeleteObjectsOutput{}, nil
}

type fakePresigner struct {
	key     string
	expires time.Duration
}

func (p *fakePresigner) PresignGetObject(_ context.Context, in *s3.GetObjectInput, optFns ...func(*s3.PresignOptions)) (*v4.PresignedHTTPRequest, error) {
	var o s3.PresignOptions
	for _, fn := range optFns {
		fn(&o)
	}
	p.key, p.expires = *in.Key, o.Expires
	return &v4.PresignedHTTPRequest{
		URL:    fmt.Sprintf("https://fake.invalid/%s/%s?X-Amz-Expires=%d", *in.Bucket, *in.Key, int(o.Expires.Seconds())),
		Method: http.MethodGet,
	}, nil
}

func staticCreds(token string, expires *time.Time) aws.CredentialsProvider {
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		c := aws.Credentials{AccessKeyID: testAKID, SecretAccessKey: testSecret, SessionToken: token}
		if expires != nil {
			c.CanExpire, c.Expires = true, *expires
		}
		return c, nil
	})
}

func newStore(t *testing.T, f *fakeS3, p *fakePresigner, creds aws.CredentialsProvider, endpoint string) *Store {
	t.Helper()
	s, err := New(Options{
		Bucket: testBucket, Prefix: "pool/", Client: f, Presign: p, Creds: creds,
		Region: testRegion, Endpoint: endpoint, Now: func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUploadDownloadStat(t *testing.T) {
	ctx := context.Background()
	f := newFakeS3()
	s := newStore(t, f, &fakePresigner{}, staticCreds("", nil), "")
	if s.Kind() != "s3" {
		t.Fatalf("kind %q", s.Kind())
	}
	data := []byte("hello staging")
	if err := s.Upload(ctx, "c1/j1/src.tar.zst", bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.objs["pool/c1/j1/src.tar.zst"]; !ok {
		t.Fatalf("key not under prefix: %v", f.objs)
	}
	size, found, err := s.Stat(ctx, "c1/j1/src.tar.zst")
	if err != nil || !found || size != int64(len(data)) {
		t.Fatalf("stat = %d %v %v", size, found, err)
	}
	var buf bytes.Buffer
	n, err := s.Download(ctx, "c1/j1/src.tar.zst", &buf, int64(len(data)))
	if err != nil || n != int64(len(data)) || buf.String() != string(data) {
		t.Fatalf("download = %d %v %q", n, err, buf.String())
	}

	_, found, err = s.Stat(ctx, "missing")
	if err != nil || found {
		t.Fatalf("stat missing = %v %v", found, err)
	}
	if _, err := s.Download(ctx, "missing", io.Discard, 10); !errors.Is(err, domain.ErrStagingNotFound) {
		t.Fatalf("download missing err = %v", err)
	}
	if _, err := s.Download(ctx, "c1/j1/src.tar.zst", io.Discard, 0); err == nil {
		t.Fatal("maxBytes 0 accepted")
	}
}

// lyingS3 reports no content length so the copy cap is what stops the read.
type lyingS3 struct{ *fakeS3 }

func (l lyingS3) GetObject(ctx context.Context, in *s3.GetObjectInput, o ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	out, err := l.fakeS3.GetObject(ctx, in, o...)
	if err == nil {
		out.ContentLength = nil
	}
	return out, err
}

func TestDownloadByteCap(t *testing.T) {
	ctx := context.Background()
	f := newFakeS3()
	f.objs["pool/big"] = bytes.Repeat([]byte("x"), 100)
	f.objs["pool/exact"] = bytes.Repeat([]byte("y"), 10)

	s := newStore(t, f, &fakePresigner{}, staticCreds("", nil), "")
	var buf bytes.Buffer
	if _, err := s.Download(ctx, "big", &buf, 10); !errors.Is(err, domain.ErrStagingTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("wrote %d bytes despite declared size", buf.Len())
	}

	s2, _ := New(Options{Bucket: testBucket, Prefix: "pool", Client: lyingS3{f}, Presign: &fakePresigner{},
		Creds: staticCreds("", nil), Region: testRegion})
	buf.Reset()
	if _, err := s2.Download(ctx, "big", &buf, 10); !errors.Is(err, domain.ErrStagingTooLarge) {
		t.Fatalf("undeclared size err = %v", err)
	}
	if buf.Len() > 10 {
		t.Fatalf("wrote %d bytes past cap 10", buf.Len())
	}
	buf.Reset()
	if n, err := s2.Download(ctx, "exact", &buf, 10); err != nil || n != 10 {
		t.Fatalf("exact = %d %v", n, err)
	}
}

func TestDeletePrefixPaging(t *testing.T) {
	ctx := context.Background()
	f := newFakeS3()
	for i := range 2500 {
		f.objs[fmt.Sprintf("pool/c1/j1/obj-%05d", i)] = []byte{1}
	}
	keep := []string{"pool/c1/j2/a", "pool/c1/j10/a", "other/c1/j1/a"}
	for _, k := range keep {
		f.objs[k] = []byte{1}
	}
	s := newStore(t, f, &fakePresigner{}, staticCreds("", nil), "")
	if err := s.DeletePrefix(ctx, "c1/j1/"); err != nil {
		t.Fatal(err)
	}
	if len(f.objs) != len(keep) {
		t.Fatalf("left %d objects, want %d", len(f.objs), len(keep))
	}
	for _, k := range keep {
		if _, ok := f.objs[k]; !ok {
			t.Fatalf("deleted %q", k)
		}
	}
	if f.listCalls < 3 {
		t.Fatalf("list calls = %d, want paging", f.listCalls)
	}
	total := 0
	for _, n := range f.deleteSizes {
		if n > 1000 {
			t.Fatalf("batch of %d", n)
		}
		total += n
	}
	if total != 2500 {
		t.Fatalf("deleted %d", total)
	}
}

func TestSignGet(t *testing.T) {
	ctx := context.Background()
	p := &fakePresigner{}
	s := newStore(t, newFakeS3(), p, staticCreds("", nil), "")
	u, err := s.SignGet(ctx, "c1/j1/manifest.json", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if p.key != "pool/c1/j1/manifest.json" || p.expires != 15*time.Minute || !strings.Contains(u, "X-Amz-Expires=900") {
		t.Fatalf("presign key=%q expires=%s url=%q", p.key, p.expires, u)
	}
}

func TestCredentialsTTLRefusal(t *testing.T) {
	ctx := context.Background()
	exp := testNow.Add(10 * time.Minute)
	s := newStore(t, newFakeS3(), &fakePresigner{}, staticCreds("tok", &exp), "")
	if _, err := s.SignGet(ctx, "k", 11*time.Minute); !errors.Is(err, domain.ErrStagingCredentialsTTL) {
		t.Fatalf("SignGet err = %v", err)
	}
	if _, err := s.SignUpload(ctx, "k", 11*time.Minute, 10); !errors.Is(err, domain.ErrStagingCredentialsTTL) {
		t.Fatalf("SignUpload err = %v", err)
	}
	if _, err := s.SignGet(ctx, "k", 9*time.Minute); err != nil {
		t.Fatalf("SignGet within ttl: %v", err)
	}
	if _, err := s.SignUpload(ctx, "k", 9*time.Minute, 10); err != nil {
		t.Fatalf("SignUpload within ttl: %v", err)
	}
}

// TestSigningKeyKnownAnswer checks the key derivation against the example in
// the AWS Signature Version 4 documentation.
func TestSigningKeyKnownAnswer(t *testing.T) {
	got := hex.EncodeToString(signingKey(testSecret, "20120215", "us-east-1", "iam"))
	const want = "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	if got != want {
		t.Fatalf("signing key = %s, want %s", got, want)
	}
}

type policyDoc struct {
	Expiration string            `json:"expiration"`
	Conditions []json.RawMessage `json:"conditions"`
}

// parsePolicy returns the exact-match conditions and the content-length-range.
func parsePolicy(t testing.TB, b64 string) (policyDoc, map[string]string, [2]int64) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	var doc policyDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	exact := map[string]string{}
	var rng [2]int64
	for _, c := range doc.Conditions {
		var m map[string]string
		if json.Unmarshal(c, &m) == nil {
			for k, v := range m {
				exact[k] = v
			}
			continue
		}
		var arr []any
		if err := json.Unmarshal(c, &arr); err != nil {
			t.Fatalf("condition %s: %v", c, err)
		}
		if len(arr) == 3 && arr[0] == "content-length-range" {
			rng = [2]int64{int64(arr[1].(float64)), int64(arr[2].(float64))}
		}
	}
	return doc, exact, rng
}

func TestSignUploadPolicy(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, newFakeS3(), &fakePresigner{}, staticCreds("session-tok", nil), "")
	if _, err := s.SignUpload(ctx, "k", time.Hour, 0); err == nil {
		t.Fatal("maxBytes 0 accepted")
	}
	up, err := s.SignUpload(ctx, "c1/j1/out.tar.zst", 30*time.Minute, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if up.Method != domain.SignedUploadPOST || !up.SizeEnforced {
		t.Fatalf("method=%q enforced=%v", up.Method, up.SizeEnforced)
	}
	if up.URL != "https://stage-bucket.s3.us-east-1.amazonaws.com/" {
		t.Fatalf("url %q", up.URL)
	}
	wantCred := testAKID + "/20260102/us-east-1/s3/aws4_request"
	fl := up.Fields
	if fl["key"] != "pool/c1/j1/out.tar.zst" || fl["x-amz-algorithm"] != "AWS4-HMAC-SHA256" ||
		fl["x-amz-credential"] != wantCred || fl["x-amz-date"] != "20260102T030405Z" ||
		fl["x-amz-security-token"] != "session-tok" {
		t.Fatalf("fields %v", fl)
	}
	doc, exact, rng := parsePolicy(t, fl["policy"])
	if doc.Expiration != "2026-01-02T03:34:05.000Z" {
		t.Fatalf("expiration %q", doc.Expiration)
	}
	for k, v := range map[string]string{
		"bucket": testBucket, "key": fl["key"], "x-amz-algorithm": "AWS4-HMAC-SHA256",
		"x-amz-credential": wantCred, "x-amz-date": "20260102T030405Z", "x-amz-security-token": "session-tok",
	} {
		if exact[k] != v {
			t.Fatalf("condition %s = %q, want %q", k, exact[k], v)
		}
	}
	if rng != [2]int64{0, 4096} {
		t.Fatalf("content-length-range %v", rng)
	}
	// Recompute the signature independently.
	k := testSigningKey("20260102")
	if want := hex.EncodeToString(hmacSHA(k, fl["policy"])); fl["x-amz-signature"] != want {
		t.Fatalf("signature %s, want %s", fl["x-amz-signature"], want)
	}

	// No session token: no token field or condition.
	s2 := newStore(t, newFakeS3(), &fakePresigner{}, staticCreds("", nil), "")
	up2, err := s2.SignUpload(ctx, "k", time.Minute, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := up2.Fields["x-amz-security-token"]; ok {
		t.Fatal("token field without a session token")
	}
	if _, exact2, _ := parsePolicy(t, up2.Fields["policy"]); exact2["x-amz-security-token"] != "" {
		t.Fatal("token condition without a session token")
	}
}

// fakePostEndpoint checks a POST policy upload the way the store does:
// signature, expiry, exact conditions and content-length-range.
func fakePostEndpoint(t *testing.T, stored map[string][]byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(code int, msg string) { http.Error(w, msg, code) }
		if r.Method != http.MethodPost {
			fail(http.StatusMethodNotAllowed, "method")
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		policy := r.FormValue("policy")
		date := r.FormValue("x-amz-date")
		k := testSigningKey(date[:8])
		if hex.EncodeToString(hmacSHA(k, policy)) != r.FormValue("x-amz-signature") {
			fail(http.StatusForbidden, "SignatureDoesNotMatch")
			return
		}
		doc, exact, rng := parsePolicy(t, policy)
		exp, err := time.Parse("2006-01-02T15:04:05.000Z", doc.Expiration)
		if err != nil || testNow.After(exp) {
			fail(http.StatusForbidden, "expired")
			return
		}
		if bucket := strings.Trim(r.URL.Path, "/"); exact["bucket"] != bucket {
			fail(http.StatusForbidden, "bucket")
			return
		}
		for name, want := range exact {
			if name != "bucket" && r.FormValue(name) != want {
				fail(http.StatusForbidden, "condition "+name)
				return
			}
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			fail(http.StatusBadRequest, "file")
			return
		}
		body, _ := io.ReadAll(file)
		if n := int64(len(body)); n < rng[0] || n > rng[1] {
			fail(http.StatusBadRequest, "EntityTooLarge")
			return
		}
		stored[r.FormValue("key")] = body
		w.WriteHeader(http.StatusNoContent)
	})
}

func postForm(t *testing.T, up domain.SignedUpload, body []byte) int {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range up.Fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	fw, err := mw.CreateFormFile("file", "out.tar.zst")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(body)
	_ = mw.Close()
	resp, err := http.Post(up.URL, mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestSignUploadEnforcedByEndpoint(t *testing.T) {
	stored := map[string][]byte{}
	srv := httptest.NewServer(fakePostEndpoint(t, stored))
	defer srv.Close()

	s := newStore(t, newFakeS3(), &fakePresigner{}, staticCreds("tok", nil), srv.URL+"/")
	up, err := s.SignUpload(context.Background(), "c1/j1/out.tar.zst", time.Hour, 16)
	if err != nil {
		t.Fatal(err)
	}
	if up.URL != srv.URL+"/"+testBucket+"/" {
		t.Fatalf("url %q", up.URL)
	}
	if code := postForm(t, up, bytes.Repeat([]byte("a"), 17)); code != http.StatusBadRequest {
		t.Fatalf("oversized body status %d", code)
	}
	if len(stored) != 0 {
		t.Fatal("oversized body stored")
	}
	if code := postForm(t, up, bytes.Repeat([]byte("a"), 16)); code != http.StatusNoContent {
		t.Fatalf("body at limit status %d", code)
	}
	if len(stored["pool/c1/j1/out.tar.zst"]) != 16 {
		t.Fatalf("stored %v", stored)
	}
	tampered := up
	tampered.Fields = map[string]string{}
	for k, v := range up.Fields {
		tampered.Fields[k] = v
	}
	tampered.Fields["key"] = "pool/elsewhere"
	if code := postForm(t, tampered, []byte("a")); code != http.StatusForbidden {
		t.Fatalf("tampered key status %d", code)
	}
}

// hmacSHA and testSigningKey are independent of the production signing code.
func hmacSHA(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func testSigningKey(date string) []byte {
	k := hmacSHA([]byte("AWS4"+testSecret), date)
	k = hmacSHA(k, testRegion)
	k = hmacSHA(k, "s3")
	return hmacSHA(k, "aws4_request")
}

// rangeS3 honours Range, as S3 does; fakeS3 ignores it and sends the whole object.
type rangeS3 struct{ *fakeS3 }

func (r rangeS3) GetObject(ctx context.Context, in *s3.GetObjectInput, o ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	out, err := r.fakeS3.GetObject(ctx, in, o...)
	if err != nil || in.Range == nil {
		return out, err
	}
	var from, to int
	if _, err := fmt.Sscanf(*in.Range, "bytes=%d-%d", &from, &to); err != nil {
		return nil, err
	}
	b, _ := io.ReadAll(out.Body)
	to = min(to, len(b)-1)
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b[from : to+1])), ContentRange: aws.String(fmt.Sprintf("bytes %d-%d/%d", from, to, len(b)))}, nil
}

func TestDownloadRange(t *testing.T) {
	f := newFakeS3()
	s := newStore(t, f, &fakePresigner{}, staticCreds("", nil), "")
	if err := s.Upload(t.Context(), "k", strings.NewReader("0123456789"), 10); err != nil {
		t.Fatal(err)
	}
	for name, client := range map[string]S3API{"range": rangeS3{f}, "whole": f} {
		s.o.Client = client
		for _, c := range []struct {
			off, n int64
			want   string
		}{{0, 4, "0123"}, {3, 4, "3456"}, {8, 10, "89"}} {
			var b bytes.Buffer
			if n, err := s.DownloadRange(t.Context(), "k", &b, c.off, c.n); err != nil || b.String() != c.want || n != int64(len(c.want)) {
				t.Errorf("%s: %d+%d = %q (%d), %v; want %q", name, c.off, c.n, b.String(), n, err, c.want)
			}
		}
		if _, err := s.DownloadRange(t.Context(), "nope", io.Discard, 0, 1); !errors.Is(err, domain.ErrStagingNotFound) {
			t.Errorf("%s: a missing object: %v", name, err)
		}
		if _, err := s.DownloadRange(t.Context(), "k", io.Discard, 0, 0); err == nil {
			t.Errorf("%s: an empty range was accepted", name)
		}
	}
}

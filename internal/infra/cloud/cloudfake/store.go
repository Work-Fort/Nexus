// SPDX-License-Identifier: Apache-2.0
package cloudfake

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// StoreKind is the Kind of the fake staging store.
const StoreKind = "fake"

// Store operation names, for FailNext.
const (
	OpUpload       = "upload"
	OpDownload     = "download"
	OpStat         = "stat"
	OpDeletePrefix = "delete_prefix"
	OpSignGet      = "sign_get"
	OpSignUpload   = "sign_upload"
)

type signature struct {
	key      string
	upload   bool
	maxBytes int64
	expires  time.Time
	enforced bool
}

// Store is an in-memory domain.StagingStore. Its signed URLs are opaque
// https URLs under the reserved .invalid domain, honoured only by GetSigned and
// PostSigned, which play the task's side; they pass the stager's manifest checks
// but resolve nowhere. It is safe for concurrent use.
type Store struct {
	mu           sync.Mutex
	clock        Clock
	credsExpire  time.Time
	sizeEnforced bool
	objects      map[string][]byte
	sigs         map[string]signature
	seq          int
	fail         map[string][]error
}

var (
	_ domain.StagingStore = (*Store)(nil)
	_ domain.RangeReader  = (*Store)(nil)
)

// StoreOption configures a fake Store.
type StoreOption func(*Store)

// WithStoreClock sets the clock; the default is time.Now.
func WithStoreClock(c Clock) StoreOption { return func(s *Store) { s.clock = c } }

// WithCredentialsExpiry makes the store's credentials expire at t: signing
// fails with domain.ErrStagingCredentialsTTL when now+ttl is after t.
func WithCredentialsExpiry(t time.Time) StoreOption { return func(s *Store) { s.credsExpire = t } }

// WithoutSizeEnforcement makes SignUpload return a PUT with SizeEnforced
// false, as a store with no form policy does. PostSigned then accepts any size.
func WithoutSizeEnforcement() StoreOption { return func(s *Store) { s.sizeEnforced = false } }

// NewStore returns an empty fake staging store that signs size-limited POST
// form uploads by default.
func NewStore(opts ...StoreOption) *Store {
	s := &Store{
		clock:        time.Now,
		sizeEnforced: true,
		objects:      map[string][]byte{},
		sigs:         map[string]signature{},
		fail:         map[string][]error{},
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Kind implements domain.StagingStore.
func (*Store) Kind() string { return StoreKind }

// FailNext makes the next call of op (OpUpload, OpDownload, ...) return err.
func (s *Store) FailNext(op string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail[op] = append(s.fail[op], err)
}

func (s *Store) injected(op string) error {
	q := s.fail[op]
	if len(q) == 0 {
		return nil
	}
	s.fail[op] = q[1:]
	return q[0]
}

func validKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") {
		return fmt.Errorf("invalid staging key %q: %w", key, domain.ErrValidation)
	}
	return nil
}

// Upload implements domain.StagingStore. A negative size skips the length check.
func (s *Store) Upload(_ context.Context, key string, r io.Reader, size int64) error {
	if err := validKey(key); err != nil {
		return err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("read upload %q: %w", key, err)
	}
	if size >= 0 && int64(len(data)) != size {
		return fmt.Errorf("upload %q: got %d bytes, declared %d", key, len(data), size)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.injected(OpUpload); err != nil {
		return err
	}
	s.objects[key] = data
	return nil
}

// Download implements domain.StagingStore.
func (s *Store) Download(_ context.Context, key string, w io.Writer, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		return 0, fmt.Errorf("download needs a positive size limit: %w", domain.ErrValidation)
	}
	s.mu.Lock()
	if err := s.injected(OpDownload); err != nil {
		s.mu.Unlock()
		return 0, err
	}
	data, ok := s.objects[key]
	s.mu.Unlock()
	if !ok {
		return 0, fmt.Errorf("%q: %w", key, domain.ErrStagingNotFound)
	}
	if int64(len(data)) > maxBytes {
		return 0, fmt.Errorf("%q is %d bytes, limit %d: %w", key, len(data), maxBytes, domain.ErrStagingTooLarge)
	}
	n, err := io.Copy(w, bytes.NewReader(data))
	return n, err
}

// DownloadRange implements domain.RangeReader. It fails with the errors of OpDownload.
func (s *Store) DownloadRange(_ context.Context, key string, w io.Writer, offset, length int64) (int64, error) {
	if offset < 0 || length <= 0 {
		return 0, fmt.Errorf("bad range %d+%d: %w", offset, length, domain.ErrValidation)
	}
	s.mu.Lock()
	err := s.injected(OpDownload)
	data, ok := s.objects[key]
	s.mu.Unlock()
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("%q: %w", key, domain.ErrStagingNotFound)
	}
	size := int64(len(data))
	from := min(offset, size)
	n, err := w.Write(data[from:min(from+length, size)])
	return int64(n), err
}

// Stat implements domain.StagingStore.
func (s *Store) Stat(_ context.Context, key string) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.injected(OpStat); err != nil {
		return 0, false, err
	}
	data, ok := s.objects[key]
	return int64(len(data)), ok, nil
}

// DeletePrefix implements domain.StagingStore. An empty prefix is refused so
// a bug cannot empty the whole store.
func (s *Store) DeletePrefix(_ context.Context, prefix string) error {
	if prefix == "" {
		return fmt.Errorf("refusing to delete an empty prefix: %w", domain.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.injected(OpDeletePrefix); err != nil {
		return err
	}
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) {
			delete(s.objects, k)
		}
	}
	return nil
}

func (s *Store) checkTTL(ttl time.Duration) (time.Time, error) {
	if ttl <= 0 {
		return time.Time{}, fmt.Errorf("signature lifetime must be positive: %w", domain.ErrValidation)
	}
	expires := s.clock().Add(ttl)
	if !s.credsExpire.IsZero() && expires.After(s.credsExpire) {
		return time.Time{}, fmt.Errorf("credentials expire at %s, before %s: %w",
			s.credsExpire.UTC().Format(time.RFC3339), expires.UTC().Format(time.RFC3339), domain.ErrStagingCredentialsTTL)
	}
	return expires, nil
}

func (s *Store) newURL(kind, key string) string {
	s.seq++
	return "https://fake-staging.invalid/" + kind + "/" + url.PathEscape(key) + "?sig=" + strconv.Itoa(s.seq)
}

// SignGet implements domain.StagingStore.
func (s *Store) SignGet(_ context.Context, key string, ttl time.Duration) (string, error) {
	if err := validKey(key); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.injected(OpSignGet); err != nil {
		return "", err
	}
	expires, err := s.checkTTL(ttl)
	if err != nil {
		return "", err
	}
	u := s.newURL("get", key)
	s.sigs[u] = signature{key: key, expires: expires}
	return u, nil
}

// SignUpload implements domain.StagingStore.
func (s *Store) SignUpload(_ context.Context, key string, ttl time.Duration, maxBytes int64) (domain.SignedUpload, error) {
	if err := validKey(key); err != nil {
		return domain.SignedUpload{}, err
	}
	if maxBytes <= 0 {
		return domain.SignedUpload{}, fmt.Errorf("signed upload needs a positive size limit: %w", domain.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.injected(OpSignUpload); err != nil {
		return domain.SignedUpload{}, err
	}
	expires, err := s.checkTTL(ttl)
	if err != nil {
		return domain.SignedUpload{}, err
	}
	u := s.newURL("put", key)
	s.sigs[u] = signature{key: key, upload: true, maxBytes: maxBytes, expires: expires, enforced: s.sizeEnforced}
	if !s.sizeEnforced {
		return domain.SignedUpload{Method: domain.SignedUploadPUT, URL: u}, nil
	}
	return domain.SignedUpload{
		Method: domain.SignedUploadPOST,
		URL:    u,
		Fields: map[string]string{
			"key":                  key,
			"content-length-range": "1," + strconv.FormatInt(maxBytes, 10),
		},
		SizeEnforced: true,
	}, nil
}

func (s *Store) signature(u string, upload bool) (signature, error) {
	sig, ok := s.sigs[u]
	if !ok || sig.upload != upload {
		return signature{}, fmt.Errorf("unknown signed url %q", u)
	}
	if !s.clock().Before(sig.expires) {
		return signature{}, fmt.Errorf("signed url for %q expired", sig.key)
	}
	return sig, nil
}

// GetSigned reads an object through a URL from SignGet, as a task does.
func (s *Store) GetSigned(u string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig, err := s.signature(u, false)
	if err != nil {
		return nil, err
	}
	data, ok := s.objects[sig.key]
	if !ok {
		return nil, fmt.Errorf("%q: %w", sig.key, domain.ErrStagingNotFound)
	}
	return append([]byte(nil), data...), nil
}

// PostSigned writes data through a SignedUpload, as a task does. When the
// upload is size-enforced, a body of 0 bytes or above the signed limit is
// refused with domain.ErrStagingTooLarge (or ErrValidation for empty).
func (s *Store) PostSigned(up domain.SignedUpload, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sig, err := s.signature(up.URL, true)
	if err != nil {
		return err
	}
	if sig.enforced {
		if len(data) == 0 {
			return fmt.Errorf("empty body for %q: %w", sig.key, domain.ErrValidation)
		}
		if int64(len(data)) > sig.maxBytes {
			return fmt.Errorf("%d bytes for %q, limit %d: %w", len(data), sig.key, sig.maxBytes, domain.ErrStagingTooLarge)
		}
	}
	s.objects[sig.key] = append([]byte(nil), data...)
	return nil
}

// Put stores an object directly, for test setup.
func (s *Store) Put(key string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[key] = append([]byte(nil), data...)
}

// Get returns an object directly, for test assertions.
func (s *Store) Get(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.objects[key]
	return append([]byte(nil), data...), ok
}

// Keys returns every stored key, sorted.
func (s *Store) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]string, 0, len(s.objects))
	for k := range s.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// SPDX-License-Identifier: Apache-2.0
package s3stage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Kind is the driver name.
const Kind = "s3"

// maxDeleteBatch is the S3 DeleteObjects limit per request.
const maxDeleteBatch = 1000

const (
	sigAlgorithm = "AWS4-HMAC-SHA256"
	sigService   = "s3"
	amzDateFmt   = "20060102T150405Z"
	dateFmt      = "20060102"
)

// S3API is the subset of the S3 client the store uses.
type S3API interface {
	PutObject(ctx context.Context, in *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	HeadObject(ctx context.Context, in *s3.HeadObjectInput, optFns ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	DeleteObjects(ctx context.Context, in *s3.DeleteObjectsInput, optFns ...func(*s3.Options)) (*s3.DeleteObjectsOutput, error)
}

// Presigner signs GET requests; *s3.PresignClient satisfies it.
type Presigner interface {
	PresignGetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.PresignOptions)) (*v4.PresignedHTTPRequest, error)
}

// Options configures a Store.
type Options struct {
	Bucket  string
	Prefix  string // joined in front of every key
	Client  S3API
	Presign Presigner
	Creds   aws.CredentialsProvider
	Region  string
	// Endpoint, when set, is a path-style base URL for POST uploads
	// (the URL becomes Endpoint + "/" + Bucket + "/").
	Endpoint string
	Now      func() time.Time
}

// Store is an S3-backed domain.StagingStore.
type Store struct {
	o Options
}

var (
	_ domain.StagingStore = (*Store)(nil)
	_ domain.RangeReader  = (*Store)(nil)
)

// New returns a Store. Bucket, Client, Presign, Creds and Region are required.
func New(o Options) (*Store, error) {
	switch {
	case o.Bucket == "":
		return nil, errors.New("s3stage: bucket is required")
	case o.Client == nil:
		return nil, errors.New("s3stage: client is required")
	case o.Presign == nil:
		return nil, errors.New("s3stage: presigner is required")
	case o.Creds == nil:
		return nil, errors.New("s3stage: credentials provider is required")
	case o.Region == "":
		return nil, errors.New("s3stage: region is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Endpoint = strings.TrimRight(o.Endpoint, "/")
	return &Store{o: o}, nil
}

// Kind implements domain.StagingStore.
func (s *Store) Kind() string { return Kind }

func (s *Store) key(k string) string {
	p := strings.Trim(s.o.Prefix, "/")
	k = strings.TrimPrefix(k, "/")
	if p == "" {
		return k
	}
	return p + "/" + k
}

// Upload implements domain.StagingStore.
func (s *Store) Upload(ctx context.Context, key string, r io.Reader, size int64) error {
	if size < 0 {
		return fmt.Errorf("s3stage: negative size %d", size)
	}
	_, err := s.o.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(s.o.Bucket),
		Key:           aws.String(s.key(key)),
		Body:          r,
		ContentLength: aws.Int64(size),
	})
	if err != nil {
		return fmt.Errorf("s3stage: put %q: %w", key, err)
	}
	return nil
}

// Download implements domain.StagingStore.
func (s *Store) Download(ctx context.Context, key string, w io.Writer, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		return 0, fmt.Errorf("s3stage: maxBytes must be positive, got %d", maxBytes)
	}
	out, err := s.o.Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.o.Bucket),
		Key:    aws.String(s.key(key)),
	})
	if err != nil {
		if isNotFound(err) {
			return 0, fmt.Errorf("s3stage: get %q: %w", key, domain.ErrStagingNotFound)
		}
		return 0, fmt.Errorf("s3stage: get %q: %w", key, err)
	}
	defer func() { _ = out.Body.Close() }()
	if out.ContentLength != nil && *out.ContentLength > maxBytes {
		return 0, fmt.Errorf("s3stage: get %q: %d bytes > %d: %w", key, *out.ContentLength, maxBytes, domain.ErrStagingTooLarge)
	}
	// Copy at most maxBytes; then probe for one more byte so nothing past
	// the limit reaches w.
	n, err := io.Copy(w, io.LimitReader(out.Body, maxBytes))
	if err != nil {
		return n, fmt.Errorf("s3stage: get %q: %w", key, err)
	}
	if n == maxBytes {
		var probe [1]byte
		m, perr := io.ReadFull(out.Body, probe[:])
		if m > 0 {
			return n, fmt.Errorf("s3stage: get %q: more than %d bytes: %w", key, maxBytes, domain.ErrStagingTooLarge)
		}
		if perr != nil && !errors.Is(perr, io.EOF) && !errors.Is(perr, io.ErrUnexpectedEOF) {
			return n, fmt.Errorf("s3stage: get %q: %w", key, perr)
		}
	}
	return n, nil
}

// DownloadRange implements domain.RangeReader.
func (s *Store) DownloadRange(ctx context.Context, key string, w io.Writer, offset, length int64) (int64, error) {
	if offset < 0 || length <= 0 {
		return 0, fmt.Errorf("s3stage: bad range %d+%d", offset, length)
	}
	out, err := s.o.Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.o.Bucket),
		Key:    aws.String(s.key(key)),
		Range:  aws.String(fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)),
	})
	if err != nil {
		if isNotFound(err) {
			return 0, fmt.Errorf("s3stage: get %q: %w", key, domain.ErrStagingNotFound)
		}
		return 0, fmt.Errorf("s3stage: get %q: %w", key, err)
	}
	defer func() { _ = out.Body.Close() }()
	body := io.Reader(out.Body)
	// A store that ignores Range answers with the whole object and no Content-Range.
	if aws.ToString(out.ContentRange) == "" && offset > 0 {
		if _, err := io.CopyN(io.Discard, body, offset); err != nil {
			return 0, fmt.Errorf("s3stage: get %q: %w", key, err)
		}
	}
	n, err := io.Copy(w, io.LimitReader(body, length))
	if err != nil {
		return n, fmt.Errorf("s3stage: get %q: %w", key, err)
	}
	return n, nil
}

// Stat implements domain.StagingStore.
func (s *Store) Stat(ctx context.Context, key string) (int64, bool, error) {
	out, err := s.o.Client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.o.Bucket),
		Key:    aws.String(s.key(key)),
	})
	if err != nil {
		if isNotFound(err) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("s3stage: head %q: %w", key, err)
	}
	return aws.ToInt64(out.ContentLength), true, nil
}

// DeletePrefix implements domain.StagingStore.
func (s *Store) DeletePrefix(ctx context.Context, prefix string) error {
	full := s.key(prefix)
	if full == "" {
		return errors.New("s3stage: refusing to delete an empty prefix")
	}
	var token *string
	for {
		page, err := s.o.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(s.o.Bucket),
			Prefix:            aws.String(full),
			ContinuationToken: token,
		})
		if err != nil {
			return fmt.Errorf("s3stage: list %q: %w", prefix, err)
		}
		ids := make([]types.ObjectIdentifier, 0, len(page.Contents))
		for _, obj := range page.Contents {
			if obj.Key == nil || !strings.HasPrefix(*obj.Key, full) {
				continue
			}
			ids = append(ids, types.ObjectIdentifier{Key: obj.Key})
		}
		for len(ids) > 0 {
			n := min(len(ids), maxDeleteBatch)
			if err := s.deleteBatch(ctx, ids[:n]); err != nil {
				return err
			}
			ids = ids[n:]
		}
		if !aws.ToBool(page.IsTruncated) || page.NextContinuationToken == nil {
			return nil
		}
		token = page.NextContinuationToken
	}
}

func (s *Store) deleteBatch(ctx context.Context, ids []types.ObjectIdentifier) error {
	out, err := s.o.Client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(s.o.Bucket),
		Delete: &types.Delete{Objects: ids, Quiet: aws.Bool(true)},
	})
	if err != nil {
		return fmt.Errorf("s3stage: delete objects: %w", err)
	}
	if len(out.Errors) > 0 {
		e := out.Errors[0]
		return fmt.Errorf("s3stage: delete objects: %d failed, first %q: %s %s",
			len(out.Errors), aws.ToString(e.Key), aws.ToString(e.Code), aws.ToString(e.Message))
	}
	return nil
}

// credsFor retrieves credentials and checks they outlive ttl.
func (s *Store) credsFor(ctx context.Context, ttl time.Duration) (aws.Credentials, time.Time, error) {
	now := s.o.Now().UTC()
	if ttl <= 0 {
		return aws.Credentials{}, now, fmt.Errorf("s3stage: ttl must be positive, got %s", ttl)
	}
	c, err := s.o.Creds.Retrieve(ctx)
	if err != nil {
		return aws.Credentials{}, now, fmt.Errorf("s3stage: retrieve credentials: %w", err)
	}
	if c.CanExpire && c.Expires.Before(now.Add(ttl)) {
		return aws.Credentials{}, now, fmt.Errorf("s3stage: credentials expire at %s, need %s: %w",
			c.Expires.UTC().Format(time.RFC3339), now.Add(ttl).Format(time.RFC3339), domain.ErrStagingCredentialsTTL)
	}
	return c, now, nil
}

// SignGet implements domain.StagingStore.
func (s *Store) SignGet(ctx context.Context, key string, ttl time.Duration) (string, error) {
	if _, _, err := s.credsFor(ctx, ttl); err != nil {
		return "", err
	}
	req, err := s.o.Presign.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.o.Bucket),
		Key:    aws.String(s.key(key)),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", fmt.Errorf("s3stage: presign get %q: %w", key, err)
	}
	return req.URL, nil
}

// SignUpload implements domain.StagingStore with a SigV4 POST form policy.
func (s *Store) SignUpload(ctx context.Context, key string, ttl time.Duration, maxBytes int64) (domain.SignedUpload, error) {
	if maxBytes <= 0 {
		return domain.SignedUpload{}, fmt.Errorf("s3stage: maxBytes must be positive, got %d", maxBytes)
	}
	c, now, err := s.credsFor(ctx, ttl)
	if err != nil {
		return domain.SignedUpload{}, err
	}
	fullKey := s.key(key)
	date := now.Format(dateFmt)
	amzDate := now.Format(amzDateFmt)
	credential := strings.Join([]string{c.AccessKeyID, date, s.o.Region, sigService, "aws4_request"}, "/")

	conds := []any{
		map[string]string{"bucket": s.o.Bucket},
		map[string]string{"key": fullKey},
		[]any{"content-length-range", 0, maxBytes}, // the stager uploads empty files too,
		map[string]string{"x-amz-algorithm": sigAlgorithm},
		map[string]string{"x-amz-credential": credential},
		map[string]string{"x-amz-date": amzDate},
	}
	if c.SessionToken != "" {
		conds = append(conds, map[string]string{"x-amz-security-token": c.SessionToken})
	}
	doc, err := json.Marshal(struct {
		Expiration string `json:"expiration"`
		Conditions []any  `json:"conditions"`
	}{
		Expiration: now.Add(ttl).Format("2006-01-02T15:04:05.000Z"),
		Conditions: conds,
	})
	if err != nil {
		return domain.SignedUpload{}, fmt.Errorf("s3stage: encode policy: %w", err)
	}
	policy := base64.StdEncoding.EncodeToString(doc)
	sig := hex.EncodeToString(hmacSHA256(signingKey(c.SecretAccessKey, date, s.o.Region, sigService), []byte(policy)))

	fields := map[string]string{
		"key":              fullKey,
		"policy":           policy,
		"x-amz-algorithm":  sigAlgorithm,
		"x-amz-credential": credential,
		"x-amz-date":       amzDate,
		"x-amz-signature":  sig,
	}
	if c.SessionToken != "" {
		fields["x-amz-security-token"] = c.SessionToken
	}
	return domain.SignedUpload{
		Method:       domain.SignedUploadPOST,
		URL:          s.postURL(),
		Fields:       fields,
		SizeEnforced: true,
	}, nil
}

func (s *Store) postURL() string {
	if s.o.Endpoint != "" {
		return s.o.Endpoint + "/" + s.o.Bucket + "/"
	}
	return "https://" + s.o.Bucket + ".s3." + s.o.Region + ".amazonaws.com/"
}

// signingKey derives the SigV4 signing key.
func signingKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	k = hmacSHA256(k, []byte(region))
	k = hmacSHA256(k, []byte(service))
	return hmacSHA256(k, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func isNotFound(err error) bool {
	var nsk *types.NoSuchKey
	var nf *types.NotFound
	if errors.As(err, &nsk) || errors.As(err, &nf) {
		return true
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "NoSuchKey", "NotFound":
			return true
		}
	}
	var re *awshttp.ResponseError
	if errors.As(err, &re) && re.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	return false
}

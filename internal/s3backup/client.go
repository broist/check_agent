// Package s3backup reads the AcuSoft off-site backup buckets (S3) for the
// dashboard: bucket size, the backup series in them and the time of the
// latest complete backup. It only lists buckets and objects and reads the
// small manifest.json of the newest backup (to learn which machine made it);
// it never reads the encrypted backup parts.
package s3backup

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/broist/check_agent/internal/awsapi"
)

const (
	maxListBody     = 16 << 20
	maxManifestBody = 1 << 20
	// SHA-256 of an empty body; S3 requires it in X-Amz-Content-Sha256.
	emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// Client is a minimal, read-only S3 REST client (ListBuckets, ListObjectsV2,
// HeadBucket, GetObject) signed with AWS Signature Version 4.
type Client struct {
	// Region signs ListBuckets and is the fallback bucket region.
	Region      string
	Credentials awsapi.Credentials
	HTTPClient  *http.Client
	Now         func() time.Time
	// BaseURL replaces the AWS endpoints in tests: buckets are then
	// addressed path-style (BaseURL/bucket/...).
	BaseURL string
}

// BucketInfo is one bucket of ListBuckets.
type BucketInfo struct {
	Name    string
	Region  string
	Created time.Time
}

// Object is one entry of ListObjectsV2.
type Object struct {
	Key          string
	Size         int64
	LastModified time.Time
	StorageClass string
}

// Enabled reports whether credentials are configured.
func (c *Client) Enabled() bool {
	return c != nil && c.Credentials.Valid()
}

// ListBuckets returns the buckets whose name starts with prefix.
func (c *Client) ListBuckets(ctx context.Context, prefix string) ([]BucketInfo, error) {
	var result []BucketInfo
	token := ""
	for page := 0; page < 100; page++ {
		query := url.Values{"max-buckets": {"1000"}}
		if prefix != "" {
			query.Set("prefix", prefix)
		}
		if token != "" {
			query.Set("continuation-token", token)
		}
		var output struct {
			Buckets []struct {
				Name         string `xml:"Name"`
				CreationDate string `xml:"CreationDate"`
				BucketRegion string `xml:"BucketRegion"`
			} `xml:"Buckets>Bucket"`
			ContinuationToken string `xml:"ContinuationToken"`
		}
		if err := c.get(ctx, c.serviceURL(query), c.region(""), &output); err != nil {
			return nil, err
		}
		for _, bucket := range output.Buckets {
			// The prefix parameter is a filter of the newer API; filter
			// here too so an endpoint that ignores it lists nothing extra.
			if !strings.HasPrefix(bucket.Name, prefix) {
				continue
			}
			created, _ := time.Parse(time.RFC3339, bucket.CreationDate)
			result = append(result, BucketInfo{Name: bucket.Name, Region: bucket.BucketRegion, Created: created})
		}
		if output.ContinuationToken == "" {
			return result, nil
		}
		token = output.ContinuationToken
	}
	return result, errors.New("s3: ListBuckets: too many pages")
}

// BucketRegion asks S3 where a bucket lives (HeadBucket answers with the
// x-amz-bucket-region header even when the request went to another region).
func (c *Client) BucketRegion(ctx context.Context, bucket string) (string, error) {
	resp, err := c.do(ctx, http.MethodHead, c.bucketURL(bucket, c.region(""), "", nil), c.region(""))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if region := resp.Header.Get("X-Amz-Bucket-Region"); region != "" {
		return region, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", &awsapi.APIError{Status: resp.StatusCode, Code: http.StatusText(resp.StatusCode),
			Message: "HeadBucket " + bucket}
	}
	return c.region(""), nil
}

// ListObjects returns every object under prefix (all pages).
func (c *Client) ListObjects(ctx context.Context, bucket, region, prefix string) ([]Object, error) {
	var result []Object
	token := ""
	for page := 0; page < 1000; page++ {
		query := url.Values{"list-type": {"2"}}
		if prefix != "" {
			query.Set("prefix", prefix)
		}
		if token != "" {
			query.Set("continuation-token", token)
		}
		var output struct {
			Contents []struct {
				Key          string `xml:"Key"`
				Size         int64  `xml:"Size"`
				LastModified string `xml:"LastModified"`
				StorageClass string `xml:"StorageClass"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := c.get(ctx, c.bucketURL(bucket, region, "", query), c.region(region), &output); err != nil {
			return nil, err
		}
		for _, item := range output.Contents {
			modified, _ := time.Parse(time.RFC3339, item.LastModified)
			result = append(result, Object{Key: item.Key, Size: item.Size, LastModified: modified,
				StorageClass: item.StorageClass})
		}
		if !output.IsTruncated || output.NextContinuationToken == "" {
			return result, nil
		}
		token = output.NextContinuationToken
	}
	return result, fmt.Errorf("s3: ListObjectsV2 %s: too many pages", bucket)
}

// GetObject reads a small object (at most 1 MiB).
func (c *Client) GetObject(ctx context.Context, bucket, region, key string) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, c.bucketURL(bucket, region, key, nil), c.region(region))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBody+1))
	if err != nil {
		return nil, fmt.Errorf("s3: GetObject %s: %w", key, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, decodeError(resp.StatusCode, data)
	}
	if len(data) > maxManifestBody {
		return nil, fmt.Errorf("s3: GetObject %s: larger than %d bytes", key, maxManifestBody)
	}
	return data, nil
}

func (c *Client) get(ctx context.Context, target, region string, output any) error {
	resp, err := c.do(ctx, http.MethodGet, target, region)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxListBody))
	if err != nil {
		return fmt.Errorf("s3: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return decodeError(resp.StatusCode, data)
	}
	if err := xml.Unmarshal(data, output); err != nil {
		return fmt.Errorf("s3: decode response: %w", err)
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, target, region string) (*http.Response, error) {
	if !c.Credentials.Valid() {
		return nil, errors.New("s3: no AWS credentials")
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Amz-Content-Sha256", emptyPayloadHash)
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	awsapi.SignV4(req, nil, c.Credentials, "s3", region, now())
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 30 * time.Second,
			// A redirect would carry the signature to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3: %s %s: %w", method, req.URL.Host, err)
	}
	return resp, nil
}

func (c *Client) region(region string) string {
	if region != "" {
		return region
	}
	if c.Region != "" {
		return c.Region
	}
	return "us-east-1"
}

func (c *Client) serviceURL(query url.Values) string {
	base := "https://s3." + c.region("") + ".amazonaws.com"
	if c.BaseURL != "" {
		base = strings.TrimRight(c.BaseURL, "/")
	}
	return base + "/?" + query.Encode()
}

// bucketURL addresses a bucket virtual-hosted style (the bucket names are
// DNS-safe: acusoft-mentes-<ügyfél>).
func (c *Client) bucketURL(bucket, region, key string, query url.Values) string {
	target := url.URL{Scheme: "https", Host: bucket + ".s3." + c.region(region) + ".amazonaws.com", Path: "/" + key}
	if c.BaseURL != "" {
		base, _ := url.Parse(strings.TrimRight(c.BaseURL, "/"))
		target.Scheme, target.Host = base.Scheme, base.Host
		target.Path = base.Path + "/" + bucket + "/" + key
	}
	if query != nil {
		target.RawQuery = query.Encode()
	}
	return target.String()
}

func decodeError(status int, data []byte) *awsapi.APIError {
	var failure struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	_ = xml.Unmarshal(data, &failure)
	apiErr := &awsapi.APIError{Status: status, Code: failure.Code, Message: failure.Message}
	if apiErr.Code == "" && status == http.StatusMovedPermanently {
		apiErr.Code = "PermanentRedirect"
	}
	if apiErr.Code == "" && status == http.StatusForbidden {
		apiErr.Code = "AccessDenied"
	}
	if apiErr.Message == "" {
		apiErr.Message = http.StatusText(status)
	}
	return apiErr
}

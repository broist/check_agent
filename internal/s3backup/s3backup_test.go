package s3backup

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/awsapi"
)

// fakeS3 answers path-style S3 requests (BaseURL/bucket/key).
type fakeS3 struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []string
	buckets string            // ListBuckets XML body
	objects map[string]string // bucket -> ListObjectsV2 body per continuation token ("" first)
	pages   map[string]string // "bucket|token" -> body
	files   map[string]string // "bucket/key" -> body
	denied  map[string]bool   // "bucket/key" -> 403
	regions map[string]string // HeadBucket region header
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIATEST/") || !strings.Contains(auth, "/s3/aws4_request") ||
		r.Header.Get("X-Amz-Content-Sha256") != emptyPayloadHash || !strings.Contains(auth, "x-amz-content-sha256") {
		f.t.Errorf("unsigned or badly signed request %s %s: %q", r.Method, r.URL, auth)
	}
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path == "" {
		if r.URL.Query().Get("prefix") != "acusoft-mentes-" {
			f.t.Errorf("ListBuckets without prefix: %s", r.URL.RawQuery)
		}
		_, _ = fmt.Fprint(w, f.buckets)
		return
	}
	bucket, key, _ := strings.Cut(path, "/")
	switch {
	case r.Method == http.MethodHead:
		w.Header().Set("X-Amz-Bucket-Region", f.regions[bucket])
		w.WriteHeader(http.StatusMovedPermanently)
	case key == "" && r.URL.Query().Get("list-type") == "2":
		body, ok := f.pages[bucket+"|"+r.URL.Query().Get("continuation-token")]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`)
			return
		}
		_, _ = fmt.Fprint(w, body)
	case f.denied[bucket+"/"+key]:
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`)
	default:
		body, ok := f.files[bucket+"/"+key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `<Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		_, _ = fmt.Fprint(w, body)
	}
}

func (f *fakeS3) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, call := range f.calls {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

func contents(items ...string) string {
	return strings.Join(items, "")
}

func object(key string, size int, modified string) string {
	return fmt.Sprintf(`<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size><StorageClass>STANDARD_IA</StorageClass></Contents>`,
		key, modified, size)
}

func newFake(t *testing.T) (*fakeS3, *Client) {
	fake := &fakeS3{t: t, pages: map[string]string{}, files: map[string]string{}, denied: map[string]bool{},
		regions: map[string]string{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	return fake, &Client{Region: "eu-north-1", BaseURL: server.URL,
		Credentials: awsapi.Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}}
}

func TestInventoryFindsSeriesLatestBackupAndHost(t *testing.T) {
	fake, client := newFake(t)
	fake.buckets = `<ListAllMyBucketsResult><Buckets>
		<Bucket><Name>acusoft-mentes-acuwall</Name><CreationDate>2026-12-05T10:00:00.000Z</CreationDate><BucketRegion>eu-north-1</BucketRegion></Bucket>
		<Bucket><Name>acusoft-mentes-uj</Name><CreationDate>2026-12-09T10:00:00.000Z</CreationDate></Bucket>
		<Bucket><Name>masik-vodor</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate><BucketRegion>us-east-1</BucketRegion></Bucket>
	</Buckets></ListAllMyBucketsResult>`
	// Two pages: the client must follow the continuation token.
	fake.pages["acusoft-mentes-acuwall|"] = `<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok 2</NextContinuationToken>` + contents(
		object("peldany/2026/12/09/20261209T025500Z-aaaa1111/part-001.age", 4000, "2026-12-09T03:00:00.000Z"),
		object("peldany/2026/12/09/20261209T025500Z-aaaa1111/manifest.json", 200, "2026-12-09T03:01:00.000Z"),
		object("peldany/2026/12/10/20261210T025658Z-bbbb2222/part-001.age", 5000, "2026-12-10T03:00:00.000Z"),
		object("peldany/2026/12/10/20261210T025658Z-bbbb2222/part-002.age", 1000, "2026-12-10T03:00:30.000Z"),
	) + `</ListBucketResult>`
	fake.pages["acusoft-mentes-acuwall|tok 2"] = `<ListBucketResult><IsTruncated>false</IsTruncated>` + contents(
		object("peldany/2026/12/10/20261210T025658Z-bbbb2222/manifest.json", 300, "2026-12-10T03:01:00.000Z"),
		// A newer set without manifest: still uploading (or broken).
		object("peldany/2026/12/11/20261211T025000Z-cccc3333/part-001.age", 700, "2026-12-11T02:55:00.000Z"),
		object("licenckiado/2026/12/10/20261210T033800Z-dddd4444/part-001.age", 900, "2026-12-10T03:40:00.000Z"),
		object("licenckiado/2026/12/10/20261210T033800Z-dddd4444/manifest.json", 100, "2026-12-10T03:41:00.000Z"),
		object("README.txt", 10, "2026-12-05T10:00:00.000Z"),
	) + `</ListBucketResult>`
	fake.files["acusoft-mentes-acuwall/peldany/2026/12/10/20261210T025658Z-bbbb2222/manifest.json"] =
		`{"backup_id":"20261210T025658Z-bbbb2222","kind":"peldany","host":"ip-172-26-6-70.eu-north-1.compute.internal","app_version":"1.5.0","parts":[]}`
	fake.denied["acusoft-mentes-acuwall/licenckiado/2026/12/10/20261210T033800Z-dddd4444/manifest.json"] = true
	fake.regions["acusoft-mentes-uj"] = "eu-central-1"
	fake.pages["acusoft-mentes-uj|"] = `<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`

	inv := NewInventory(client, "acusoft-mentes-")
	now := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	if err := inv.Refresh(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	buckets, updated, err := inv.State()
	if err != nil || !updated.Equal(now) || len(buckets) != 2 {
		t.Fatalf("state = %d buckets, %v, %v", len(buckets), updated, err)
	}
	acuwall := buckets[0]
	if acuwall.Name != "acusoft-mentes-acuwall" || acuwall.Objects != 9 || acuwall.Bytes != 12210 || acuwall.Error != "" {
		t.Fatalf("bucket = %+v", acuwall)
	}
	if len(acuwall.Classes) != 1 || acuwall.Classes[0].Class != "STANDARD_IA" {
		t.Fatalf("classes = %+v", acuwall.Classes)
	}
	if len(acuwall.Series) != 2 || acuwall.Series[0].Kind != "peldany" || acuwall.Series[1].Kind != "licenckiado" {
		t.Fatalf("series = %+v", acuwall.Series)
	}
	instance := acuwall.Series[0]
	if instance.Count != 2 || instance.Incomplete != 1 || instance.Latest == nil ||
		instance.Latest.ID != "20261210T025658Z-bbbb2222" || instance.Latest.Parts != 2 || instance.Latest.Bytes != 6300 ||
		!instance.Latest.Finished.Equal(time.Date(2026, 12, 10, 3, 1, 0, 0, time.UTC)) ||
		!instance.Latest.Started.Equal(time.Date(2026, 12, 10, 2, 56, 58, 0, time.UTC)) {
		t.Fatalf("instance series = %+v latest %+v", instance, instance.Latest)
	}
	if instance.Pending == nil || instance.Pending.ID != "20261211T025000Z-cccc3333" {
		t.Fatalf("pending = %+v", instance.Pending)
	}
	if instance.Host != "ip-172-26-6-70.eu-north-1.compute.internal" || instance.AppVersion != "1.5.0" || instance.ManifestError != "" {
		t.Fatalf("manifest data = %q %q %q", instance.Host, instance.AppVersion, instance.ManifestError)
	}
	if licence := acuwall.Series[1]; licence.ManifestError != "AccessDenied" || licence.Count != 1 || licence.Pending != nil {
		t.Fatalf("licence series = %+v", licence)
	}
	if fresh := buckets[1]; fresh.Name != "acusoft-mentes-uj" || fresh.Region != "eu-central-1" || len(fresh.Series) != 0 || fresh.Error != "" {
		t.Fatalf("new bucket = %+v", fresh)
	}

	// The manifest of an unchanged backup is read only once; a denied one
	// is retried; the region of a bucket is looked up once.
	if err := inv.Refresh(context.Background(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := fake.count("GET /acusoft-mentes-acuwall/peldany/"); got != 1 {
		t.Errorf("manifest read %d times, want 1", got)
	}
	if got := fake.count("GET /acusoft-mentes-acuwall/licenckiado/"); got != 2 {
		t.Errorf("denied manifest read %d times, want 2 (retry)", got)
	}
	if got := fake.count("HEAD "); got != 1 {
		t.Errorf("HeadBucket %d times, want 1", got)
	}
}

func TestBucketListingErrorKeepsOtherBuckets(t *testing.T) {
	fake, client := newFake(t)
	fake.buckets = `<ListAllMyBucketsResult><Buckets>
		<Bucket><Name>acusoft-mentes-a</Name><BucketRegion>eu-north-1</BucketRegion></Bucket>
		<Bucket><Name>acusoft-mentes-b</Name><BucketRegion>eu-north-1</BucketRegion></Bucket>
	</Buckets></ListAllMyBucketsResult>`
	fake.pages["acusoft-mentes-b|"] = `<ListBucketResult></ListBucketResult>`
	inv := NewInventory(client, "acusoft-mentes-")
	if err := inv.Refresh(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	buckets, _, _ := inv.State()
	if len(buckets) != 2 || buckets[0].Error != "AccessDenied" || buckets[1].Error != "" {
		t.Fatalf("buckets = %+v", buckets)
	}
}

func TestListBucketsFailureFailsRefreshButKeepsLastState(t *testing.T) {
	fake, client := newFake(t)
	fake.buckets = `<ListAllMyBucketsResult><Buckets><Bucket><Name>acusoft-mentes-a</Name><BucketRegion>eu-north-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>`
	fake.pages["acusoft-mentes-a|"] = `<ListBucketResult></ListBucketResult>`
	inv := NewInventory(client, "acusoft-mentes-")
	first := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)
	if err := inv.Refresh(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	client.Credentials = awsapi.Credentials{}
	if err := inv.Refresh(context.Background(), first.Add(time.Hour)); err == nil {
		t.Fatal("refresh without credentials must fail")
	}
	buckets, updated, err := inv.State()
	if err == nil || !updated.Equal(first) || len(buckets) != 1 {
		t.Fatalf("state after failure = %d, %v, %v", len(buckets), updated, err)
	}
}

func TestHostMatches(t *testing.T) {
	for _, tc := range []struct {
		manifest, agent string
		want            bool
	}{
		{"ip-172-26-6-70.eu-north-1.compute.internal", "ip-172-26-6-70", true},
		{"IP-172-26-6-70", "ip-172-26-6-70.local", true},
		{"ip-172-26-6-7", "ip-172-26-6-70", false},
		{"", "", false},
	} {
		if got := HostMatches(tc.manifest, tc.agent); got != tc.want {
			t.Errorf("HostMatches(%q, %q) = %v", tc.manifest, tc.agent, got)
		}
	}
}

func TestBucketURLsAreVirtualHostedInProduction(t *testing.T) {
	client := &Client{Region: "eu-north-1"}
	if got := client.bucketURL("acusoft-mentes-acuwall", "eu-central-1", "peldany/x/manifest.json", nil); got !=
		"https://acusoft-mentes-acuwall.s3.eu-central-1.amazonaws.com/peldany/x/manifest.json" {
		t.Fatal(got)
	}
	if got := client.serviceURL(map[string][]string{"prefix": {"acusoft-mentes-"}}); got !=
		"https://s3.eu-north-1.amazonaws.com/?prefix=acusoft-mentes-" {
		t.Fatal(got)
	}
}

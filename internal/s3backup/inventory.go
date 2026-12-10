package s3backup

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/broist/check_agent/internal/awsapi"
)

// Backup is one backup set: <kind>/YYYY/MM/DD/<backup_id>/{part-*.age, manifest.json}.
// The backup script uploads manifest.json last, so a set with a manifest is
// complete.
type Backup struct {
	ID       string
	Started  time.Time // from the backup id (UTC start time)
	Finished time.Time // manifest upload time; zero while incomplete
	Updated  time.Time // newest object of the set
	Bytes    int64
	Parts    int
	Complete bool
}

// Series is the backups of one kind ("peldany" = an AcuSoft instance,
// "licenckiado" = the licence server) in one bucket.
type Series struct {
	Bucket, Region, Kind string
	Count                int     // complete backups
	Incomplete           int     // sets without a manifest
	Latest               *Backup // newest complete backup
	Pending              *Backup // newest incomplete set, if newer than Latest
	Bytes                int64

	// From the newest manifest: the machine (hostname -f) and app version.
	Host, AppVersion string
	ManifestError    string
}

// Key identifies a series: "bucket/kind".
func (s Series) Key() string { return s.Bucket + "/" + s.Kind }

// ClassUsage is the stored bytes of one storage class.
type ClassUsage struct {
	Class   string
	Objects int
	Bytes   int64
}

// Bucket is one backup bucket with its series. Error is set when the bucket
// could not be listed (the other buckets are still valid).
type Bucket struct {
	Name, Region string
	Created      time.Time
	Objects      int
	Bytes        int64
	Classes      []ClassUsage
	Series       []Series
	Error        string
}

// Inventory keeps the latest backup bucket inventory in memory. It is safe
// for concurrent use.
type Inventory struct {
	client *Client
	prefix string

	mu        sync.RWMutex
	buckets   []Bucket
	updated   time.Time
	lastErr   error
	manifests map[string]manifestInfo // object key ("bucket/key") -> parsed manifest
	regions   map[string]string
}

type manifestInfo struct {
	Host, AppVersion string
	Err              string
}

func NewInventory(client *Client, bucketPrefix string) *Inventory {
	return &Inventory{client: client, prefix: bucketPrefix,
		manifests: map[string]manifestInfo{}, regions: map[string]string{}}
}

// Enabled reports whether credentials are configured at all.
func (inv *Inventory) Enabled() bool {
	return inv != nil && inv.client.Enabled()
}

// Prefix is the bucket name prefix the inventory looks for.
func (inv *Inventory) Prefix() string {
	if inv == nil {
		return ""
	}
	return inv.prefix
}

// State returns the buckets of the last successful refresh, its time and the
// error of the latest attempt (nil when it succeeded).
func (inv *Inventory) State() ([]Bucket, time.Time, error) {
	if inv == nil {
		return nil, time.Time{}, nil
	}
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	return inv.buckets, inv.updated, inv.lastErr
}

// Refresh lists the buckets and their objects. A bucket that cannot be
// listed gets an Error; only a failed bucket listing fails the refresh.
func (inv *Inventory) Refresh(ctx context.Context, now time.Time) error {
	if inv == nil {
		return errors.New("s3: no inventory")
	}
	var buckets []Bucket
	err := errors.New("s3: no AWS credentials")
	if inv.client.Enabled() {
		buckets, err = inv.collect(ctx)
	}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	inv.lastErr = err
	if err == nil {
		inv.buckets, inv.updated = buckets, now
	}
	return err
}

func (inv *Inventory) collect(ctx context.Context) ([]Bucket, error) {
	infos, err := inv.client.ListBuckets(ctx, inv.prefix)
	if err != nil {
		return nil, err
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Name < infos[j].Name })
	used := map[string]bool{}
	buckets := make([]Bucket, 0, len(infos))
	for _, info := range infos {
		bucket := Bucket{Name: info.Name, Region: info.Region, Created: info.Created}
		if bucket.Region == "" {
			bucket.Region = inv.cachedRegion(info.Name)
		}
		if bucket.Region == "" {
			region, err := inv.client.BucketRegion(ctx, info.Name)
			if err != nil {
				bucket.Error = shortError(err)
				buckets = append(buckets, bucket)
				continue
			}
			bucket.Region = region
			inv.mu.Lock()
			inv.regions[info.Name] = region
			inv.mu.Unlock()
		}
		objects, err := inv.client.ListObjects(ctx, info.Name, bucket.Region, "")
		if err != nil {
			bucket.Error = shortError(err)
			buckets = append(buckets, bucket)
			continue
		}
		summarize(&bucket, objects)
		for i := range bucket.Series {
			series := &bucket.Series[i]
			if series.Latest == nil {
				continue
			}
			key := series.Kind + "/" + series.Latest.Started.Format("2006/01/02") + "/" + series.Latest.ID + "/manifest.json"
			if path, ok := manifestKey(objects, series.Kind, series.Latest.ID); ok {
				key = path
			}
			info := inv.manifest(ctx, bucket.Name, bucket.Region, key)
			used[bucket.Name+"/"+key] = true
			series.Host, series.AppVersion, series.ManifestError = info.Host, info.AppVersion, info.Err
		}
		buckets = append(buckets, bucket)
	}
	inv.mu.Lock()
	for key := range inv.manifests {
		if !used[key] {
			delete(inv.manifests, key)
		}
	}
	inv.mu.Unlock()
	return buckets, nil
}

func (inv *Inventory) cachedRegion(bucket string) string {
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	return inv.regions[bucket]
}

// manifest reads (once per backup) the host and app version of a manifest.
func (inv *Inventory) manifest(ctx context.Context, bucket, region, key string) manifestInfo {
	cacheKey := bucket + "/" + key
	inv.mu.RLock()
	cached, ok := inv.manifests[cacheKey]
	inv.mu.RUnlock()
	if ok && cached.Err == "" {
		return cached
	}
	info := manifestInfo{}
	data, err := inv.client.GetObject(ctx, bucket, region, key)
	if err != nil {
		info.Err = shortError(err)
	} else {
		var parsed struct {
			Host       string `json:"host"`
			AppVersion string `json:"app_version"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			info.Err = "a manifest.json nem értelmezhető"
		} else {
			info.Host, info.AppVersion = clean(parsed.Host, 253), clean(parsed.AppVersion, 64)
		}
	}
	inv.mu.Lock()
	inv.manifests[cacheKey] = info
	inv.mu.Unlock()
	return info
}

var backupKey = regexp.MustCompile(`^([a-z][a-z0-9-]{0,31})/(\d{4})/(\d{2})/(\d{2})/([^/]+)/([^/]+)$`)

// summarize fills the bucket totals and its series from an object listing.
func summarize(bucket *Bucket, objects []Object) {
	classes := map[string]*ClassUsage{}
	type setKey struct{ kind, id string }
	sets := map[setKey]*Backup{}
	kinds := map[string]*Series{}
	for _, object := range objects {
		bucket.Objects++
		bucket.Bytes += object.Size
		class := object.StorageClass
		if class == "" {
			class = "STANDARD"
		}
		if classes[class] == nil {
			classes[class] = &ClassUsage{Class: class}
		}
		classes[class].Objects++
		classes[class].Bytes += object.Size

		match := backupKey.FindStringSubmatch(object.Key)
		if match == nil {
			continue
		}
		kind, id, name := match[1], match[5], match[6]
		series := kinds[kind]
		if series == nil {
			series = &Series{Bucket: bucket.Name, Region: bucket.Region, Kind: kind}
			kinds[kind] = series
		}
		series.Bytes += object.Size
		key := setKey{kind, id}
		set := sets[key]
		if set == nil {
			set = &Backup{ID: id, Started: backupStart(id, match[2]+match[3]+match[4])}
			sets[key] = set
		}
		set.Bytes += object.Size
		if object.LastModified.After(set.Updated) {
			set.Updated = object.LastModified
		}
		switch {
		case name == "manifest.json":
			set.Complete = true
			set.Finished = object.LastModified
		case strings.HasPrefix(name, "part-"):
			set.Parts++
		}
	}
	for key, set := range sets {
		series := kinds[key.kind]
		if set.Complete {
			series.Count++
			if series.Latest == nil || newer(set, series.Latest) {
				series.Latest = set
			}
		} else {
			series.Incomplete++
			if series.Pending == nil || newer(set, series.Pending) {
				series.Pending = set
			}
		}
	}
	for _, series := range kinds {
		if series.Pending != nil && series.Latest != nil && !newer(series.Pending, series.Latest) {
			series.Pending = nil
		}
		bucket.Series = append(bucket.Series, *series)
	}
	sort.Slice(bucket.Series, func(i, j int) bool { return bucket.Series[i].Kind > bucket.Series[j].Kind })
	for _, usage := range classes {
		bucket.Classes = append(bucket.Classes, *usage)
	}
	sort.Slice(bucket.Classes, func(i, j int) bool { return bucket.Classes[i].Bytes > bucket.Classes[j].Bytes })
}

func newer(a, b *Backup) bool {
	if !a.Started.Equal(b.Started) {
		return a.Started.After(b.Started)
	}
	return a.ID > b.ID
}

// backupStart reads the start time from an id like 20261210T025658Z-1a2b3c4d,
// falling back to the date in the object key.
func backupStart(id, day string) time.Time {
	if len(id) >= 16 {
		if started, err := time.Parse("20060102T150405Z", id[:16]); err == nil {
			return started
		}
	}
	started, _ := time.Parse("20060102", day)
	return started
}

func manifestKey(objects []Object, kind, id string) (string, bool) {
	for _, object := range objects {
		if strings.HasPrefix(object.Key, kind+"/") && strings.HasSuffix(object.Key, "/"+id+"/manifest.json") {
			return object.Key, true
		}
	}
	return "", false
}

// clean keeps printable ASCII of an untrusted manifest field.
func clean(value string, limit int) string {
	var b strings.Builder
	for _, r := range value {
		if r > 32 && r < 127 && b.Len() < limit {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func shortError(err error) string {
	var apiErr *awsapi.APIError
	if errors.As(err, &apiErr) && apiErr.Code != "" {
		return apiErr.Code
	}
	return err.Error()
}

// HostMatches reports whether a manifest host (hostname -f) is the machine
// an agent reports as its hostname. Only the first label is compared.
func HostMatches(manifestHost, agentHostname string) bool {
	first := func(value string) string {
		value = strings.ToLower(strings.TrimSpace(value))
		if index := strings.IndexByte(value, '.'); index >= 0 {
			value = value[:index]
		}
		return value
	}
	a, b := first(manifestHost), first(agentHostname)
	return a != "" && a == b
}

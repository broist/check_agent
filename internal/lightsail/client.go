package lightsail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	apiVersionTarget = "Lightsail_20161128."
	maxResponseBody  = 8 << 20
	maxPages         = 20
)

// Client calls the Lightsail JSON API of one region.
type Client struct {
	Region      string
	Credentials Credentials
	// Endpoint overrides https://lightsail.<region>.amazonaws.com/ (tests).
	Endpoint   string
	HTTPClient *http.Client
	Now        func() time.Time
}

// APIError is an error response of the Lightsail API.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("lightsail: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("lightsail: %s: %s", e.Code, e.Message)
}

func (c *Client) endpoint() string {
	if c.Endpoint != "" {
		return c.Endpoint
	}
	return "https://lightsail." + c.Region + ".amazonaws.com/"
}

func (c *Client) call(ctx context.Context, operation string, input, output any) error {
	if !c.Credentials.Valid() {
		return errors.New("lightsail: no AWS credentials")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", apiVersionTarget+operation)
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	signV4(req, body, c.Credentials, "lightsail", c.Region, now())
	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("lightsail %s: %w", operation, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return fmt.Errorf("lightsail %s: %w", operation, err)
	}
	if resp.StatusCode != http.StatusOK {
		var failure struct {
			Type    string `json:"__type"`
			Message string `json:"message"`
			Upper   string `json:"Message"`
		}
		_ = json.Unmarshal(data, &failure)
		apiErr := &APIError{Status: resp.StatusCode, Message: failure.Message}
		if apiErr.Message == "" {
			apiErr.Message = failure.Upper
		}
		if index := strings.LastIndex(failure.Type, "#"); index >= 0 {
			apiErr.Code = failure.Type[index+1:]
		} else {
			apiErr.Code = failure.Type
		}
		if apiErr.Message == "" {
			apiErr.Message = http.StatusText(resp.StatusCode)
		}
		return apiErr
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("lightsail %s: decode: %w", operation, err)
	}
	return nil
}

// epochTime is a Lightsail timestamp (epoch seconds as a JSON number).
type epochTime struct{ time.Time }

func (t *epochTime) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var seconds float64
	if err := json.Unmarshal(data, &seconds); err != nil {
		return err
	}
	whole, fraction := math.Modf(seconds)
	t.Time = time.Unix(int64(whole), int64(fraction*1e9)).UTC()
	return nil
}

type Port struct {
	FromPort   int      `json:"fromPort"`
	ToPort     int      `json:"toPort"`
	Protocol   string   `json:"protocol"`
	AccessFrom string   `json:"accessFrom"`
	CIDRs      []string `json:"cidrs"`
	IPv6CIDRs  []string `json:"ipv6Cidrs"`
}

type Disk struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	SizeInGB     int    `json:"sizeInGb"`
	IsSystemDisk bool   `json:"isSystemDisk"`
}

type Instance struct {
	Name     string    `json:"name"`
	ARN      string    `json:"arn"`
	Created  epochTime `json:"createdAt"`
	Location struct {
		AvailabilityZone string `json:"availabilityZone"`
		RegionName       string `json:"regionName"`
	} `json:"location"`
	BlueprintID   string   `json:"blueprintId"`
	BlueprintName string   `json:"blueprintName"`
	BundleID      string   `json:"bundleId"`
	IsStaticIP    bool     `json:"isStaticIp"`
	PrivateIP     string   `json:"privateIpAddress"`
	PublicIP      string   `json:"publicIpAddress"`
	IPv6          []string `json:"ipv6Addresses"`
	SSHKeyName    string   `json:"sshKeyName"`
	Username      string   `json:"username"`
	Hardware      struct {
		CPUCount  int     `json:"cpuCount"`
		RAMSizeGB float64 `json:"ramSizeInGb"`
		Disks     []Disk  `json:"disks"`
	} `json:"hardware"`
	Networking struct {
		MonthlyTransfer struct {
			GBPerMonthAllocated int `json:"gbPerMonthAllocated"`
		} `json:"monthlyTransfer"`
		Ports []Port `json:"ports"`
	} `json:"networking"`
	State struct {
		Name string `json:"name"`
	} `json:"state"`
	Tags []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"tags"`
	AddOns []AddOn `json:"addOns"`
}

// AddOn is an instance add-on; Lightsail currently has only "AutoSnapshot".
type AddOn struct {
	Name              string `json:"name"`
	Status            string `json:"status"`
	SnapshotTimeOfDay string `json:"snapshotTimeOfDay"` // HH:00, UTC
}

// AutoSnapshot returns the instance's automatic snapshot add-on, if any.
func (i Instance) AutoSnapshot() (AddOn, bool) {
	for _, addOn := range i.AddOns {
		if addOn.Name == "AutoSnapshot" {
			return addOn, true
		}
	}
	return AddOn{}, false
}

// AutoSnapshotDetail is one automatic (daily) snapshot.
type AutoSnapshotDetail struct {
	Date    string    `json:"date"` // YYYY-MM-DD
	Created epochTime `json:"createdAt"`
	Status  string    `json:"status"` // Success, Failed, InProgress, NotFound
}

// GetAutoSnapshots lists the automatic snapshots of one instance.
func (c *Client) GetAutoSnapshots(ctx context.Context, instance string) ([]AutoSnapshotDetail, error) {
	var output struct {
		AutoSnapshots []AutoSnapshotDetail `json:"autoSnapshots"`
	}
	if err := c.call(ctx, "GetAutoSnapshots", map[string]string{"resourceName": instance}, &output); err != nil {
		return nil, err
	}
	return output.AutoSnapshots, nil
}

type Bundle struct {
	BundleID             string   `json:"bundleId"`
	Name                 string   `json:"name"`
	Price                float64  `json:"price"`
	CPUCount             int      `json:"cpuCount"`
	DiskSizeGB           int      `json:"diskSizeInGb"`
	RAMSizeGB            float64  `json:"ramSizeInGb"`
	TransferPerMonthGB   int      `json:"transferPerMonthInGb"`
	InstanceType         string   `json:"instanceType"`
	SupportedPlatforms   []string `json:"supportedPlatforms"`
	PublicIPv4AddressCnt int      `json:"publicIpv4AddressCount"`
}

type Snapshot struct {
	Name             string    `json:"name"`
	Created          epochTime `json:"createdAt"`
	FromInstanceName string    `json:"fromInstanceName"`
	SizeInGB         int       `json:"sizeInGb"`
	State            string    `json:"state"`
}

func (c *Client) GetInstances(ctx context.Context) ([]Instance, error) {
	var all []Instance
	token := ""
	for page := 0; page < maxPages; page++ {
		input := map[string]string{}
		if token != "" {
			input["pageToken"] = token
		}
		var output struct {
			Instances     []Instance `json:"instances"`
			NextPageToken string     `json:"nextPageToken"`
		}
		if err := c.call(ctx, "GetInstances", input, &output); err != nil {
			return nil, err
		}
		all = append(all, output.Instances...)
		if output.NextPageToken == "" {
			return all, nil
		}
		token = output.NextPageToken
	}
	return all, nil
}

func (c *Client) GetBundles(ctx context.Context) ([]Bundle, error) {
	var all []Bundle
	token := ""
	for page := 0; page < maxPages; page++ {
		input := map[string]any{"includeInactive": true}
		if token != "" {
			input["pageToken"] = token
		}
		var output struct {
			Bundles       []Bundle `json:"bundles"`
			NextPageToken string   `json:"nextPageToken"`
		}
		if err := c.call(ctx, "GetBundles", input, &output); err != nil {
			return nil, err
		}
		all = append(all, output.Bundles...)
		if output.NextPageToken == "" {
			return all, nil
		}
		token = output.NextPageToken
	}
	return all, nil
}

func (c *Client) GetInstanceSnapshots(ctx context.Context) ([]Snapshot, error) {
	var all []Snapshot
	token := ""
	for page := 0; page < maxPages; page++ {
		input := map[string]string{}
		if token != "" {
			input["pageToken"] = token
		}
		var output struct {
			Snapshots     []Snapshot `json:"instanceSnapshots"`
			NextPageToken string     `json:"nextPageToken"`
		}
		if err := c.call(ctx, "GetInstanceSnapshots", input, &output); err != nil {
			return nil, err
		}
		all = append(all, output.Snapshots...)
		if output.NextPageToken == "" {
			return all, nil
		}
		token = output.NextPageToken
	}
	return all, nil
}

// MonthTransferBytes returns the bytes the instance received and sent since
// the start of now's calendar month (UTC), the period Lightsail's monthly
// transfer allowance covers.
func (c *Client) MonthTransferBytes(ctx context.Context, instance string, now time.Time) (in, out float64, err error) {
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	sum := func(metric string) (float64, error) {
		var output struct {
			MetricData []struct {
				Sum float64 `json:"sum"`
			} `json:"metricData"`
		}
		err := c.call(ctx, "GetInstanceMetricData", map[string]any{
			"instanceName": instance, "metricName": metric, "period": 86400,
			"startTime": start.Unix(), "endTime": now.Unix(),
			"unit": "Bytes", "statistics": []string{"Sum"},
		}, &output)
		total := 0.0
		for _, point := range output.MetricData {
			total += point.Sum
		}
		return total, err
	}
	if in, err = sum("NetworkIn"); err != nil {
		return 0, 0, err
	}
	if out, err = sum("NetworkOut"); err != nil {
		return 0, 0, err
	}
	return in, out, nil
}

// SortPorts orders firewall rules by port and protocol for display.
func SortPorts(ports []Port) {
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].FromPort != ports[j].FromPort {
			return ports[i].FromPort < ports[j].FromPort
		}
		return ports[i].Protocol < ports[j].Protocol
	})
}

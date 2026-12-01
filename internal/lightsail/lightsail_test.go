package lightsail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// AWS Signature Version 4 example from the AWS General Reference (IAM
// ListUsers, 2015-08-30T12:36:00Z).
func TestSignV4MatchesAWSExample(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	creds := Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	signV4(req, nil, creds, "iam", "us-east-1", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date, " +
		"Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization =\n%s\nwant\n%s", got, want)
	}
}

type fakeAPI struct {
	t        *testing.T
	requests []string
	respond  func(target string, input map[string]any) (int, string)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), apiVersionTarget)
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" ||
		!strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIATEST/") ||
		!strings.Contains(r.Header.Get("Authorization"), "/eu-north-1/lightsail/aws4_request") {
		f.t.Errorf("bad request %s %s %v", r.Method, target, r.Header)
	}
	body, _ := io.ReadAll(r.Body)
	input := map[string]any{}
	_ = json.Unmarshal(body, &input)
	f.requests = append(f.requests, target)
	status, response := f.respond(target, input)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, response)
}

func newTestClient(t *testing.T, api *fakeAPI) *Client {
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	return &Client{Region: "eu-north-1", Endpoint: server.URL + "/",
		Credentials: Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}}
}

func TestInventoryRefreshPagesAndToleratesOptionalFailures(t *testing.T) {
	api := &fakeAPI{t: t}
	api.respond = func(target string, input map[string]any) (int, string) {
		switch target {
		case "GetInstances":
			if input["pageToken"] == "p2" {
				return 200, `{"instances":[{"name":"demo","bundleId":"small_3_0","privateIpAddress":"172.26.5.9","publicIpAddress":"16.171.88.10","hardware":{"cpuCount":2,"ramSizeInGb":2,"disks":[{"sizeInGb":60,"isSystemDisk":true}]}}]}`
			}
			return 200, `{"instances":[{"name":"prod","bundleId":"medium_3_0","createdAt":1.7e9,"isStaticIp":true,"privateIpAddress":"172.26.0.10","publicIpAddress":"56.228.87.250","location":{"availabilityZone":"eu-north-1a","regionName":"eu-north-1"},"blueprintName":"Ubuntu","networking":{"monthlyTransfer":{"gbPerMonthAllocated":4096},"ports":[{"fromPort":443,"toPort":443,"protocol":"tcp","cidrs":["0.0.0.0/0"]},{"fromPort":22,"toPort":22,"protocol":"tcp","cidrs":["1.2.3.4/32"]}]},"state":{"name":"running"},"addOns":[{"name":"AutoSnapshot","status":"Enabled","snapshotTimeOfDay":"00:00"}]}],"nextPageToken":"p2"}`
		case "GetBundles":
			return 200, `{"bundles":[{"bundleId":"medium_3_0","name":"Medium","price":24,"cpuCount":2,"ramSizeInGb":4,"diskSizeInGb":80,"transferPerMonthInGb":4096,"instanceType":"medium"}]}`
		case "GetAutoSnapshots":
			if input["resourceName"] != "prod" {
				t.Errorf("auto snapshots read for %v without the add-on", input["resourceName"])
			}
			return 200, `{"autoSnapshots":[{"date":"2026-11-29","status":"Success"},{"date":"2026-11-30","status":"Failed"}]}`
		case "GetInstanceSnapshots":
			return 400, `{"__type":"AccessDeniedException","message":"nope"}`
		case "GetInstanceMetricData":
			if input["instanceName"] == "demo" {
				return 500, `{"message":"boom"}`
			}
			if input["metricName"] == "NetworkIn" {
				return 200, `{"metricData":[{"sum":1e9},{"sum":5e8}]}`
			}
			return 200, `{"metricData":[{"sum":2e9}]}`
		}
		return 400, `{"__type":"UnknownOperationException"}`
	}
	inventory := NewInventory(newTestClient(t, api))
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if err := inventory.Refresh(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	machines, updated, err := inventory.State()
	if err != nil || !updated.Equal(now) || len(machines) != 2 {
		t.Fatalf("state = %d machines, %v, %v", len(machines), updated, err)
	}
	prod := machines[1]
	if prod.Instance.Name != "prod" || prod.Bundle == nil || prod.Bundle.Price != 24 ||
		prod.TransferIn != 1.5e9 || prod.TransferOut != 2e9 || prod.SnapshotError != "AccessDeniedException" ||
		prod.Instance.Networking.Ports[0].FromPort != 22 || prod.Instance.Created.Year() != 2023 ||
		len(prod.AutoSnapshots) != 2 || prod.AutoSnapshots[0].Date != "2026-11-30" || prod.AutoSnapshotError != "" {
		t.Fatalf("unexpected prod machine: %+v", prod)
	}
	demo := machines[0]
	if demo.Bundle != nil || demo.TransferError == "" {
		t.Fatalf("unexpected demo machine: %+v", demo)
	}

	// A failed refresh keeps the previous data and reports the error.
	api.respond = func(string, map[string]any) (int, string) {
		return 400, `{"__type":"com.amazonaws#AccessDeniedException","message":"denied"}`
	}
	err = inventory.Refresh(context.Background(), now.Add(time.Hour))
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "AccessDeniedException" {
		t.Fatalf("refresh error = %v", err)
	}
	machines, updated, err = inventory.State()
	if len(machines) != 2 || !updated.Equal(now) || err == nil {
		t.Fatalf("failed refresh must keep old data: %d, %v, %v", len(machines), updated, err)
	}
}

func TestInventoryWithoutCredentials(t *testing.T) {
	inventory := NewInventory(&Client{Region: "eu-north-1"})
	if inventory.Enabled() {
		t.Fatal("inventory without credentials must be disabled")
	}
	if err := inventory.Refresh(context.Background(), time.Now()); err == nil {
		t.Fatal("refresh without credentials must fail")
	}
	var nilInventory *Inventory
	if nilInventory.Enabled() {
		t.Fatal("nil inventory must be disabled")
	}
}

func TestMatch(t *testing.T) {
	machines := []Machine{
		{Instance: Instance{Name: "AcuWall-prod", PrivateIP: "172.26.0.10", PublicIP: "56.228.87.250"}},
		{Instance: Instance{Name: "monitor", PrivateIP: "172.26.0.127", PublicIP: "13.63.146.213"}},
	}
	cases := []struct {
		hints MatchHints
		want  string
	}{
		{MatchHints{InstanceName: "monitor", Hostname: "ip-172-26-0-10"}, "monitor"},
		{MatchHints{InstanceName: "missing", Hostname: "ip-172-26-0-10"}, ""},
		{MatchHints{Hostname: "ip-172-26-0-127"}, "monitor"},
		{MatchHints{Hostname: "IP-172-26-0-10.eu-north-1.compute.internal"}, "AcuWall-prod"},
		{MatchHints{Hostname: "acuwall-prod"}, "AcuWall-prod"},
		{MatchHints{Hostname: "web", ClientIP: "13.63.146.213"}, "monitor"},
		{MatchHints{Hostname: "ip-10-0-0-1", ClientIP: "1.1.1.1"}, ""},
	}
	for _, tc := range cases {
		machine, ok := Match(machines, tc.hints)
		if got := machine.Instance.Name; got != tc.want || ok != (tc.want != "") {
			t.Errorf("Match(%+v) = %q, %v; want %q", tc.hints, got, ok, tc.want)
		}
	}
	for hostname, want := range map[string]string{
		"ip-172-26-0-127": "172.26.0.127", "ip-1-2-3": "", "ip-a-b-c-d": "", "server": "", "ip-1234-1-1-1": "",
	} {
		if got := privateIPFromHostname(hostname); got != want {
			t.Errorf("privateIPFromHostname(%q) = %q, want %q", hostname, got, want)
		}
	}
}

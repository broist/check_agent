package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/lightsail"
	"github.com/broist/check_agent/internal/model"
)

func TestDashboardShowsLightsailMachine(t *testing.T) {
	app, _, cookie, _ := notificationServer(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := app.store.SaveReport(ctx, model.Report{AgentID: "node@01", Hostname: "ip-172-26-0-127",
		Sequence: 1, Timestamp: now, Memory: model.Memory{TotalBytes: 1 << 30}}); err != nil {
		t.Fatal(err)
	}
	// Without AWS credentials there is no Lightsail block at all.
	if page := getPage(app, cookie, "/?agent=node%4001"); strings.Contains(page, "AWS Lightsail") {
		t.Fatal("Lightsail block shown without credentials")
	}

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		switch strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "Lightsail_20161128.") {
		case "GetInstances":
			_, _ = io.WriteString(w, `{"instances":[{"name":"Monitor-Stockholm","bundleId":"micro_3_0",
				"blueprintName":"Ubuntu 24.04 LTS","isStaticIp":true,"privateIpAddress":"172.26.0.127",
				"publicIpAddress":"13.63.146.213","location":{"availabilityZone":"eu-north-1a"},
				"hardware":{"cpuCount":2,"ramSizeInGb":1,"disks":[{"sizeInGb":40,"isSystemDisk":true}]},
				"networking":{"monthlyTransfer":{"gbPerMonthAllocated":2048},
				"ports":[{"fromPort":443,"toPort":443,"protocol":"tcp","cidrs":["0.0.0.0/0"]}]},
				"state":{"name":"running"},"addOns":[{"name":"AutoSnapshot","status":"Enabled","snapshotTimeOfDay":"00:00"}]}]}`)
		case "GetBundles":
			_, _ = io.WriteString(w, `{"bundles":[{"bundleId":"micro_3_0","name":"Micro","price":7,
				"cpuCount":2,"ramSizeInGb":1,"diskSizeInGb":40,"transferPerMonthInGb":2048}]}`)
		case "GetAutoSnapshots":
			_, _ = io.WriteString(w, `{"autoSnapshots":[{"date":"2026-11-30","status":"Success"}]}`)
		case "GetInstanceSnapshots":
			_, _ = io.WriteString(w, `{"instanceSnapshots":[]}`)
		default:
			_, _ = io.WriteString(w, `{"metricData":[{"sum":1000000000000}]}`)
		}
	}))
	defer api.Close()
	app.lightsail = lightsail.NewInventory(&lightsail.Client{Region: "eu-north-1", Endpoint: api.URL + "/",
		Credentials: lightsail.Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}})
	if page := getPage(app, cookie, "/?agent=node%4001"); !strings.Contains(page, "betöltése folyamatban") {
		t.Error("before the first refresh the block must say it is loading")
	}
	if err := app.lightsail.Refresh(ctx, now); err != nil {
		t.Fatal(err)
	}
	page := getPage(app, cookie, "/?agent=node%4001")
	for _, want := range []string{
		"Gép (AWS Lightsail) · Micro", "Monitor-Stockholm", "fut", "7 USD / hó",
		"2 vCPU · 1 GB RAM · 40 GB SSD", "Ubuntu 24.04 LTS", "eu-north-1a", "13.63.146.213",
		"statikus IP", "belső 172.26.0.127", "/ 2048 GB / hó", "443/tcp · bárhonnan",
		"bekapcsolva, naponta 00:00 UTC · 1 db", `<span class="ok">legutóbbi 2026-11-30 · sikeres</span>`, `class="fill bad"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard misses %q", want)
		}
	}
	if strings.Contains(page, `style="`) {
		t.Error("inline styles break the CSP")
	}
}

package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/lightsail"
	"github.com/broist/check_agent/internal/model"
	"github.com/broist/check_agent/internal/s3backup"
	"github.com/broist/check_agent/internal/storage"
)

// fakeBackupS3 serves one bucket whose newest instance backup can be moved.
type fakeBackupS3 struct {
	mu      sync.Mutex
	latest  string // backup id of the newest complete instance backup
	host    string
	listErr bool
}

func (f *fakeBackupS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/")
	switch {
	case path == "":
		_, _ = fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets>
			<Bucket><Name>acusoft-mentes-acuwall</Name><CreationDate>2026-12-01T00:00:00.000Z</CreationDate><BucketRegion>eu-north-1</BucketRegion></Bucket>
			<Bucket><Name>acusoft-mentes-masik</Name><CreationDate>2026-12-01T00:00:00.000Z</CreationDate><BucketRegion>eu-north-1</BucketRegion></Bucket>
		</Buckets></ListAllMyBucketsResult>`)
	case path == "acusoft-mentes-acuwall":
		if f.listErr {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `<Error><Code>InternalError</Code></Error>`)
			return
		}
		day := f.latest[:4] + "/" + f.latest[4:6] + "/" + f.latest[6:8]
		finished := f.latest[:4] + "-" + f.latest[4:6] + "-" + f.latest[6:8] + "T03:00:00.000Z"
		_, _ = fmt.Fprintf(w, `<ListBucketResult>
			<Contents><Key>peldany/%[1]s/%[2]s/part-001.age</Key><Size>2147483648</Size><LastModified>%[3]s</LastModified><StorageClass>STANDARD_IA</StorageClass></Contents>
			<Contents><Key>peldany/%[1]s/%[2]s/manifest.json</Key><Size>131072</Size><LastModified>%[3]s</LastModified><StorageClass>STANDARD_IA</StorageClass></Contents>
		</ListBucketResult>`, day, f.latest, finished)
	case path == "acusoft-mentes-masik":
		_, _ = fmt.Fprint(w, `<ListBucketResult>
			<Contents><Key>peldany/2026/12/10/20261210T025000Z-eeee5555/manifest.json</Key><Size>100</Size><LastModified>2026-12-10T03:00:00.000Z</LastModified></Contents>
		</ListBucketResult>`)
	case strings.HasPrefix(path, "acusoft-mentes-masik/"):
		_, _ = fmt.Fprint(w, `{"host":"ugyfel-gep","app_version":"1.4.0"}`)
	default:
		_, _ = fmt.Fprintf(w, `{"host":%q,"app_version":"1.5.0"}`, f.host)
	}
}

func backupServer(t *testing.T) (*Server, *http.Cookie, *fakeBackupS3) {
	t.Helper()
	app, _, cookie, _ := notificationServer(t)
	fake := &fakeBackupS3{latest: "20261210T025658Z-bbbb2222", host: "ip-172-26-6-70.eu-north-1.compute.internal"}
	api := httptest.NewServer(fake)
	t.Cleanup(api.Close)
	app.cfg.Backups = config.Backups{Enabled: true, BucketPrefix: "acusoft-mentes-", RefreshInterval: time.Hour, MaxAge: 30 * time.Hour}
	app.backups = s3backup.NewInventory(&s3backup.Client{Region: "eu-north-1", BaseURL: api.URL,
		Credentials: lightsail.Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}}, "acusoft-mentes-")
	if err := app.store.SaveReport(context.Background(), model.Report{AgentID: "node@01", Hostname: "ip-172-26-6-70",
		Sequence: 1, Timestamp: time.Now().UTC(), Memory: model.Memory{TotalBytes: 1 << 30}}); err != nil {
		t.Fatal(err)
	}
	return app, cookie, fake
}

func backupAlerts(t *testing.T, app *Server) []storage.Alert {
	t.Helper()
	active, err := app.store.ActiveAlerts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var result []storage.Alert
	for _, alert := range active {
		if alert.RuleKey == backupRule {
			result = append(result, alert)
		}
	}
	return result
}

func refreshBackups(t *testing.T, app *Server, now time.Time) {
	t.Helper()
	_ = app.backups.Refresh(context.Background(), now)
	if err := app.evaluateBackups(context.Background(), now); err != nil {
		t.Fatal(err)
	}
}

func TestStaleBackupRaisesAndResolvesCriticalAlert(t *testing.T) {
	app, _, fake := backupServer(t)
	// 5 hours after the backup: fresh, no alert.
	refreshBackups(t, app, time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC))
	if alerts := backupAlerts(t, app); len(alerts) != 0 {
		t.Fatalf("fresh backup raised %+v", alerts)
	}
	// 31 hours later the same backup is too old: critical, firing at once.
	refreshBackups(t, app, time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	alerts := backupAlerts(t, app)
	if len(alerts) != 1 || alerts[0].AgentID != "node@01" || alerts[0].Resource != "acusoft-mentes-acuwall/peldany" ||
		alerts[0].Severity != "critical" || alerts[0].State != "firing" || alerts[0].Value != 31 || alerts[0].Threshold != 30 {
		t.Fatalf("stale alerts = %+v", alerts)
	}
	// An S3 failure neither resolves nor re-raises it.
	fake.mu.Lock()
	fake.listErr = true
	fake.mu.Unlock()
	refreshBackups(t, app, time.Date(2026, 12, 11, 11, 0, 0, 0, time.UTC))
	if alerts := backupAlerts(t, app); len(alerts) != 1 {
		t.Fatalf("listing error changed the alert: %+v", alerts)
	}
	// A new backup resolves it.
	fake.mu.Lock()
	fake.listErr, fake.latest = false, "20261211T120000Z-ffff6666"
	fake.mu.Unlock()
	refreshBackups(t, app, time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC))
	if alerts := backupAlerts(t, app); len(alerts) != 0 {
		t.Fatalf("new backup did not resolve: %+v", alerts)
	}
}

func TestBackupOfUnwatchedMachineNeverAlerts(t *testing.T) {
	app, cookie, fake := backupServer(t)
	fake.host = "masik-gep"
	refreshBackups(t, app, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if alerts := backupAlerts(t, app); len(alerts) != 0 {
		t.Fatalf("unwatched machine alerted: %+v", alerts)
	}
	// The explicit mapping makes it watched.
	app.cfg.Backups.Agents = map[string]string{"acusoft-mentes-acuwall/peldany": "node@01"}
	refreshBackups(t, app, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if alerts := backupAlerts(t, app); len(alerts) != 1 {
		t.Fatalf("configured series did not alert: %+v", alerts)
	}
	_ = cookie
}

func TestBackupBlocksOnDashboardAndCostsPage(t *testing.T) {
	app, cookie, _ := backupServer(t)
	app.cfg.Costs = config.Costs{Enabled: true, Months: 3}
	app.costs.api.Credentials = lightsail.Credentials{AccessKeyID: "AKIATEST", SecretAccessKey: "secret"}
	if page := getPage(app, cookie, "/koltsegek"); !strings.Contains(page, "Az S3-adatok betöltése folyamatban.") {
		t.Error("costs page must say the S3 data is loading before the first refresh")
	}
	now := time.Now().UTC()
	if err := app.backups.Refresh(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	page := getPage(app, cookie, "/?agent=node%4001")
	for _, want := range []string{
		"Gépen kívüli mentés (S3)", "AcuSoft-példány", "acusoft-mentes-acuwall", "Legutóbbi teljes mentés",
		"programverzió 1.5.0", "1 db · 2.0 GiB",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard misses %q", want)
		}
	}
	costs := getPage(app, cookie, "/koltsegek")
	for _, want := range []string{
		"Gépen kívüli mentések (S3)", "acusoft-mentes-acuwall", "acusoft-mentes-masik", "Standard-IA",
		"gép: node@01", "nem figyelt gép: ugyfel-gep", "Amazon Simple Storage Service",
	} {
		if !strings.Contains(costs, want) {
			t.Errorf("costs page misses %q", want)
		}
	}
	if strings.Contains(page+costs, `style="`) {
		t.Error("inline styles break the CSP")
	}
}

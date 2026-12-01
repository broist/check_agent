package storage

import (
	"context"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/model"
)

func TestMaintainAggregatesAndRetainsMetrics(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.SyncAgents(ctx, []config.AgentToken{{AgentID: "node-01", Hash: "test-hash"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour).Add(30 * time.Minute)
	oldHour := now.Add(-8 * 24 * time.Hour).Truncate(time.Hour)
	reports := []model.Report{
		{AgentID: "node-01", Timestamp: oldHour.Add(10 * time.Minute), Sequence: 1, CPUPercent: 20, Memory: model.Memory{UsedPercent: 40}},
		{AgentID: "node-01", Timestamp: oldHour.Add(20 * time.Minute), Sequence: 2, CPUPercent: 40, Memory: model.Memory{UsedPercent: 60}},
		{AgentID: "node-01", Timestamp: now.Add(-30 * time.Minute), Sequence: 3, CPUPercent: 10, Memory: model.Memory{UsedPercent: 25}},
	}
	for _, report := range reports {
		if err := store.SaveReport(ctx, report); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Maintain(ctx, now, 7*24*time.Hour, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	points, err := store.History(ctx, "node-01", now.Add(-30*24*time.Hour), 7*24*time.Hour, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 {
		t.Fatalf("got %d history points, want hourly aggregate plus recent raw point: %+v", len(points), points)
	}
	if math.Abs(points[0].CPUPercent-30) > 0.001 ||
		math.Abs(points[0].MemoryPercent-50) > 0.001 || points[0].Samples != 2 {
		t.Fatalf("unexpected hourly aggregate: %+v", points[0])
	}
	if points[1].CPUPercent != 10 || points[1].Samples != 1 {
		t.Fatalf("unexpected recent raw point: %+v", points[1])
	}
	latest, err := store.LatestReports(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 1 || latest[0].Sequence != 3 {
		t.Fatalf("raw retention did not remove old reports: %+v", latest)
	}
}

func TestDownsampleUsesSampleWeights(t *testing.T) {
	points := []HistoryPoint{
		{Timestamp: time.Unix(1, 0), CPUPercent: 10, MemoryPercent: 20, Samples: 1},
		{Timestamp: time.Unix(2, 0), CPUPercent: 30, MemoryPercent: 40, Samples: 3},
	}
	got := downsample(points, 1)
	if len(got) != 1 || math.Abs(got[0].CPUPercent-25) > 0.001 ||
		math.Abs(got[0].MemoryPercent-35) > 0.001 || got[0].Samples != 4 {
		t.Fatalf("unexpected weighted downsample: %+v", got)
	}
}

func TestMaintainDeletesInBatchesAndOnlyAggregatesCompleteHours(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.SyncAgents(ctx, []config.AgentToken{
		{AgentID: "node-01", Hash: "a"}, {AgentID: "node-02", Hash: "b"},
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour).Add(9 * time.Minute)
	rawRetention := 7 * 24 * time.Hour
	deleteBefore := now.Add(-rawRetention).Truncate(time.Hour)
	expiredHour := deleteBefore.Add(-time.Hour)
	// More expired rows than one delete batch, spread over one hour.
	expired := maintenanceDeleteBatch*2 + 7
	sequence := uint64(0)
	for i := 0; i < expired; i++ {
		sequence++
		at := expiredHour.Add(time.Duration(i) * time.Hour / time.Duration(expired))
		if err := store.SaveReport(ctx, model.Report{AgentID: "node-01", Timestamp: at,
			Sequence: sequence, CPUPercent: 50, Memory: model.Memory{UsedPercent: 50}}); err != nil {
			t.Fatal(err)
		}
	}
	// The hour the raw cutoff is inside: kept raw, but aggregated in advance.
	sequence++
	if err := store.SaveReport(ctx, model.Report{AgentID: "node-01",
		Timestamp: deleteBefore.Add(30 * time.Minute), Sequence: sequence,
		CPUPercent: 80, Memory: model.Memory{UsedPercent: 10}}); err != nil {
		t.Fatal(err)
	}
	// Current hour: must not be aggregated.
	if err := store.SaveReport(ctx, model.Report{AgentID: "node-02",
		Timestamp: now.Add(-time.Minute), Sequence: 1, CPUPercent: 5}); err != nil {
		t.Fatal(err)
	}
	if err := store.Maintain(ctx, now, rawRetention, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := store.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM reports").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 2 {
		t.Fatalf("got %d raw reports, want 2", remaining)
	}
	rows, err := store.db.QueryContext(ctx, "SELECT agent_id, hour_start, cpu_avg, samples FROM hourly_metrics ORDER BY agent_id, hour_start")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type aggregate struct {
		agent, hour string
		cpu         float64
		samples     int64
	}
	var got []aggregate
	for rows.Next() {
		var item aggregate
		if err := rows.Scan(&item.agent, &item.hour, &item.cpu, &item.samples); err != nil {
			t.Fatal(err)
		}
		got = append(got, item)
	}
	want := []aggregate{
		{"node-01", expiredHour.Format(time.RFC3339), 50, int64(expired)},
		{"node-01", deleteBefore.Format(time.RFC3339), 80, 1},
	}
	if len(got) != len(want) {
		t.Fatalf("got aggregates %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("aggregate %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestMetricsIndexCoversMetricQueries(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	created, err := store.EnsureMetricsIndex(ctx)
	if err != nil || !created {
		t.Fatalf("first EnsureMetricsIndex = %v, %v; want created", created, err)
	}
	created, err = store.EnsureMetricsIndex(ctx)
	if err != nil || created {
		t.Fatalf("second EnsureMetricsIndex = %v, %v; want no-op", created, err)
	}
	queries := map[string]string{
		"chart buckets": `SELECT CAST(strftime('%s', measured_at) AS INTEGER) / 300 AS bucket,
			MAX(cpu_percent), AVG(memory_percent), COUNT(*)
			FROM reports WHERE agent_id='a' AND measured_at>='x' GROUP BY bucket`,
		"raw history": `SELECT measured_at, cpu_percent, memory_percent
			FROM reports WHERE agent_id='a' AND measured_at>='x' ORDER BY measured_at`,
		"batch delete": `SELECT id FROM reports WHERE agent_id='a' AND measured_at<'x' LIMIT 500`,
	}
	for name, query := range queries {
		rows, err := store.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		joined := strings.Join(plan, "; ")
		if !strings.Contains(joined, "COVERING INDEX "+metricsIndex) {
			t.Errorf("%s does not use the covering metrics index: %s", name, joined)
		}
	}
}

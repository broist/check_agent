package server

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/broist/check_agent/internal/model"
	"github.com/broist/check_agent/internal/s3backup"
	"github.com/broist/check_agent/internal/storage"
)

const backupRule = "backup_stale"

// backupView is the "Gépen kívüli mentés (S3)" block of the detail panel.
type backupView struct {
	Error   string
	Stale   string
	Updated time.Time
	Items   []backupItem
}

type backupItem struct {
	Bucket, Region, Kind string
	Last, Age, Level     string
	Count, Incomplete    int
	Size, BucketSize     string
	AppVersion           string
	Pending              string
	ManifestError        string
}

// costBackups is the "Gépen kívüli mentések (S3)" section of the costs page.
type costBackups struct {
	Error, Stale string
	Updated      time.Time
	Prefix       string
	Total        string
	Objects      int
	Buckets      []costBucket
}

type costBucket struct {
	Name, Region, Size, Classes, Error string
	Objects                            int
	Series                             []costSeries
}

type costSeries struct {
	Kind, Last, Age, Level, Size string
	Machine, Host, AppVersion    string
	Count, Incomplete            int
	Watched                      bool
	ManifestError                string
}

func (s *Server) runBackups(ctx context.Context) {
	if !s.backups.Enabled() {
		return
	}
	refresh := func() {
		refreshCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		now := time.Now()
		if err := s.backups.Refresh(refreshCtx, now); err != nil && ctx.Err() == nil {
			s.logger.Error("s3 backup inventory refresh failed", "error", err)
		}
		if err := s.evaluateBackups(refreshCtx, now); err != nil && ctx.Err() == nil {
			s.logger.Error("backup alert evaluation failed", "error", err)
		}
	}
	refresh()
	ticker := time.NewTicker(s.cfg.Backups.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

// backupOwners maps each series ("bucket/kind") to the agent whose machine
// made its backups: the configured agent, else the agent whose hostname is
// the host in the newest manifest.
func (s *Server) backupOwners(buckets []s3backup.Bucket, reports []model.Report) map[string]string {
	owners := map[string]string{}
	for _, bucket := range buckets {
		for _, series := range bucket.Series {
			if agent := s.configuredBackupAgent(series.Bucket, series.Kind); agent != "" {
				owners[series.Key()] = agent
				continue
			}
			if series.Host == "" {
				continue
			}
			for _, report := range reports {
				if s3backup.HostMatches(series.Host, report.Hostname) {
					owners[series.Key()] = report.AgentID
					break
				}
			}
		}
	}
	return owners
}

func (s *Server) configuredBackupAgent(bucket, kind string) string {
	if agent := s.cfg.Backups.Agents[bucket+"/"+kind]; agent != "" {
		return agent
	}
	return s.cfg.Backups.Agents[bucket]
}

// evaluateBackups raises backup_stale on the machine of every series whose
// newest complete backup is older than max_age, and resolves the alerts of
// series that are fresh again or gone. A failed refresh changes nothing: an
// S3 outage must not look like a recovered (or a missed) backup.
func (s *Server) evaluateBackups(ctx context.Context, now time.Time) error {
	buckets, updated, err := s.backups.State()
	if updated.IsZero() || err != nil {
		return nil
	}
	reports, err := s.store.LatestReports(ctx)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, report := range reports {
		known[report.AgentID] = true
	}
	owners := s.backupOwners(buckets, reports)
	maxAge := s.cfg.Backups.MaxAge.Hours()
	seen := map[string]bool{}
	failed := map[string]bool{}
	apply := func(agent, resource string, value float64, violated bool) error {
		if !known[agent] {
			return nil
		}
		seen[agent+"\x00"+resource] = true
		_, err := s.store.ApplyRule(ctx, storage.RuleEvaluation{
			AgentID: agent, RuleKey: backupRule, Resource: resource, Severity: "critical",
			Value: value, Threshold: maxAge, Violated: violated,
		}, now)
		return err
	}
	for _, bucket := range buckets {
		if bucket.Error != "" {
			failed[bucket.Name] = true
			continue
		}
		kinds := map[string]bool{}
		for _, series := range bucket.Series {
			kinds[series.Kind] = true
			agent := owners[series.Key()]
			if agent == "" {
				continue
			}
			value, violated := backupAge(series.Latest, bucket.Created, now, maxAge)
			if err := apply(agent, series.Key(), value, violated); err != nil {
				return err
			}
		}
		// A configured bucket that has no backup at all yet.
		for key, agent := range s.cfg.Backups.Agents {
			name, kind, _ := strings.Cut(key, "/")
			if name != bucket.Name {
				continue
			}
			if kind == "" {
				kind = "peldany"
				if len(bucket.Series) > 0 {
					continue
				}
			}
			if kinds[kind] {
				continue
			}
			value, violated := backupAge(nil, bucket.Created, now, maxAge)
			if err := apply(agent, bucket.Name+"/"+kind, value, violated); err != nil {
				return err
			}
		}
	}
	active, err := s.store.ActiveAlerts(ctx)
	if err != nil {
		return err
	}
	for _, alert := range active {
		if alert.RuleKey != backupRule || seen[alert.AgentID+"\x00"+alert.Resource] {
			continue
		}
		if name, _, _ := strings.Cut(alert.Resource, "/"); failed[name] {
			continue
		}
		if _, err := s.store.ApplyRule(ctx, storage.RuleEvaluation{
			AgentID: alert.AgentID, RuleKey: backupRule, Resource: alert.Resource,
			Severity: alert.Severity, Threshold: alert.Threshold,
		}, now); err != nil {
			return err
		}
	}
	select {
	case s.notifyWake <- struct{}{}:
	default:
	}
	return nil
}

// backupAge is the age in hours of the newest complete backup, or -1 when
// there is none (violated once the bucket itself is older than the limit).
func backupAge(latest *s3backup.Backup, bucketCreated, now time.Time, maxAge float64) (float64, bool) {
	if latest == nil {
		return -1, bucketCreated.IsZero() || now.Sub(bucketCreated).Hours() > maxAge
	}
	at := latest.Finished
	if at.IsZero() {
		at = latest.Started
	}
	age := math.Max(0, now.Sub(at).Hours())
	return age, age > maxAge
}

// backupsFor builds the backup block of one agent: the series made by it.
func (s *Server) backupsFor(view *serverView, reports []model.Report, now time.Time) *backupView {
	if !s.backups.Enabled() {
		return nil
	}
	buckets, updated, err := s.backups.State()
	if updated.IsZero() {
		if err != nil {
			return &backupView{Error: "Az S3-mentések nem olvashatók: " + lightsailError(err)}
		}
		return nil
	}
	owners := s.backupOwners(buckets, reports)
	result := &backupView{Updated: updated}
	if err != nil {
		result.Stale = "Az utolsó frissítés nem sikerült (" + lightsailError(err) + "), az adatok korábbiak."
	}
	for _, bucket := range buckets {
		for _, series := range bucket.Series {
			if owners[series.Key()] != view.AgentID {
				continue
			}
			item := backupItem{Bucket: bucket.Name, Region: bucket.Region, Kind: backupKind(series.Kind),
				Count: series.Count, Incomplete: series.Incomplete, Size: formatBytes(uint64(series.Bytes)),
				BucketSize: formatBytes(uint64(bucket.Bytes)), AppVersion: series.AppVersion,
				ManifestError: series.ManifestError}
			item.Last, item.Age, item.Level = s.backupFreshness(series.Latest, now)
			if series.Pending != nil {
				item.Pending = "folyamatban / hiányos: " + series.Pending.ID
			}
			result.Items = append(result.Items, item)
		}
	}
	if len(result.Items) == 0 && result.Stale == "" {
		return nil
	}
	return result
}

func (s *Server) backupFreshness(latest *s3backup.Backup, now time.Time) (last, age, level string) {
	if latest == nil {
		return "", "", "bad"
	}
	at := latest.Finished
	if at.IsZero() {
		at = latest.Started
	}
	hours, violated := backupAge(latest, time.Time{}, now, s.cfg.Backups.MaxAge.Hours())
	level = "ok"
	if violated {
		level = "bad"
	}
	return clock(at, now), hoursLabel(hours), level
}

// costBackups lists every backup bucket on the costs page.
func (s *Server) costBackups(ctx context.Context, now time.Time) *costBackups {
	if !s.backups.Enabled() {
		return nil
	}
	result := &costBackups{Prefix: s.backups.Prefix()}
	buckets, updated, err := s.backups.State()
	if updated.IsZero() {
		if err != nil {
			result.Error = "Az S3-mentések nem olvashatók: " + lightsailError(err)
		} else {
			result.Error = "Az S3-adatok betöltése folyamatban."
		}
		return result
	}
	if err != nil {
		result.Stale = "Az utolsó frissítés nem sikerült (" + lightsailError(err) + "), az adatok korábbiak."
	}
	result.Updated = updated
	reports, _ := s.store.LatestReports(ctx)
	labels, _ := s.store.AgentLabels(ctx)
	owners := s.backupOwners(buckets, reports)
	total := int64(0)
	for _, bucket := range buckets {
		item := costBucket{Name: bucket.Name, Region: bucket.Region, Error: bucket.Error,
			Objects: bucket.Objects, Size: formatBytes(uint64(bucket.Bytes))}
		total += bucket.Bytes
		result.Objects += bucket.Objects
		var classes []string
		for _, class := range bucket.Classes {
			classes = append(classes, storageClass(class.Class)+" "+formatBytes(uint64(class.Bytes)))
		}
		item.Classes = strings.Join(classes, " · ")
		for _, series := range bucket.Series {
			row := costSeries{Kind: backupKind(series.Kind), Count: series.Count, Incomplete: series.Incomplete,
				Size: formatBytes(uint64(series.Bytes)), Host: series.Host, AppVersion: series.AppVersion,
				ManifestError: series.ManifestError}
			row.Last, row.Age, row.Level = s.backupFreshness(series.Latest, now)
			if agent := owners[series.Key()]; agent != "" {
				row.Watched = true
				row.Machine = agent
				if label, ok := labels[agent]; ok && label.DisplayName != "" {
					row.Machine = label.DisplayName + " (" + agent + ")"
				}
			}
			item.Series = append(item.Series, row)
		}
		result.Buckets = append(result.Buckets, item)
	}
	sort.SliceStable(result.Buckets, func(i, j int) bool { return result.Buckets[i].Name < result.Buckets[j].Name })
	result.Total = formatBytes(uint64(total))
	return result
}

func backupKind(kind string) string {
	switch kind {
	case "peldany":
		return "AcuSoft-példány"
	case "licenckiado":
		return "Licenckiadó"
	}
	return kind
}

func storageClass(class string) string {
	switch class {
	case "STANDARD_IA":
		return "Standard-IA"
	case "STANDARD":
		return "Standard"
	case "GLACIER_IR":
		return "Glacier IR"
	}
	return class
}

func hoursLabel(hours float64) string {
	switch {
	case hours < 1:
		return "kevesebb mint 1 órája"
	case hours < 48:
		return fmt.Sprintf("%.0f órája", math.Floor(hours))
	default:
		days := int(hours) / 24
		return fmt.Sprintf("%d napja %d órája", days, int(hours)%24)
	}
}

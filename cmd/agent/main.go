package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/broist/check_agent/internal/agent"
	"github.com/broist/check_agent/internal/checks"
	"github.com/broist/check_agent/internal/collector"
	"github.com/broist/check_agent/internal/config"
	"github.com/broist/check_agent/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "trivy-summary" {
		os.Exit(runTrivySummary(os.Args[2:], os.Stderr))
	}
	configPath := flag.String("config", "/etc/monitorozo/agent.yaml", "configuration file")
	showVersion := flag.Bool("version", false, "print version information")
	flag.Parse()
	if *showVersion {
		fmt.Printf("monitorozo-agent %s commit=%s built=%s\n",
			version.Version, version.Commit, version.BuildTime)
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.LoadAgent(*configPath)
	if err != nil {
		logger.Error("configuration failed", "error", err)
		os.Exit(1)
	}
	metrics, err := collector.NewWithPaths(cfg.IncludeFSTypes, collector.Paths{
		ProcRoot: cfg.ProcRoot, SysRoot: cfg.SysRoot,
		HostRoot: cfg.HostRoot, MountInfoPath: cfg.MountInfoPath,
	})
	if err != nil {
		logger.Error("collector initialization failed", "error", err)
		os.Exit(1)
	}
	sequence, err := agent.NewSequence(cfg.StateFile)
	if err != nil {
		logger.Error("sequence initialization failed", "error", err)
		os.Exit(1)
	}
	runtimeChecks := checks.New(cfg)
	security := checks.NewSecurity(cfg)
	appHealth := checks.NewAppHealth(cfg)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	spool, err := agent.NewSpool(cfg.SpoolDirectory, cfg.QueueSize)
	if err != nil {
		logger.Error("spool initialization failed", "error", err)
		os.Exit(1)
	}
	sender := agent.NewSender(cfg.ServerURL, cfg.Token, cfg.RequestTimeout)
	var senderWait sync.WaitGroup
	senderWait.Add(1)
	go func() {
		defer senderWait.Done()
		sender.Run(ctx, spool, func(err error) {
			logger.Error("delivery failed", "error", err)
		})
	}()

	// Package checks run on their own (hourly) schedule so a slow apt-check
	// never delays the regular report cycle.
	var securityWait sync.WaitGroup
	securityWait.Add(1)
	go func() {
		defer securityWait.Done()
		security.Run(ctx)
	}()

	// Application health endpoints are polled on their own interval too; the
	// reports carry the latest cached result of each.
	appHealth.RefreshAll(ctx)
	var appHealthWait sync.WaitGroup
	appHealthWait.Add(1)
	go func() {
		defer appHealthWait.Done()
		appHealth.Run(ctx)
	}()

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	logger.Info("agent started", "agent_id", cfg.AgentID, "interval", cfg.Interval)
	collect := func() {
		report, err := metrics.Collect()
		if err != nil {
			logger.Error("collection failed", "error", err)
			return
		}
		report.AgentID = cfg.AgentID
		report.Services, report.Docker, report.HTTPChecks, report.TCPChecks =
			runtimeChecks.Collect(ctx)
		report.Packages = security.Packages()
		report.Vulnerabilities = security.Vulnerabilities()
		report.AppHealth = appHealth.Latest()
		report.Sequence, err = sequence.Next()
		if err != nil {
			logger.Error("sequence update failed", "error", err)
			return
		}
		dropped, err := spool.Enqueue(report)
		if err != nil {
			logger.Error("report buffering failed", "error", err)
			return
		}
		if dropped > 0 {
			logger.Warn("report spool full; oldest reports dropped", "count", dropped)
		}
	}
	collect()
	for {
		select {
		case <-ctx.Done():
			senderWait.Wait()
			securityWait.Wait()
			appHealthWait.Wait()
			logger.Info("agent stopped")
			return
		case <-ticker.C:
			collect()
		}
	}
}

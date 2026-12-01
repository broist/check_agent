package lightsail

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Machine is one Lightsail instance with its bundle, snapshots and the
// current month's data transfer.
type Machine struct {
	Instance  Instance
	Bundle    *Bundle
	Snapshots []Snapshot // newest first
	// Current calendar month, bytes. TransferError is set when the metric
	// could not be read (the rest of the machine data is still valid).
	TransferIn, TransferOut float64
	TransferError           string
	SnapshotError           string
	// Automatic daily snapshots (only read when the add-on is enabled),
	// newest first.
	AutoSnapshots     []AutoSnapshotDetail
	AutoSnapshotError string
}

// Inventory keeps the latest Lightsail inventory in memory. It is safe for
// concurrent use.
type Inventory struct {
	client *Client

	mu       sync.RWMutex
	machines []Machine
	updated  time.Time
	lastErr  error
}

func NewInventory(client *Client) *Inventory {
	return &Inventory{client: client}
}

// Enabled reports whether credentials are configured at all.
func (inv *Inventory) Enabled() bool {
	return inv != nil && inv.client != nil && inv.client.Credentials.Valid()
}

// Region is the Lightsail region the inventory reads.
func (inv *Inventory) Region() string {
	if inv == nil || inv.client == nil {
		return ""
	}
	return inv.client.Region
}

// State returns the machines of the last successful refresh, its time and
// the error of the latest refresh attempt (nil when it succeeded).
func (inv *Inventory) State() ([]Machine, time.Time, error) {
	if inv == nil {
		return nil, time.Time{}, nil
	}
	inv.mu.RLock()
	defer inv.mu.RUnlock()
	return inv.machines, inv.updated, inv.lastErr
}

// Refresh reads instances, bundles, snapshots and transfer usage. A failure
// of the optional parts (snapshots, transfer metrics) is recorded on the
// machines instead of failing the refresh.
func (inv *Inventory) Refresh(ctx context.Context, now time.Time) error {
	if !inv.Enabled() {
		return errors.New("lightsail: no AWS credentials")
	}
	machines, err := inv.collect(ctx, now)
	inv.mu.Lock()
	defer inv.mu.Unlock()
	inv.lastErr = err
	if err == nil {
		inv.machines, inv.updated = machines, now
	}
	return err
}

func (inv *Inventory) collect(ctx context.Context, now time.Time) ([]Machine, error) {
	instances, err := inv.client.GetInstances(ctx)
	if err != nil {
		return nil, err
	}
	bundles, err := inv.client.GetBundles(ctx)
	if err != nil {
		return nil, err
	}
	byBundle := make(map[string]Bundle, len(bundles))
	for _, bundle := range bundles {
		byBundle[bundle.BundleID] = bundle
	}
	snapshots, snapshotErr := inv.client.GetInstanceSnapshots(ctx)
	byInstance := map[string][]Snapshot{}
	for _, snapshot := range snapshots {
		byInstance[snapshot.FromInstanceName] = append(byInstance[snapshot.FromInstanceName], snapshot)
	}

	machines := make([]Machine, 0, len(instances))
	for _, instance := range instances {
		machine := Machine{Instance: instance}
		SortPorts(machine.Instance.Networking.Ports)
		if bundle, ok := byBundle[instance.BundleID]; ok {
			machine.Bundle = &bundle
		}
		if snapshotErr != nil {
			machine.SnapshotError = shortError(snapshotErr)
		} else {
			list := byInstance[instance.Name]
			sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created.Time) })
			machine.Snapshots = list
		}
		if addOn, ok := instance.AutoSnapshot(); ok && addOn.Status != "Disabled" {
			auto, err := inv.client.GetAutoSnapshots(ctx, instance.Name)
			if err != nil {
				machine.AutoSnapshotError = shortError(err)
			} else {
				sort.Slice(auto, func(i, j int) bool { return auto[i].Date > auto[j].Date })
				machine.AutoSnapshots = auto
			}
		}
		in, out, err := inv.client.MonthTransferBytes(ctx, instance.Name, now)
		if err != nil {
			machine.TransferError = shortError(err)
		} else {
			machine.TransferIn, machine.TransferOut = in, out
		}
		machines = append(machines, machine)
	}
	sort.Slice(machines, func(i, j int) bool { return machines[i].Instance.Name < machines[j].Instance.Name })
	return machines, nil
}

func shortError(err error) string {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Code != "" {
		return apiErr.Code
	}
	return err.Error()
}

// MatchHints are what the server knows about an agent to find its instance.
type MatchHints struct {
	InstanceName string // explicit mapping from the configuration
	Hostname     string // e.g. ip-172-26-0-127 (Lightsail default hostname)
	ClientIP     string // public address the agent's reports come from
}

// Match finds the machine of an agent: by the configured instance name, then
// by the private IP in a Lightsail-style hostname, then by the public IP the
// agent's reports arrive from.
func Match(machines []Machine, hints MatchHints) (Machine, bool) {
	if hints.InstanceName != "" {
		for _, machine := range machines {
			if machine.Instance.Name == hints.InstanceName {
				return machine, true
			}
		}
		return Machine{}, false
	}
	if ip := privateIPFromHostname(hints.Hostname); ip != "" {
		for _, machine := range machines {
			if machine.Instance.PrivateIP == ip {
				return machine, true
			}
		}
	}
	if hints.Hostname != "" {
		for _, machine := range machines {
			if strings.EqualFold(machine.Instance.Name, hints.Hostname) {
				return machine, true
			}
		}
	}
	if hints.ClientIP != "" {
		for _, machine := range machines {
			if machine.Instance.PublicIP == hints.ClientIP {
				return machine, true
			}
		}
	}
	return Machine{}, false
}

// privateIPFromHostname turns "ip-172-26-0-127" into "172.26.0.127".
func privateIPFromHostname(hostname string) string {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if index := strings.IndexByte(hostname, '.'); index >= 0 {
		hostname = hostname[:index]
	}
	rest, ok := strings.CutPrefix(hostname, "ip-")
	if !ok {
		return ""
	}
	parts := strings.Split(rest, "-")
	if len(parts) != 4 {
		return ""
	}
	for _, part := range parts {
		if part == "" || len(part) > 3 || strings.Trim(part, "0123456789") != "" {
			return ""
		}
	}
	return strings.Join(parts, ".")
}

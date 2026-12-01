package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/broist/check_agent/internal/lightsail"
)

// awsView is the "Gép (AWS Lightsail)" block of the detail panel.
type awsView struct {
	Error   string // why there is no data (shown instead of the block)
	Stale   string // last refresh failed; data shown is from Updated
	Updated time.Time

	Name, State, Zone, Blueprint string
	BundleName, BundleID         string
	InstanceType, Price          string
	CPU                          int
	RAM, Disk                    string
	Disks                        []string

	TransferAllowance string
	TransferUsed      string
	TransferDetail    string
	TransferPercent   float64
	TransferLevel     string
	TransferError     string

	PublicIP, PrivateIP, IPv6 string
	StaticIP                  bool
	Ports                     []string

	SnapshotCount int
	LastSnapshot  time.Time
	SnapshotError string

	// Automatic daily snapshot add-on.
	AutoEnabled             bool
	AutoTime                string // "00:00 UTC"
	AutoCount               int
	AutoLast, AutoLastState string
	AutoLevel               string // ok / warn / bad
	AutoError               string

	Created          time.Time
	SSHKey, Username string
	Tags             []string
}

func (s *Server) runLightsail(ctx context.Context) {
	if !s.lightsail.Enabled() {
		return
	}
	refresh := func() {
		refreshCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if err := s.lightsail.Refresh(refreshCtx, time.Now()); err != nil && ctx.Err() == nil {
			s.logger.Error("lightsail inventory refresh failed", "error", err)
		}
	}
	refresh()
	ticker := time.NewTicker(s.cfg.Lightsail.RefreshInterval)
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

// awsFor builds the Lightsail block of one agent, or nil when no AWS
// credentials are configured.
func (s *Server) awsFor(view *serverView) *awsView {
	if !s.lightsail.Enabled() {
		return nil
	}
	machines, updated, err := s.lightsail.State()
	if updated.IsZero() {
		if err != nil {
			return &awsView{Error: "Az AWS-adatok nem olvashatók: " + lightsailError(err)}
		}
		return &awsView{Error: "Az AWS-adatok betöltése folyamatban."}
	}
	machine, ok := lightsail.Match(machines, lightsail.MatchHints{
		InstanceName: s.cfg.Lightsail.Instances[view.AgentID],
		Hostname:     view.Hostname,
		ClientIP:     s.contacts.ip(view.AgentID),
	})
	if !ok {
		return &awsView{Error: "Ehhez a géphez nem található Lightsail-példány a(z) " +
			s.lightsail.Region() + " régióban.", Updated: updated}
	}
	result := buildAWSView(machine, updated)
	if err != nil {
		result.Stale = "Az utolsó frissítés nem sikerült (" + lightsailError(err) + "), az adatok korábbiak."
	}
	return &result
}

func buildAWSView(machine lightsail.Machine, updated time.Time) awsView {
	instance := machine.Instance
	view := awsView{
		Updated: updated, Name: instance.Name, State: instanceState(instance.State.Name),
		Zone: instance.Location.AvailabilityZone, Blueprint: instance.BlueprintName,
		BundleID: instance.BundleID, CPU: instance.Hardware.CPUCount,
		RAM:      formatGB(instance.Hardware.RAMSizeGB),
		PublicIP: instance.PublicIP, PrivateIP: instance.PrivateIP, StaticIP: instance.IsStaticIP,
		IPv6: strings.Join(instance.IPv6, ", "), Created: instance.Created.Time,
		SSHKey: instance.SSHKeyName, Username: instance.Username,
		SnapshotError: machine.SnapshotError, TransferError: machine.TransferError,
	}
	if view.Blueprint == "" {
		view.Blueprint = instance.BlueprintID
	}
	totalDisk := 0
	for _, disk := range instance.Hardware.Disks {
		totalDisk += disk.SizeInGB
		label := fmt.Sprintf("%d GB", disk.SizeInGB)
		if disk.IsSystemDisk {
			label += " rendszerlemez"
		} else if disk.Path != "" {
			label += " · " + disk.Path
		}
		view.Disks = append(view.Disks, label)
	}
	allowance := instance.Networking.MonthlyTransfer.GBPerMonthAllocated
	if bundle := machine.Bundle; bundle != nil {
		view.BundleName = bundle.Name
		view.InstanceType = bundle.InstanceType
		if bundle.Price > 0 {
			view.Price = fmt.Sprintf("%s USD / hó", trimFloat(bundle.Price))
		}
		if totalDisk == 0 {
			totalDisk = bundle.DiskSizeGB
		}
		if allowance == 0 {
			allowance = bundle.TransferPerMonthGB
		}
		if view.CPU == 0 {
			view.CPU = bundle.CPUCount
		}
		if instance.Hardware.RAMSizeGB == 0 {
			view.RAM = formatGB(bundle.RAMSizeGB)
		}
	}
	if totalDisk > 0 {
		view.Disk = fmt.Sprintf("%d GB SSD", totalDisk)
	}
	if allowance > 0 {
		view.TransferAllowance = fmt.Sprintf("%d GB / hó", allowance)
	}
	if machine.TransferError == "" {
		used := machine.TransferIn + machine.TransferOut
		view.TransferUsed = formatBytes(uint64(used))
		view.TransferDetail = fmt.Sprintf("be %s · ki %s", formatBytes(uint64(machine.TransferIn)),
			formatBytes(uint64(machine.TransferOut)))
		if allowance > 0 {
			view.TransferPercent = clampPercent(used / (float64(allowance) * 1e9) * 100)
			view.TransferLevel = levelFor(view.TransferPercent, 75, 90)
		}
	}
	for _, port := range instance.Networking.Ports {
		view.Ports = append(view.Ports, portLabel(port))
	}
	view.SnapshotCount = len(machine.Snapshots)
	if len(machine.Snapshots) > 0 {
		view.LastSnapshot = machine.Snapshots[0].Created.Time
	}
	if addOn, ok := instance.AutoSnapshot(); ok && addOn.Status != "Disabled" {
		view.AutoEnabled = true
		if addOn.SnapshotTimeOfDay != "" {
			view.AutoTime = addOn.SnapshotTimeOfDay + " UTC"
		}
		view.AutoError = machine.AutoSnapshotError
		view.AutoCount = len(machine.AutoSnapshots)
		view.AutoLevel = "bad"
		if len(machine.AutoSnapshots) > 0 {
			last := machine.AutoSnapshots[0]
			view.AutoLast, view.AutoLastState = last.Date, autoSnapshotState(last.Status)
			switch last.Status {
			case "Success":
				view.AutoLevel = "ok"
			case "InProgress":
				view.AutoLevel = "warn"
			}
		}
	}
	for _, tag := range instance.Tags {
		if tag.Value == "" {
			view.Tags = append(view.Tags, tag.Key)
		} else {
			view.Tags = append(view.Tags, tag.Key+"="+tag.Value)
		}
	}
	return view
}

func portLabel(port lightsail.Port) string {
	ports := fmt.Sprintf("%d", port.FromPort)
	if port.ToPort != port.FromPort {
		ports = fmt.Sprintf("%d–%d", port.FromPort, port.ToPort)
	}
	if port.Protocol == "all" {
		ports = "minden port"
	} else if port.Protocol != "" {
		ports += "/" + port.Protocol
	}
	sources := append(append([]string(nil), port.CIDRs...), port.IPv6CIDRs...)
	from := strings.Join(sources, ", ")
	switch {
	case from == "":
		from = port.AccessFrom
	case from == "0.0.0.0/0" || from == "0.0.0.0/0, ::/0":
		from = "bárhonnan"
	}
	if from == "" {
		return ports
	}
	return ports + " · " + from
}

func autoSnapshotState(status string) string {
	switch status {
	case "Success":
		return "sikeres"
	case "Failed":
		return "sikertelen"
	case "InProgress":
		return "folyamatban"
	case "NotFound":
		return "nem található"
	}
	return status
}

func instanceState(state string) string {
	switch state {
	case "running":
		return "fut"
	case "stopped":
		return "leállítva"
	case "pending":
		return "indul"
	case "stopping":
		return "leáll"
	case "":
		return "ismeretlen"
	}
	return state
}

func lightsailError(err error) string {
	message := err.Error()
	if strings.Contains(message, "AccessDenied") || strings.Contains(message, "UnrecognizedClient") ||
		strings.Contains(message, "InvalidSignature") {
		return "hozzáférés megtagadva — ellenőrizd a kulcsot és az IAM-szabályzatot (" + message + ")"
	}
	return message
}

func formatGB(value float64) string {
	if value <= 0 {
		return ""
	}
	return trimFloat(value) + " GB"
}

func trimFloat(value float64) string {
	text := fmt.Sprintf("%.2f", value)
	text = strings.TrimRight(strings.TrimRight(text, "0"), ".")
	return strings.Replace(text, ".", ",", 1)
}

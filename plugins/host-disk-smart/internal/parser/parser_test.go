package parser

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseDFSkipsPseudoAndAppliesThresholds(t *testing.T) {
	raw := `Filesystem     Type      1024-blocks      Used Available Capacity Mounted on
udev           devtmpfs      8192000         0   8192000       0% /dev
tmpfs          tmpfs         1638400     20000   1618400       2% /run
overlay        overlay     100000000  96000000   4000000      96% /var/lib/docker/overlay2/abc/merged
/dev/loop0     squashfs       100000    100000         0     100% /snap/core/1
cgroup2        cgroup2             0         0         0        - /sys/fs/cgroup
proc           proc                0         0         0        - /proc
sysfs          sysfs               0         0         0        - /sys
/dev/sda1      ext4        100000000  50000000  50000000      50% /
/dev/sdb1      xfs         100000000  87000000  13000000      87% /data/media pool
/dev/nvme0n1p1 ext4        100000000  96000000   4000000      96% /var/lib/vz
`
	entries, err := ParseDF(raw, 85, 95)
	if err != nil {
		t.Fatalf("ParseDF failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 non-pseudo filesystems, got %d: %+v", len(entries), entries)
	}
	byMount := map[string]FilesystemUsage{}
	for _, e := range entries {
		byMount[e.MountPoint] = e
	}
	if byMount["/"].Health != StatusOK || byMount["/"].UsedPct != 50 {
		t.Fatalf("unexpected / entry: %+v", byMount["/"])
	}
	if byMount["/data/media pool"].Health != StatusWarn || byMount["/data/media pool"].ErrorCode != "disk_usage_warn" {
		t.Fatalf("expected warn for /data/media pool, got %+v", byMount["/data/media pool"])
	}
	if byMount["/var/lib/vz"].Health != StatusError || byMount["/var/lib/vz"].ErrorCode != "disk_usage_crit" {
		t.Fatalf("expected crit for /var/lib/vz, got %+v", byMount["/var/lib/vz"])
	}
}

func TestParseSmartScanWhitelistAndCap(t *testing.T) {
	var lines []string
	// Inject malicious and non-whitelisted entries
	lines = append(lines,
		"/dev/sda -d sat # /dev/sda, ATA device",
		"/dev/sda -d sat # duplicate",
		"/dev/nvme0n1 -d nvme # NVMe",
		"/dev/vda -d scsi",
		"/dev/hda -d ata",
		"/dev/sda;rm -rf / # injection",
		"/dev/sda$(id) # cmdsub",
		"/dev/sda1 # partition rejected",
		"/dev/mapper/pve-root # mapper rejected",
		"/dev/../etc/passwd # traversal rejected",
		"/dev/nvme0 # controller without namespace rejected",
	)
	// Add 35 more valid devices to verify 32-device cap
	for i := 0; i < 35; i++ {
		lines = append(lines, fmt.Sprintf("/dev/nvme%dn1 -d nvme", i+1))
	}

	devs, skipped, truncated := ParseSmartScan(strings.Join(lines, "\n"))
	if len(devs) != MaxSmartDevices {
		t.Fatalf("expected cap at %d devices, got %d", MaxSmartDevices, len(devs))
	}
	if skipped != 6 {
		t.Fatalf("expected 6 skipped non-whitelisted devices, got %d", skipped)
	}
	if !truncated {
		t.Fatalf("expected truncated=true when >32 valid devices")
	}
	for _, d := range devs {
		if !ValidSmartDeviceRe.MatchString(d) {
			t.Fatalf("device %q violated whitelist regex", d)
		}
	}
}

func TestParseSmartDeviceJSON(t *testing.T) {
	t.Run("healthy ATA disk", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "ST8000VN004",
			"device": {"protocol": "ATA"},
			"smart_status": {"passed": true},
			"temperature": {"current": 39},
			"ata_smart_attributes": {"table": [
				{"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": 0}},
				{"id": 197, "name": "Current_Pending_Sector", "raw": {"value": 0}}
			]}
		}`)
		d, err := ParseSmartDeviceJSON("/dev/sda", raw, 55, 65)
		if err != nil {
			t.Fatalf("ParseSmartDeviceJSON failed: %v", err)
		}
		if d.Health != StatusOK || d.TemperatureC == nil || *d.TemperatureC != 39 || d.SmartPassed == nil || !*d.SmartPassed {
			t.Fatalf("unexpected healthy disk: %+v", d)
		}
	})

	t.Run("temp warn and ATA reallocated sectors", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "WDC WD40EFAX",
			"device": {"protocol": "ATA"},
			"smart_status": {"passed": true},
			"temperature": {"current": 57},
			"ata_smart_attributes": {"table": [
				{"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": 4}}
			]}
		}`)
		d, err := ParseSmartDeviceJSON("/dev/sdb", raw, 55, 65)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if d.Health != StatusWarn || d.ErrorCounters["reallocated_sectors"] != 4 {
			t.Fatalf("expected warn with reallocated_sectors=4, got %+v", d)
		}
	})

	t.Run("NVMe crit temp and failed SMART", func(t *testing.T) {
		raw := []byte(`{
			"model_name": "Samsung 990 PRO",
			"device": {"protocol": "NVMe"},
			"smart_status": {"passed": false},
			"nvme_smart_health_information_log": {
				"critical_warning": 1,
				"temperature": 68,
				"percentage_used": 97,
				"media_errors": 3
			}
		}`)
		d, err := ParseSmartDeviceJSON("/dev/nvme0n1", raw, 55, 65)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if d.Health != StatusError || d.ErrorCode != "smart_health_failed" || *d.TemperatureC != 68 {
			t.Fatalf("expected crit error for failing NVMe, got %+v", d)
		}
	})

	t.Run("permission denied JSON degrades to smart_unavailable", func(t *testing.T) {
		raw := []byte(`{
			"smartctl": {
				"exit_status": 2,
				"messages": [{"string": "Smartctl open device: /dev/sda failed: Permission denied", "severity": "error"}]
			}
		}`)
		d, err := ParseSmartDeviceJSON("/dev/sda", raw, 55, 65)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if d.Health != "smart_unavailable" || !d.PermissionDeny {
			t.Fatalf("expected smart_unavailable on permission denied, got %+v", d)
		}
	})

	t.Run("malformed JSON returns error", func(t *testing.T) {
		if _, err := ParseSmartDeviceJSON("/dev/sda", []byte(`{bad json`), 55, 65); err == nil {
			t.Fatalf("expected malformed JSON error")
		}
	})

	t.Run("R1-004 no usable metrics with zero or non-zero exit_status never reports healthy", func(t *testing.T) {
		cases := []struct {
			name       string
			raw        string
			wantHealth string
			wantCode   string
		}{
			{
				name:       "empty JSON object with exit_status 0",
				raw:        `{"model_name":"QEMU HARDDISK","smartctl":{"exit_status":0}}`,
				wantHealth: StatusUnavailable,
				wantCode:   "smart_no_metrics",
			},
			{
				name:       "no metrics with exit_status 2 and no messages",
				raw:        `{"smartctl":{"exit_status":2}}`,
				wantHealth: StatusUnavailable,
				wantCode:   "smart_no_metrics",
			},
			{
				name:       "no metrics with exit_status 4 and message",
				raw:        `{"smartctl":{"exit_status":4,"messages":[{"string":"Read SMART Data failed: scsi error","severity":"error"}]}}`,
				wantHealth: StatusUnavailable,
				wantCode:   "smart_no_metrics",
			},
			{
				name:       "no metrics with exit_status 8 (SMART FAILING bit) escalates to error",
				raw:        `{"model_name":"ST2000DM008","smartctl":{"exit_status":8}}`,
				wantHealth: StatusError,
				wantCode:   "smart_health_failed",
			},
			{
				name:       "valid ATA attributes with exit_status 16 (prefail threshold bit) reports warn",
				raw:        `{"model_name":"ST2000DM008","smartctl":{"exit_status":16},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","raw":{"value":0}}]}}`,
				wantHealth: StatusWarn,
				wantCode:   "smart_prefail_threshold",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				d, err := ParseSmartDeviceJSON("/dev/sda", []byte(tc.raw), 55, 65)
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				if d.Health != tc.wantHealth || d.ErrorCode != tc.wantCode {
					t.Fatalf("got health=%q code=%q, want health=%q code=%q (full=%+v)", d.Health, d.ErrorCode, tc.wantHealth, tc.wantCode, d)
				}
			})
		}
	})
}

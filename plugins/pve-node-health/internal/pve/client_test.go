package pve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/pve-node-health/internal/config"
)

func testCertPool(t *testing.T, srv *httptest.Server) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func TestInspectorHealthyAndTLSValidation(t *testing.T) {
	const tokenID = "monitor@pam!readonly"
	const tokenSecret = "secret-uuid-987654321"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET only, got %s", r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "PVEAPIToken="+tokenID+"="+tokenSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.RequestURI() {
		case "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve-01","status":"online","cpu":0.234,"mem":4294967296,"maxmem":17179869184,"uptime":86400}]}`))
		case "/api2/json/cluster/resources?type=storage":
			_, _ = w.Write([]byte(`{"data":[{"node":"pve-01","storage":"local-lvm","plugintype":"lvmthin","status":"available","disk":500,"maxdisk":1000}]}`))
		case "/api2/json/cluster/tasks":
			payload := map[string]any{
				"data": []map[string]any{
					{"node": "pve-01", "type": "qmstart", "status": "OK", "starttime": now.Add(-1 * time.Hour).Unix(), "endtime": now.Add(-59 * time.Minute).Unix()},
					{"node": "pve-01", "type": "vzdump", "status": "OK", "starttime": now.Add(-6 * time.Hour).Unix(), "endtime": now.Add(-5 * time.Hour).Unix()},
				},
			}
			_ = json.NewEncoder(w).Encode(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	base, err := config.NormalizeBaseURL(srv.URL, 8006)
	if err != nil {
		t.Fatalf("NormalizeBaseURL failed: %v", err)
	}

	// 1) Without trusting the test CA and tls_insecure_skip_verify=false, TLS must fail closed.
	strictIns := NewInspector()
	failRep := strictIns.Inspect(context.Background(), InspectOptions{
		BaseURL:               base,
		TokenID:               tokenID,
		TokenSecret:           tokenSecret,
		TLSInsecureSkipVerify: false,
		StorageWarnPct:        85,
		StorageCritPct:        95,
		BackupMaxAgeHours:     48,
		PerRequestTimeout:     5 * time.Second,
		Now:                   now,
	})
	if failRep.OverallHealth != StatusError {
		t.Fatalf("expected TLS verification failure when untrusted CA, got %+v", failRep)
	}

	// 2) With RootCAs trusted and tls_insecure_skip_verify=false, full healthy check succeeds.
	ins := &Inspector{RootCAs: testCertPool(t, srv)}
	rep := ins.Inspect(context.Background(), InspectOptions{
		BaseURL:               base,
		TokenID:               tokenID,
		TokenSecret:           tokenSecret,
		TLSInsecureSkipVerify: false,
		StorageWarnPct:        85,
		StorageCritPct:        95,
		BackupMaxAgeHours:     48,
		PerRequestTimeout:     5 * time.Second,
		Now:                   now,
	})
	if rep.OverallHealth != StatusOK {
		t.Fatalf("expected healthy report, got %+v", rep)
	}
	if len(rep.Nodes) != 1 || rep.Nodes[0].CPUPct != 23.4 || rep.Nodes[0].MemPct != 25 {
		t.Fatalf("unexpected node metrics: %+v", rep.Nodes)
	}
	if len(rep.Storages) != 1 || rep.Storages[0].UsedPct != 50 {
		t.Fatalf("unexpected storage metrics: %+v", rep.Storages)
	}
	if rep.Backups.Health != StatusOK || rep.Backups.LastOKAgeHours != 5 {
		t.Fatalf("unexpected backup summary: %+v", rep.Backups)
	}

	// 3) With tls_insecure_skip_verify=true and no RootCAs, self-signed TLS succeeds.
	skipRep := NewInspector().Inspect(context.Background(), InspectOptions{
		BaseURL:               base,
		TokenID:               tokenID,
		TokenSecret:           tokenSecret,
		TLSInsecureSkipVerify: true,
		StorageWarnPct:        85,
		StorageCritPct:        95,
		BackupMaxAgeHours:     48,
		PerRequestTimeout:     5 * time.Second,
		Now:                   now,
	})
	if skipRep.OverallHealth != StatusOK {
		t.Fatalf("expected ok with tls_insecure_skip_verify=true, got %+v", skipRep)
	}
}

func TestInspectorThresholdsAndBackupStates(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		nodesJSON      string
		storageJSON    string
		tasksJSON      string
		maxAgeHours    int
		wantHealth     string
		wantErrorCodes []string
	}{
		{
			name:           "storage warn",
			nodesJSON:      `{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`,
			storageJSON:    `{"data":[{"node":"pve1","storage":"local","status":"available","disk":860,"maxdisk":1000}]}`,
			tasksJSON:      `{"data":[{"node":"pve1","type":"vzdump","status":"OK","starttime":1798880000,"endtime":1798884000}]}`,
			maxAgeHours:    48,
			wantHealth:     StatusWarn,
			wantErrorCodes: []string{"storage_usage_warn"},
		},
		{
			name:           "storage crit",
			nodesJSON:      `{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`,
			storageJSON:    `{"data":[{"node":"pve1","storage":"local","status":"available","disk":960,"maxdisk":1000}]}`,
			tasksJSON:      `{"data":[{"node":"pve1","type":"vzdump","status":"OK","starttime":1798880000,"endtime":1798884000}]}`,
			maxAgeHours:    48,
			wantHealth:     StatusError,
			wantErrorCodes: []string{"storage_usage_crit"},
		},
		{
			name:           "node offline",
			nodesJSON:      `{"data":[{"node":"pve1","status":"offline","cpu":0,"mem":0,"maxmem":1000}]}`,
			storageJSON:    `{"data":[{"node":"pve1","storage":"local","status":"available","disk":100,"maxdisk":1000}]}`,
			tasksJSON:      `{"data":[{"node":"pve1","type":"vzdump","status":"OK","starttime":1798880000,"endtime":1798884000}]}`,
			maxAgeHours:    48,
			wantHealth:     StatusError,
			wantErrorCodes: []string{"node_offline"},
		},
		{
			name:           "latest vzdump failed",
			nodesJSON:      `{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`,
			storageJSON:    `{"data":[{"node":"pve1","storage":"local","status":"available","disk":100,"maxdisk":1000}]}`,
			tasksJSON:      `{"data":[{"node":"pve1","type":"vzdump","status":"ERROR: disk full","starttime":1798880000,"endtime":1798884000}]}`,
			maxAgeHours:    48,
			wantHealth:     StatusError,
			wantErrorCodes: []string{"backup_failed"},
		},
		{
			name:           "backup stale",
			nodesJSON:      `{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`,
			storageJSON:    `{"data":[{"node":"pve1","storage":"local","status":"available","disk":100,"maxdisk":1000}]}`,
			tasksJSON:      `{"data":[{"node":"pve1","type":"vzdump","status":"OK","starttime":1798600000,"endtime":1798601000}]}`,
			maxAgeHours:    48,
			wantHealth:     StatusWarn,
			wantErrorCodes: []string{"backup_stale"},
		},
		{
			name:        "backup stale disabled when max_age=0",
			nodesJSON:   `{"data":[{"node":"pve1","status":"online","cpu":0.1,"mem":100,"maxmem":1000}]}`,
			storageJSON: `{"data":[{"node":"pve1","storage":"local","status":"available","disk":100,"maxdisk":1000}]}`,
			tasksJSON:   `{"data":[]}`,
			maxAgeHours: 0,
			wantHealth:  StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.RequestURI() {
				case "/api2/json/nodes":
					_, _ = w.Write([]byte(tc.nodesJSON))
				case "/api2/json/cluster/resources?type=storage":
					_, _ = w.Write([]byte(tc.storageJSON))
				case "/api2/json/cluster/tasks":
					_, _ = w.Write([]byte(tc.tasksJSON))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			base, _ := config.NormalizeBaseURL(srv.URL, 8006)
			ins := &Inspector{RootCAs: testCertPool(t, srv)}
			rep := ins.Inspect(context.Background(), InspectOptions{
				BaseURL:           base,
				TokenID:           "mon@pam!ro",
				TokenSecret:       "super-secret-token-xyz",
				StorageWarnPct:    85,
				StorageCritPct:    95,
				BackupMaxAgeHours: tc.maxAgeHours,
				PerRequestTimeout: 5 * time.Second,
				Now:               now,
			})
			if rep.OverallHealth != tc.wantHealth {
				t.Fatalf("got health=%s want=%s (report=%+v)", rep.OverallHealth, tc.wantHealth, rep)
			}
			for _, wantCode := range tc.wantErrorCodes {
				if rep.ErrorCode != wantCode {
					t.Fatalf("got error_code=%q want=%q", rep.ErrorCode, wantCode)
				}
			}
		})
	}
}

func TestInspectorBlocksRedirectMalformedOversizeTimeoutAndSSRF(t *testing.T) {
	const secret = "PVE-SECRET-SHOULD-NEVER-LEAK-42"

	t.Run("cross-origin redirect blocked", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		}))
		defer srv.Close()
		base, _ := config.NormalizeBaseURL(srv.URL, 8006)
		rep := (&Inspector{RootCAs: testCertPool(t, srv)}).Inspect(context.Background(), InspectOptions{
			BaseURL: base, TokenID: "u@pam!t", TokenSecret: secret, StorageWarnPct: 85, StorageCritPct: 95, PerRequestTimeout: 3 * time.Second,
		})
		if rep.OverallHealth != StatusError || rep.ErrorCode != "redirect_blocked" {
			t.Fatalf("expected redirect_blocked, got %+v", rep)
		}
		raw, _ := json.Marshal(rep)
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret leaked in report: %s", string(raw))
		}
	})

	t.Run("malformed JSON", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"data": [BROKEN`))
		}))
		defer srv.Close()
		base, _ := config.NormalizeBaseURL(srv.URL, 8006)
		rep := (&Inspector{RootCAs: testCertPool(t, srv)}).Inspect(context.Background(), InspectOptions{
			BaseURL: base, TokenID: "u@pam!t", TokenSecret: secret, StorageWarnPct: 85, StorageCritPct: 95, PerRequestTimeout: 3 * time.Second,
		})
		if rep.OverallHealth != StatusError || rep.ErrorCode != "invalid_json" {
			t.Fatalf("expected invalid_json, got %+v", rep)
		}
	})

	t.Run("response exceeds 2 MiB limit", func(t *testing.T) {
		big := strings.Repeat("A", MaxResponseBytes+1024)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(big))
		}))
		defer srv.Close()
		base, _ := config.NormalizeBaseURL(srv.URL, 8006)
		rep := (&Inspector{RootCAs: testCertPool(t, srv)}).Inspect(context.Background(), InspectOptions{
			BaseURL: base, TokenID: "u@pam!t", TokenSecret: secret, StorageWarnPct: 85, StorageCritPct: 95, PerRequestTimeout: 3 * time.Second,
		})
		if rep.OverallHealth != StatusError || rep.ErrorCode != "response_too_large" {
			t.Fatalf("expected response_too_large, got %+v", rep)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}))
		defer srv.Close()
		base, _ := config.NormalizeBaseURL(srv.URL, 8006)
		rep := (&Inspector{RootCAs: testCertPool(t, srv)}).Inspect(context.Background(), InspectOptions{
			BaseURL: base, TokenID: "u@pam!t", TokenSecret: secret, StorageWarnPct: 85, StorageCritPct: 95, PerRequestTimeout: 150 * time.Millisecond,
		})
		if rep.OverallHealth != StatusError || rep.ErrorCode != "timeout" {
			t.Fatalf("expected timeout, got %+v", rep)
		}
	})

	t.Run("DNS rebinding to cloud metadata blocked", func(t *testing.T) {
		base, err := config.NormalizeBaseURL("https://pve.evil.local:8006", 8006)
		if err != nil {
			t.Fatalf("NormalizeBaseURL failed: %v", err)
		}
		ins := &Inspector{
			LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
		}
		rep := ins.Inspect(context.Background(), InspectOptions{
			BaseURL: base, TokenID: "u@pam!t", TokenSecret: secret, StorageWarnPct: 85, StorageCritPct: 95, PerRequestTimeout: 2 * time.Second,
		})
		if rep.OverallHealth != StatusError || rep.ErrorCode != "ssrf_or_dns_blocked" {
			t.Fatalf("expected ssrf_or_dns_blocked, got %+v", rep)
		}
	})
}

func TestBackupMaxAgePrecisionBoundary(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name           string
		age            time.Duration
		maxAgeHours    int
		wantHealth     string
		wantErrorCode  string
		wantDisplayHrs float64
	}{
		{
			name:           "exact 48h0m threshold stays healthy",
			age:            48 * time.Hour,
			maxAgeHours:    48,
			wantHealth:     StatusOK,
			wantErrorCode:  "",
			wantDisplayHrs: 48.0,
		},
		{
			name:           "48h1m exceeds 48h threshold despite 48.0h display rounding",
			age:            48*time.Hour + 1*time.Minute,
			maxAgeHours:    48,
			wantHealth:     StatusWarn,
			wantErrorCode:  "backup_stale",
			wantDisplayHrs: 48.0,
		},
		{
			name:           "48h2m exceeds 48h threshold despite 48.0h display rounding",
			age:            48*time.Hour + 2*time.Minute,
			maxAgeHours:    48,
			wantHealth:     StatusWarn,
			wantErrorCode:  "backup_stale",
			wantDisplayHrs: 48.0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			endUnix := now.Add(-tc.age).Unix()
			raw, err := json.Marshal(map[string]any{
				"data": []map[string]any{
					{"node": "pve-01", "type": "vzdump", "status": "OK", "starttime": endUnix - 600, "endtime": endUnix},
				},
			})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			summary, err := parseBackupTasksResponse(raw, tc.maxAgeHours, now)
			if err != nil {
				t.Fatalf("parseBackupTasksResponse: %v", err)
			}
			if summary.Health != tc.wantHealth || summary.ErrorCode != tc.wantErrorCode || summary.LastOKAgeHours != tc.wantDisplayHrs {
				t.Fatalf("got health=%q code=%q display=%.1f, want health=%q code=%q display=%.1f (full=%+v)",
					summary.Health, summary.ErrorCode, summary.LastOKAgeHours, tc.wantHealth, tc.wantErrorCode, tc.wantDisplayHrs, summary)
			}
		})
	}
}

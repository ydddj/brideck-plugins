package patcher

import (
	"strings"
	"testing"
)

const pve8Sample = `
Ext.define('Proxmox.Utils', {
    singleton: true,
    checked_command: function (orig_cmd) {
        Proxmox.Utils.API2Request({
            url: '/nodes/localhost/subscription',
            method: 'GET',
            failure: function (response, opts) {
                Ext.Msg.alert(gettext('Error'), response.htmlStatus);
            },
            success: function (response, opts) {
                let res = response.result;
                if (
                    res === null ||
                    res === undefined ||
                    !res ||
                    res.data.status.toLowerCase() !== 'active'
                ) {
                    Ext.Msg.show({
                        title: gettext('No valid subscription'),
                        icon: Ext.Msg.WARNING,
                        message: Proxmox.Utils.getNoSubKeyHtml(res.data.url),
                        buttons: Ext.Msg.OK,
                        callback: function (btn) {
                            if (btn !== 'ok') {
                                return;
                            }
                            orig_cmd();
                        },
                    });
                } else {
                    orig_cmd();
                }
            },
        });
    },
});
`

const pve7CompactSample = `
Ext.define('Proxmox.Utils', {
    checked_command: function(orig_cmd) {
        Proxmox.Utils.API2Request({
            url: '/nodes/localhost/subscription',
            method: 'GET',
            success: function(response, opts) {
                let res = response.result;
                if (res === null || res === undefined || !res || res
                    .data.status.toLowerCase() !== 'active') {
                    Ext.Msg.show({
                        title: gettext('No valid subscription'),
                        icon: Ext.Msg.WARNING,
                        buttons: Ext.Msg.OK,
                        callback: function(btn) { if (btn !== 'ok') return; orig_cmd(); }
                    });
                } else {
                    orig_cmd();
                }
            }
        });
    }
});
`

const pbs3OptionalChainSample = `
Ext.define('Proxmox.Utils', {
    checked_command: function (orig_cmd) {
        Proxmox.Utils.API2Request({
            url: '/nodes/localhost/subscription',
            method: 'GET',
            success: function (response, opts) {
                const res = response.result;
                if (res?.data?.status?.toLowerCase() !== "active") {
                    Ext.Msg.show({
                        title: gettext("No valid subscription"),
                        icon: Ext.Msg.WARNING,
                        message: Proxmox.Utils.getNoSubKeyHtml(res?.data?.url),
                        buttons: Ext.Msg.OK,
                        callback: function (btn) {
                            if (btn !== 'ok') { return; }
                            orig_cmd();
                        },
                    });
                } else {
                    orig_cmd();
                }
            },
        });
    },
});
`

func TestAnalyzeAndPatchAllProxmoxVariantsAndIdempotency(t *testing.T) {
	variants := []struct {
		name string
		src  string
	}{
		{"pve8_multiline", pve8Sample},
		{"pve7_compact", pve7CompactSample},
		{"pbs3_optional_chaining", pbs3OptionalChainSample},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			// Original must validate as valid backup.
			if err := ValidateBackup([]byte(tc.src)); err != nil {
				t.Fatalf("ValidateBackup original failed: %v", err)
			}

			res := AnalyzeAndPatch([]byte(tc.src))
			if res.Status != StatusUnpatched {
				t.Fatalf("expected unpatched, got %+v", res)
			}
			patchedStr := string(res.PatchedBytes)
			if !strings.Contains(patchedStr, "if (false "+PatchMarker+")") {
				t.Fatalf("patched output missing expected replacement:\n%s", patchedStr)
			}
			if !strings.Contains(patchedStr, "} else {") || !strings.Contains(patchedStr, "orig_cmd();") {
				t.Fatalf("patched output must preserve else orig_cmd() branch:\n%s", patchedStr)
			}

			// Re-running on patched output must be idempotent (already_patched).
			res2 := AnalyzeAndPatch(res.PatchedBytes)
			if res2.Status != StatusAlreadyPatched || res2.PatchSource != PatchSourceBriDeck {
				t.Fatalf("expected already_patched (brideck), got %+v", res2)
			}

			// Patched output must be rejected as a restore backup.
			if err := ValidateBackup(res.PatchedBytes); err == nil {
				t.Fatalf("expected ValidateBackup to reject patched content")
			}
		})
	}
}

func TestAnalyzeExternalPatchesDetectedAsAlreadyPatched(t *testing.T) {
	externalVoid := strings.Replace(pve8Sample, "Ext.Msg.show({", "void({ //Ext.Msg.show({", 1)
	resVoid := AnalyzeAndPatch([]byte(externalVoid))
	if resVoid.Status != StatusAlreadyPatched || resVoid.PatchSource != PatchSourceExternal {
		t.Fatalf("expected external void patch detected, got %+v", resVoid)
	}

	externalIfFalse := strings.Replace(pve7CompactSample,
		"res === null || res === undefined || !res || res\n                    .data.status.toLowerCase() !== 'active'",
		"false", 1)
	resFalse := AnalyzeAndPatch([]byte(externalIfFalse))
	if resFalse.Status != StatusAlreadyPatched || resFalse.PatchSource != PatchSourceExternal {
		t.Fatalf("expected external if(false) detected, got %+v", resFalse)
	}
}

func TestAnalyzeAndPatchFailClosedOnUnknownOrMalformedFiles(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"empty", ""},
		{"unrelated_js", "console.log('hello world');"},
		{"missing_checked_command", "if (res.data.status !== 'active') { Ext.Msg.show({ title: gettext('No valid subscription') }); } else { orig_cmd(); }"},
		{"missing_else_branch", `Ext.define('Proxmox.Utils', { checked_command: function(orig_cmd) { if (res.data.status !== 'active') { Ext.Msg.show({ title: gettext('No valid subscription') }); } } });`},
		{"else_without_orig_cmd", `Ext.define('Proxmox.Utils', { checked_command: function(orig_cmd) { if (res.data.status !== 'active') { Ext.Msg.show({ title: gettext('No valid subscription') }); } else { noop(); } } });`},
		{"condition_without_status_active", `Ext.define('Proxmox.Utils', { checked_command: function(orig_cmd) { if (foo === bar) { Ext.Msg.show({ title: gettext('No valid subscription') }); } else { orig_cmd(); } } });`},
		{"duplicate_anchors", pve8Sample + "\n" + pve8Sample},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeAndPatch([]byte(tc.src))
			if res.Status != StatusPatternUnmatched {
				t.Fatalf("expected pattern_unmatched for %s, got %+v", tc.name, res)
			}
			if len(res.PatchedBytes) != 0 {
				t.Fatalf("must not return patched bytes on fail-closed")
			}
		})
	}
}

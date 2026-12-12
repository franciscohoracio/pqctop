package capture

import (
	"runtime"
	"strings"
	"testing"

	"pqc-monitor/internal/model"
)

func TestShellQuotePOSIX(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/usr/local/bin/pqc-monitor", "/usr/local/bin/pqc-monitor"},
		{"/opt/my tools/pqc-monitor", "'/opt/my tools/pqc-monitor'"},
		{"/tmp/o'brien/pqc-monitor", `'/tmp/o'\''brien/pqc-monitor'`},
		{"", "''"},
	}
	for _, tc := range cases {
		if got := shellQuotePOSIX(tc.in); got != tc.want {
			t.Errorf("shellQuotePOSIX(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseLinuxCapEff(t *testing.T) {
	statusWithNetRaw := "Name:\tpqc-monitor\nCapPrm:\t0000000000002000\nCapEff:\t0000000000002000\nCapBnd:\t000001ffffffffff\n"
	mask, ok := parseLinuxCapEff(statusWithNetRaw)
	if !ok || !hasLinuxCapNetRaw(mask) {
		t.Fatalf("expected CAP_NET_RAW present, got mask=%x ok=%v", mask, ok)
	}

	statusZero := "Name:\tpqc-monitor\nCapEff:\t0000000000000000\n"
	mask, ok = parseLinuxCapEff(statusZero)
	if !ok || hasLinuxCapNetRaw(mask) {
		t.Fatalf("expected CAP_NET_RAW absent, got mask=%x ok=%v", mask, ok)
	}

	if _, ok := parseLinuxCapEff("Name:\tpqc-monitor\n"); ok {
		t.Fatalf("expected ok=false when CapEff line is absent")
	}
	if _, ok := parseLinuxCapEff("CapEff:\tnot-hex\n"); ok {
		t.Fatalf("expected ok=false for invalid hex")
	}
}

func TestEvaluateDarwinPreflightScenarios(t *testing.T) {
	// 1. Ready on macOS.
	resReady := evaluateDarwinPreflight(darwinPreflightFacts{
		Interfaces:        []string{"en0", "utun3"},
		Username:          "alice",
		BPFDeviceExists:   true,
		BPFGroupName:      "access_bpf",
		BPFMode:           0o640,
		ChmodBPFInstalled: true,
		BPFOpenOK:         true,
	})
	if !resReady.Ready || resReady.OS != "darwin" || len(resReady.Steps) != 0 {
		t.Fatalf("expected ready darwin preflight without steps, got %+v", resReady)
	}
	for _, ch := range resReady.Checks {
		if ch.Status != model.PreflightStatusOK {
			t.Errorf("expected all checks OK when ready, got %+v", ch)
		}
	}

	// 2. Missing ChmodBPF and access_bpf group.
	resNoChmod := evaluateDarwinPreflight(darwinPreflightFacts{
		Interfaces:        []string{"en0"},
		Username:          "alice",
		BPFDeviceExists:   true,
		BPFGroupName:      "wheel",
		BPFMode:           0o600,
		BPFOpenPermDenied: true,
	})
	if resNoChmod.Ready {
		t.Fatalf("expected Ready=false without ChmodBPF")
	}
	if !containsStepCommand(resNoChmod.Steps, "brew install --cask wireshark-chmodbpf") {
		t.Errorf("expected brew ChmodBPF command in steps, got %+v", resNoChmod.Steps)
	}
	if !containsStepCommand(resNoChmod.Steps, "sudo dseditgroup -o edit -a alice -t user access_bpf") {
		t.Errorf("expected dseditgroup command with username in steps, got %+v", resNoChmod.Steps)
	}

	// 3. User already configured in access_bpf, but session hasn't been reloaded.
	resNeedsRelogin := evaluateDarwinPreflight(darwinPreflightFacts{
		Interfaces:            []string{"en0"},
		Username:              "alice",
		BPFDeviceExists:       true,
		BPFGroupName:          "access_bpf",
		BPFMode:               0o640,
		ChmodBPFInstalled:     true,
		AccessBPFGroupExists:  true,
		UserInGroupConfigured: true,
		UserInGroupActive:     false,
		BPFOpenPermDenied:     true,
	})
	if resNeedsRelogin.Ready {
		t.Fatalf("expected Ready=false when group not yet active in session")
	}
	if !strings.Contains(strings.ToLower(resNeedsRelogin.Summary), "sesión") {
		t.Errorf("expected summary to mention session reload, got %q", resNeedsRelogin.Summary)
	}
	if findCheck(resNeedsRelogin.Checks, "group_membership").Status != model.PreflightStatusWarn {
		t.Errorf("expected group_membership warn, got %+v", findCheck(resNeedsRelogin.Checks, "group_membership"))
	}

	// 4. access_bpf exists but user is not a member.
	resNotMember := evaluateDarwinPreflight(darwinPreflightFacts{
		Interfaces:           []string{"en0"},
		Username:             "bob",
		BPFDeviceExists:      true,
		BPFGroupName:         "access_bpf",
		BPFMode:              0o640,
		ChmodBPFInstalled:    true,
		AccessBPFGroupExists: true,
		BPFOpenPermDenied:    true,
	})
	if resNotMember.Ready || !containsStepCommand(resNotMember.Steps, "sudo dseditgroup -o edit -a bob -t user access_bpf") {
		t.Errorf("expected dseditgroup remediation for bob, got %+v", resNotMember)
	}

	// 5. All BPF devices busy.
	resBusy := evaluateDarwinPreflight(darwinPreflightFacts{
		Interfaces:  []string{"en0"},
		BPFOpenBusy: true,
	})
	if resBusy.Ready || !strings.Contains(strings.ToLower(resBusy.Summary), "ocupados") {
		t.Errorf("expected busy summary, got %+v", resBusy)
	}

	// 6. No eligible interfaces even if BPF open succeeds.
	resNoIface := evaluateDarwinPreflight(darwinPreflightFacts{
		BPFOpenOK: true,
	})
	if resNoIface.Ready || findCheck(resNoIface.Checks, "interfaces").Status != model.PreflightStatusFail {
		t.Errorf("expected fail when no active interfaces, got %+v", resNoIface)
	}
}

func TestEvaluateLinuxPreflightScenarios(t *testing.T) {
	// 1. Ready on Linux.
	resReady := evaluateLinuxPreflight(linuxPreflightFacts{
		Interfaces:   []string{"eth0"},
		HasCapNetRaw: true,
		CapEffKnown:  true,
		AFPacketOK:   true,
	})
	if !resReady.Ready || resReady.OS != "linux" || len(resReady.Steps) != 0 {
		t.Fatalf("expected ready linux preflight, got %+v", resReady)
	}

	// 2. Missing CAP_NET_RAW with executable path containing spaces.
	resNoCap := evaluateLinuxPreflight(linuxPreflightFacts{
		Interfaces:         []string{"wlan0"},
		ExecutablePath:     "/opt/my tools/pqc-monitor",
		CapEffKnown:        true,
		HasCapNetRaw:       false,
		AFPacketPermDenied: true,
	})
	if resNoCap.Ready {
		t.Fatalf("expected Ready=false without cap_net_raw")
	}
	wantCmd := "sudo setcap cap_net_raw+ep '/opt/my tools/pqc-monitor'"
	if !containsStepCommand(resNoCap.Steps, wantCmd) {
		t.Errorf("expected setcap command %q, got steps %+v", wantCmd, resNoCap.Steps)
	}

	// 3. Container environment warning.
	resContainer := evaluateLinuxPreflight(linuxPreflightFacts{
		Interfaces:         []string{"eth0"},
		ExecutablePath:     "/usr/local/bin/pqc-monitor",
		CapEffKnown:        true,
		AFPacketPermDenied: true,
		InContainer:        true,
	})
	if findCheck(resContainer.Checks, "environment").Status != model.PreflightStatusWarn {
		t.Errorf("expected environment warn in container, got %+v", resContainer.Checks)
	}
}

func TestEvaluateWindowsPreflightScenarios(t *testing.T) {
	// 1. Ready on Windows.
	resReady := evaluateWindowsPreflight(windowsPreflightFacts{
		NpcapDLLFound: true,
		AdapterCount:  1,
		Interfaces:    []string{"Intel Wi-Fi 6"},
		OpenOK:        true,
	})
	if !resReady.Ready || resReady.OS != "windows" || len(resReady.Steps) != 0 {
		t.Fatalf("expected ready windows preflight, got %+v", resReady)
	}

	// 2. Npcap not installed.
	resMissing := evaluateWindowsPreflight(windowsPreflightFacts{
		NpcapDLLFound: false,
	})
	if resMissing.Ready || !strings.Contains(strings.ToLower(resMissing.Summary), "no está instalado") {
		t.Fatalf("expected not-installed summary, got %+v", resMissing)
	}
	if len(resMissing.Steps) == 0 || resMissing.Steps[0].URL != "https://npcap.com" {
		t.Errorf("expected npcap.com URL in remediation steps, got %+v", resMissing.Steps)
	}

	// 3. Npcap restricted to administrators.
	resAdmin := evaluateWindowsPreflight(windowsPreflightFacts{
		NpcapDLLFound:   true,
		AdminRestricted: true,
	})
	if resAdmin.Ready || !strings.Contains(strings.ToLower(resAdmin.Summary), "restringido a administradores") {
		t.Fatalf("expected admin-restricted summary, got %+v", resAdmin)
	}
	if !containsStepCommand(resAdmin.Steps, "sc query npcap") {
		t.Errorf("expected sc query npcap command in steps, got %+v", resAdmin.Steps)
	}
}

func TestEvaluateUnsupportedAndManagerPreflight(t *testing.T) {
	res := evaluateUnsupportedPreflight("freebsd")
	if res.Ready || res.OS != "freebsd" || len(res.Checks) != 1 || res.Checks[0].Status != model.PreflightStatusFail {
		t.Fatalf("unexpected unsupported preflight: %+v", res)
	}

	custom := model.CapturePreflight{OS: "test", Ready: true, Summary: "ok"}
	mgr := NewManager(ManagerConfig{
		PreflightFunc: func() model.CapturePreflight { return custom },
	})
	got := mgr.Preflight()
	if !got.Ready || got.OS != "test" {
		t.Fatalf("Manager.Preflight() = %+v, want %+v", got, custom)
	}

	// Host live preflight must return a structured result cleanly on current OS.
	hostRes := CheckPreflight()
	if hostRes.OS != runtime.GOOS || hostRes.Summary == "" || len(hostRes.Checks) == 0 {
		t.Fatalf("unexpected host CheckPreflight(): %+v", hostRes)
	}
}

func containsStepCommand(steps []model.RemediationStep, want string) bool {
	for _, s := range steps {
		if s.Command == want {
			return true
		}
	}
	return false
}

func findCheck(checks []model.PreflightCheck, id string) model.PreflightCheck {
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	return model.PreflightCheck{}
}

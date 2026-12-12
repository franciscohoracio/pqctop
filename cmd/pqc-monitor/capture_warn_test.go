package main

import (
	"bytes"
	"strings"
	"testing"

	"pqc-monitor/internal/capture"
	"pqc-monitor/internal/model"
)

func TestWarnCaptureUnavailableIncludesInstructions(t *testing.T) {
	var buf bytes.Buffer
	warnCaptureUnavailable(&buf, model.CaptureStatus{
		State:        model.CaptureStateNoDisponible,
		Reason:       "Npcap no instalado",
		Instructions: capture.PermissionInstructions("windows"),
	})
	out := buf.String()
	for _, want := range []string{
		"aviso: captura pasiva no disponible (Npcap no instalado); continuando en modo estimado",
		"cómo habilitarla:",
		"https://npcap.com",
		"Restrict Npcap driver's access to Administrators only",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("warning missing %q:\n%s", want, out)
		}
	}
}

func TestWarnCaptureUnavailableWithoutInstructions(t *testing.T) {
	var buf bytes.Buffer
	warnCaptureUnavailable(&buf, model.CaptureStatus{State: model.CaptureStateNoDisponible, Reason: "x"})
	if strings.Contains(buf.String(), "cómo habilitarla") {
		t.Fatalf("unexpected instructions line:\n%s", buf.String())
	}
}

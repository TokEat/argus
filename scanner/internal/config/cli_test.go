package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TokEat/argus/scanner/internal/timing"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
)

func TestInitCLIWithTimingFailsClosedWithoutTouchingArgusHome(t *testing.T) {
	origArgs := append([]string(nil), os.Args...)
	t.Cleanup(func() { os.Args = origArgs })

	home := filepath.Join(t.TempDir(), "argus-data")
	t.Setenv("ARGUS_HOME", home)
	os.Args = []string{"argus"}

	recorder := timing.NewRecorder(nil)
	if err := recorder.Bind("run-test", "cli-local"); err != nil {
		t.Fatalf("bind recorder: %v", err)
	}
	ctx, err := InitCLIWithTiming(recorder)
	if err == nil || ctx != nil {
		t.Fatalf("expected missing target usage error, got ctx=%v err=%v", ctx, err)
	}
	if _, statErr := os.Stat(home); !os.IsNotExist(statErr) {
		t.Fatalf("usage failure created ARGUS_HOME: %v", statErr)
	}
	events, snapErr := recorder.Snapshot()
	if snapErr != nil {
		t.Fatalf("snapshot timing: %v", snapErr)
	}
	if len(events) != 1 || events[0].Kind != scanplan.TimingRulePrepare || events[0].Outcome != scanplan.ObservationFailed {
		t.Fatalf("unexpected timing events: %+v", events)
	}
}

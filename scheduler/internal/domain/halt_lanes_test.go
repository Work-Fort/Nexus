package domain

import (
	"slices"
	"testing"
)

func TestHaltHoldsAllLanes(t *testing.T) {
	for _, code := range []string{CodeRemoteError, CodeRestoreHealth, CodeRestoreSHA, CodeRestoreProps, CodeBackupMismatch, CodeCompanionRestore, CodeEngineHealthTimeout} {
		if HaltHoldsAllLanes(code) {
			t.Errorf("%s holds every lane; it concerns only the main lane", code)
		}
	}
	// a server or engine that may still run (and hold memory) holds every lane
	for _, code := range []string{CodeEngineStop, CodeServerNotStopped, CodeForeignUnit, CodeEngineStopFailed, CodeGPURestore, CodeGPUApply, CodeDiskLow, CodeDiskUnavailable, "a_code_not_known"} {
		if !HaltHoldsAllLanes(code) {
			t.Errorf("%s holds only the main lane; it concerns the whole machine", code)
		}
	}
	if HaltHoldsAllLanes("") {
		t.Error("no halt holds a lane")
	}
}

func TestHeldLanes(t *testing.T) {
	if got := HeldLanes("", LaneBackground); got != nil {
		t.Errorf("not halted: %v", got)
	}
	if got := HeldLanes(CodeRemoteError, LaneBackground, LaneBuild); !slices.Equal(got, []string{LaneMain}) {
		t.Errorf("main-lane halt: %v", got)
	}
	if got := HeldLanes(CodeEngineStopFailed, LaneBackground, LaneBuild); !slices.Equal(got, []string{LaneMain, LaneBackground, LaneBuild}) {
		t.Errorf("machine halt: %v", got)
	}
}

// A member halted for its model server still takes a background job at once; a main-lane job
// waits there, and a halt of the whole machine holds both.
func TestPlacementHonoursTheLanesAHaltHolds(t *testing.T) {
	fits := func(lane, code string) bool {
		v := &ClaimsView{Halted: code, Pending: map[string]int{}, Job: &JobClaim{Lane: lane}}
		ranked, _ := RankPlacement([]PlaceCandidate{{Name: "m1", View: v}}, PlaceNow)
		return len(ranked) == 1 && ranked[0].FitsNow
	}
	if !fits(LaneBackground, CodeRemoteError) {
		t.Error("a background job does not fit on a member halted for its baseline")
	}
	if fits(LaneMain, CodeRemoteError) {
		t.Error("a main-lane job fits on a member halted for its baseline")
	}
	if fits(LaneBackground, CodeEngineStopFailed) {
		t.Error("a background job fits on a member halted for the whole machine")
	}
}

package agentb

import (
	"path/filepath"
	"reflect"
	"testing"

	"relay-download/internal/protocol"
	"relay-download/internal/transfer"
)

func TestExclusiveDiskProjectsRouting(t *testing.T) {
	tmp := t.TempDir()
	disk1 := filepath.Join(tmp, "disk1", "relay-delivery")
	disk2 := filepath.Join(tmp, "disk2", "relay-delivery")
	disk3 := filepath.Join(tmp, "disk3", "relay-delivery")

	cfg := &Config{
		NodeID:          "b-excl-test",
		CenterURL:       "https://127.0.0.1:8440",
		CenterToken:     "tok",
		StorageDirs:     []string{disk1, disk2},
		MaxDiskUsagePct: 99,
	}
	cfg.ApplyDefaults()
	ag := &Agent{
		cfg:        cfg,
		diskHealth: transfer.NewDiskHealthTracker(),
		wakeupCh:   make(chan string, 4),
	}

	// 1. Two projects pinned exclusively to two separate disks.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "all",
		KnownProjects:   []string{"proj-a", "proj-b", "proj-c"},
		DiskPolicy:      protocol.DiskPolicyRoundRobin,
		StorageDirs:     []string{disk1, disk2},
		MaxDiskUsagePct: 99,
		DiskProjects: map[string]string{
			disk1: "proj-a",
			disk2: "proj-b",
		},
	}, nil)

	wantA := []string{filepath.Join(disk1, "proj-a")}
	wantB := []string{filepath.Join(disk2, "proj-b")}
	if got := ag.destDirsFor("proj-a"); !reflect.DeepEqual(got, wantA) {
		t.Fatalf("proj-a destDirsFor = %v, want %v", got, wantA)
	}
	if got := ag.destDirsFor("proj-b"); !reflect.DeepEqual(got, wantB) {
		t.Fatalf("proj-b destDirsFor = %v, want %v", got, wantB)
	}
	if got := ag.destDirsFor("proj-c"); len(got) != 0 {
		t.Fatalf("proj-c should have no eligible disks when all disks are exclusive, got %v", got)
	}
	// activeProjectIDs should automatically exclude proj-c since it has no eligible disks.
	wantActive := []string{"proj-a", "proj-b"}
	if got := ag.activeProjectIDs(); !reflect.DeepEqual(got, wantActive) {
		t.Fatalf("activeProjectIDs = %v, want %v", got, wantActive)
	}
	// Highest priority: chooseDestDir must always pick the exclusive disk regardless of round_robin.
	for i := 0; i < 6; i++ {
		if got := ag.chooseDestDir("proj-a", "clip.mp4", 1024); got != filepath.Join(disk1, "proj-a") {
			t.Fatalf("iter %d: proj-a chooseDestDir = %q, want %q", i, got, filepath.Join(disk1, "proj-a"))
		}
		if got := ag.chooseDestDir("proj-b", "clip.mp4", 1024); got != filepath.Join(disk2, "proj-b") {
			t.Fatalf("iter %d: proj-b chooseDestDir = %q, want %q", i, got, filepath.Join(disk2, "proj-b"))
		}
	}

	// 2. Mixed exclusive + shared pool: proj-a owns disk1, disk2 is shared.
	//    proj-a MUST still stay strictly on disk1 (never spills to shared disk2),
	//    while proj-b MUST ONLY use shared disk2 (never touches exclusive disk1).
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "all",
		KnownProjects:   []string{"proj-a", "proj-b"},
		DiskPolicy:      protocol.DiskPolicyMostFree,
		StorageDirs:     []string{disk1, disk2},
		MaxDiskUsagePct: 99,
		DiskProjects: map[string]string{
			disk1: "proj-a",
		},
	}, nil)
	if got := ag.destDirsFor("proj-a"); !reflect.DeepEqual(got, wantA) {
		t.Fatalf("mixed pool: proj-a destDirsFor = %v, want %v", got, wantA)
	}
	if got := ag.destDirsFor("proj-b"); !reflect.DeepEqual(got, wantB) {
		t.Fatalf("mixed pool: proj-b destDirsFor = %v, want %v", got, wantB)
	}

	// 3. Disabling proj-a's exclusive disk1 MUST pause proj-a strictly (never spill to shared disk2),
	//    while proj-b keeps using disk2 uninterrupted.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "all",
		KnownProjects:   []string{"proj-a", "proj-b"},
		DiskPolicy:      protocol.DiskPolicyRoundRobin,
		StorageDirs:     []string{disk1, disk2},
		DisabledDisks:   []string{disk1},
		MaxDiskUsagePct: 99,
		DiskProjects: map[string]string{
			disk1: "proj-a",
		},
	}, nil)
	if got := ag.enabledDestDirsFor("proj-a"); len(got) != 0 {
		t.Fatalf("disabled exclusive disk: proj-a enabledDestDirsFor = %v, want empty", got)
	}
	if got := ag.enabledDestDirsFor("proj-b"); !reflect.DeepEqual(got, wantB) {
		t.Fatalf("disabled exclusive disk: proj-b enabledDestDirsFor = %v, want %v", got, wantB)
	}

	// 4. One project owning multiple exclusive disks (disk1 + disk2), while disk3 stays shared.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "all",
		KnownProjects:   []string{"proj-a", "proj-b"},
		DiskPolicy:      protocol.DiskPolicyRollingWindow,
		StorageDirs:     []string{disk1, disk2, disk3},
		MaxDiskUsagePct: 99,
		DiskProjects: map[string]string{
			disk1: "proj-a",
			disk2: "proj-a",
		},
	}, nil)
	wantAMulti := []string{filepath.Join(disk1, "proj-a"), filepath.Join(disk2, "proj-a")}
	wantBShared := []string{filepath.Join(disk3, "proj-b")}
	if got := ag.destDirsFor("proj-a"); !reflect.DeepEqual(got, wantAMulti) {
		t.Fatalf("multi exclusive: proj-a destDirsFor = %v, want %v", got, wantAMulti)
	}
	if got := ag.destDirsFor("proj-b"); !reflect.DeepEqual(got, wantBShared) {
		t.Fatalf("multi exclusive: proj-b destDirsFor = %v, want %v", got, wantBShared)
	}

	// 5. Clearing disk_projects restores full shared pool for all projects.
	ag.applyDirective(&protocol.ReceiverDirective{
		ProjectMode:     "all",
		KnownProjects:   []string{"proj-a", "proj-b"},
		DiskPolicy:      protocol.DiskPolicyRoundRobin,
		StorageDirs:     []string{disk1, disk2},
		MaxDiskUsagePct: 99,
		DiskProjects:    nil,
	}, nil)
	wantAllA := []string{filepath.Join(disk1, "proj-a"), filepath.Join(disk2, "proj-a")}
	if got := ag.destDirsFor("proj-a"); !reflect.DeepEqual(got, wantAllA) {
		t.Fatalf("cleared exclusive: proj-a destDirsFor = %v, want %v", got, wantAllA)
	}
}

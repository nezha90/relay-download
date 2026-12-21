package agentb

import (
	"context"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const diskShareCacheTTL = time.Second

func equalIntMap(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func (a *Agent) effectiveProjectWeights() map[string]int {
	a.dirMu.RLock()
	defer a.dirMu.RUnlock()
	if len(a.dirProjectWeights) == 0 {
		return nil
	}
	out := make(map[string]int, len(a.dirProjectWeights))
	for k, v := range a.dirProjectWeights {
		if v > 0 {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (a *Agent) incProjectInFlight(projectID string) {
	if projectID == "" {
		return
	}
	a.projInFlightMu.Lock()
	if a.projInFlight == nil {
		a.projInFlight = make(map[string]int)
	}
	a.projInFlight[projectID]++
	a.projInFlightMu.Unlock()
}

func (a *Agent) decProjectInFlight(projectID string) {
	if projectID == "" {
		return
	}
	a.projInFlightMu.Lock()
	if cur := a.projInFlight[projectID]; cur > 1 {
		a.projInFlight[projectID] = cur - 1
	} else {
		delete(a.projInFlight, projectID)
	}
	a.projInFlightMu.Unlock()
}

func (a *Agent) snapshotProjectInFlight() map[string]int {
	a.projInFlightMu.Lock()
	defer a.projInFlightMu.Unlock()
	out := make(map[string]int, len(a.projInFlight))
	for k, v := range a.projInFlight {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

func (a *Agent) invalidateDiskWritableCache() {
	a.diskWritableMu.Lock()
	a.diskWritableCache = nil
	a.diskWritableAt = time.Time{}
	a.diskWritableMu.Unlock()
}

func (a *Agent) isDirRootWritableCached(dir string, now time.Time) (string, bool) {
	root := filepath.Clean(a.diskRootForDestDir(dir))
	if a.diskHealth == nil {
		return root, !a.isDiskRootDisabled(root)
	}
	a.diskWritableMu.Lock()
	if a.diskWritableCache != nil && now.Sub(a.diskWritableAt) < diskShareCacheTTL {
		if ok, cached := a.diskWritableCache[root]; cached {
			a.diskWritableMu.Unlock()
			return root, ok
		}
	} else {
		a.diskWritableCache = make(map[string]bool)
		a.diskWritableAt = now
	}
	a.diskWritableMu.Unlock()

	ok := a.availableDiskFor(dir) > 0

	a.diskWritableMu.Lock()
	if a.diskWritableCache == nil || now.Sub(a.diskWritableAt) >= diskShareCacheTTL {
		a.diskWritableCache = make(map[string]bool)
		a.diskWritableAt = now
	}
	a.diskWritableCache[root] = ok
	a.diskWritableMu.Unlock()
	return root, ok
}

// computeDiskSharesFromRoots computes each project's effective writable disk share using
// per-root fractional ownership: for every writable root r usable by project p, p receives
// 1 / count(active projects that can write to r).
//   - Exclusive disk owned by p -> 1.0 per disk.
//   - Shared disk used by K active projects -> 1/K per disk.
//   - Legacy distinct ProjectDirs -> exact count of each project's own directories.
func computeDiskSharesFromRoots(projs []string, projRoots map[string]map[string]struct{}) map[string]float64 {
	rootUsers := make(map[string]int)
	for _, p := range projs {
		for r := range projRoots[p] {
			rootUsers[r]++
		}
	}
	shares := make(map[string]float64, len(projs))
	for _, p := range projs {
		sum := 0.0
		for r := range projRoots[p] {
			if u := rootUsers[r]; u > 0 {
				sum += 1.0 / float64(u)
			}
		}
		if sum > 0 {
			shares[p] = sum
		}
	}
	return shares
}

// writableDiskRootsByProject collects the deduplicated healthy, enabled, below-watermark
// writable storage roots for each project in ids, returning only projects with >= 1 writable root.
func (a *Agent) writableDiskRootsByProject(ids []string) ([]string, map[string]map[string]struct{}) {
	now := time.Now()
	eligible := make([]string, 0, len(ids))
	projRoots := make(map[string]map[string]struct{}, len(ids))

	for _, proj := range ids {
		dirs := a.enabledDestDirsFor(proj)
		if len(dirs) == 0 {
			continue
		}
		writableRoots := make(map[string]struct{}, len(dirs))
		for _, d := range dirs {
			root, ok := a.isDirRootWritableCached(d, now)
			if !ok {
				continue
			}
			writableRoots[root] = struct{}{}
		}
		if len(writableRoots) == 0 {
			continue
		}
		eligible = append(eligible, proj)
		projRoots[proj] = writableRoots
	}
	return eligible, projRoots
}

// writableDiskShares inspects each active project's currently enabled, healthy, below-watermark
// writable disk roots and returns the projects that can accept writes along with each project's
// effective disk share.
func (a *Agent) writableDiskShares(ids []string) ([]string, map[string]float64) {
	eligible, projRoots := a.writableDiskRootsByProject(ids)
	return eligible, computeDiskSharesFromRoots(eligible, projRoots)
}

// computeFairTargets translates project disk shares and optional manual weight overrides into
// exact integer concurrency targets summing to totalCap (Hamilton / largest-remainder method).
//
// Rules:
//   - No manual weights for active projects (default): targets are strictly proportional to
//     each project's healthy writable disk share.
//   - All active projects have manual weights: targets are proportional to manualWeights[p]
//     (so {A:50, B:50} and {A:1, B:1} both yield exact 50% / 50%).
//   - Mixed (some manual, some unspecified): if sum(manual) < 100, manual projects receive their
//     exact percentage points and the remaining (100 - sum) is distributed among unspecified
//     projects in proportion to their disk share; if sum(manual) >= 100, unspecified projects
//     receive a fair disk-proportional baseline so newly added projects are never starved.
func computeFairTargets(ordered []string, totalCap int, diskShare map[string]float64, manualWeights map[string]int) map[string]int {
	targets := make(map[string]int, len(ordered))
	if len(ordered) == 0 || totalCap <= 0 {
		return targets
	}
	if len(ordered) == 1 {
		targets[ordered[0]] = totalCap
		return targets
	}

	diskVal := func(p string) float64 {
		if d := diskShare[p]; d > 0 {
			return d
		}
		return 1.0
	}

	var (
		manualIDs   []string
		autoIDs     []string
		manualSum   int
		autoDiskSum float64
	)
	for _, p := range ordered {
		if w := manualWeights[p]; w > 0 {
			manualIDs = append(manualIDs, p)
			manualSum += w
		} else {
			autoIDs = append(autoIDs, p)
			autoDiskSum += diskVal(p)
		}
	}

	weights := make(map[string]float64, len(ordered))
	switch {
	case len(manualIDs) == 0:
		for _, p := range ordered {
			weights[p] = diskVal(p)
		}
	case len(autoIDs) == 0:
		for _, p := range ordered {
			weights[p] = float64(manualWeights[p])
		}
	default:
		// Keep auto-project residual smoothly monotonic across manualSum = 99 -> 100:
		// when manualSum < 100, unspecified projects split (100 - manualSum); once
		// manualSum >= 100, unspecified projects retain a continuous 1-point residual
		// (and the minimum 1-slot floor below) so bumping a weight from 99 to 100
		// never causes a share cliff while preventing starvation.
		rem := math.Max(1.0, float64(100-manualSum))
		for _, p := range manualIDs {
			weights[p] = float64(manualWeights[p])
		}
		for _, p := range autoIDs {
			weights[p] = rem * (diskVal(p) / autoDiskSum)
		}
	}

	totalW := 0.0
	for _, p := range ordered {
		if weights[p] > 0 {
			totalW += weights[p]
		}
	}
	if totalW <= 0 {
		for _, p := range ordered {
			weights[p] = 1.0
		}
		totalW = float64(len(ordered))
	}

	type remItem struct {
		idx     int
		proj    string
		fracKey int64
	}
	rems := make([]remItem, len(ordered))
	assigned := 0
	for i, p := range ordered {
		ideal := float64(totalCap) * weights[p] / totalW
		fl := int(math.Floor(ideal))
		targets[p] = fl
		assigned += fl
		rems[i] = remItem{
			idx:     i,
			proj:    p,
			fracKey: int64(math.Round((ideal - float64(fl)) * 1e9)),
		}
	}
	sort.SliceStable(rems, func(i, j int) bool {
		if rems[i].fracKey != rems[j].fracKey {
			return rems[i].fracKey > rems[j].fracKey
		}
		return rems[i].idx < rems[j].idx
	})
	leftover := totalCap - assigned
	for i := 0; i < leftover && i < len(rems); i++ {
		targets[rems[i].proj]++
	}

	// Ensure every eligible project with positive weight gets at least 1 slot when capacity allows.
	if totalCap >= len(ordered) {
		for _, p := range ordered {
			if targets[p] > 0 || weights[p] <= 0 {
				continue
			}
			donor := ""
			donorCap := 1
			for _, q := range ordered {
				if targets[q] > donorCap {
					donor = q
					donorCap = targets[q]
				}
			}
			if donor != "" {
				targets[donor]--
				targets[p]++
			}
		}
	}
	return targets
}

// scanFairProjects enforces weighted deficit-based fair concurrency sharing across active projects:
//   - Pass 1 (deficit-first): prioritizes projects most below their target share (inFlight/target
//     ascending) with rotating tie-breaking so fast small files never starve peer projects.
//   - Pass 2 (work-conserving spillover): recomputes disk shares and fair targets across ONLY
//     non-exhausted active projects so idle projects neither waste slots nor dilute shared pools.
//   - Bounded per call and responsive to pause/limit updates so dispatchLoop always stays fresh.
func (a *Agent) scanFairProjects(ctx context.Context, ids []string) {
	if a.paused.Load() || a.awaitingDisk() || a.workGate.Free() <= 0 || ctx.Err() != nil {
		return
	}
	eligible, projRoots := a.writableDiskRootsByProject(ids)
	if len(eligible) == 0 {
		return
	}
	if len(eligible) == 1 {
		a.scanProject(ctx, eligible[0])
		return
	}

	start := int((a.projRRIdx.Add(1) - 1) % uint64(len(eligible)))
	ordered := make([]string, len(eligible))
	for i := range eligible {
		ordered[i] = eligible[(start+i)%len(eligible)]
	}

	totalCap := a.workGate.Limit()
	if totalCap < 1 {
		totalCap = 1
	}
	batchCap := 32
	if a.cfg != nil && a.cfg.ClaimBatchSize > 0 {
		batchCap = a.cfg.ClaimBatchSize
	}
	maxDispatch := totalCap
	if maxDispatch < len(ordered) {
		maxDispatch = len(ordered)
	}

	manualWeights := a.effectiveProjectWeights()
	diskShare := computeDiskSharesFromRoots(ordered, projRoots)
	targets := computeFairTargets(ordered, totalCap, diskShare, manualWeights)
	exhausted := make(map[string]bool, len(ordered))
	totalDispatched := 0
	tieCursor := 0

	// Pass 1: fill projects that are below their fair target share.
	for totalDispatched < maxDispatch && !a.paused.Load() && !a.awaitingDisk() && a.workGate.Free() > 0 && ctx.Err() == nil {
		if curCap := a.workGate.Limit(); curCap >= 1 && curCap != totalCap {
			totalCap = curCap
			targets = computeFairTargets(ordered, totalCap, diskShare, manualWeights)
		}
		inFlight := a.snapshotProjectInFlight()
		bestProj := ""
		bestDeficit := 0
		bestRatio := 2.0
		n := len(ordered)
		for i := 0; i < n; i++ {
			p := ordered[(tieCursor+i)%n]
			if exhausted[p] {
				continue
			}
			t := targets[p]
			if t <= 0 {
				continue
			}
			cur := inFlight[p]
			def := t - cur
			if def <= 0 {
				continue
			}
			ratio := float64(cur) / float64(t)
			if bestProj == "" || ratio < bestRatio-1e-9 {
				bestProj = p
				bestDeficit = def
				bestRatio = ratio
			}
		}
		if bestProj == "" {
			break
		}
		tieCursor = (tieCursor + 1) % n

		quantum := bestDeficit
		if quantum > batchCap {
			quantum = batchCap
		}
		if free := a.workGate.Free(); quantum > free {
			quantum = free
		}
		if remBudget := maxDispatch - totalDispatched; quantum > remBudget {
			quantum = remBudget
		}
		if quantum < 1 {
			break
		}
		claimed := a.scanProjectWithLimit(ctx, bestProj, quantum)
		if claimed == 0 {
			exhausted[bestProj] = true
		} else {
			totalDispatched += claimed
		}
	}

	// Pass 2: work-conserving spillover over ONLY non-exhausted active projects so idle projects
	// never dilute shared-disk weights or leave concurrency unused.
	var (
		spillActive  []string
		spillTargets map[string]int
		spillCap     int
		spillDirty   = true
	)
	for totalDispatched < maxDispatch && !a.paused.Load() && !a.awaitingDisk() && a.workGate.Free() > 0 && ctx.Err() == nil {
		curCap := a.workGate.Limit()
		if curCap < 1 {
			curCap = 1
		}
		if spillDirty || curCap != spillCap {
			spillActive = spillActive[:0]
			for _, p := range ordered {
				if !exhausted[p] {
					spillActive = append(spillActive, p)
				}
			}
			if len(spillActive) == 0 {
				break
			}
			spillCap = curCap
			spillShare := computeDiskSharesFromRoots(spillActive, projRoots)
			spillTargets = computeFairTargets(spillActive, spillCap, spillShare, manualWeights)
			spillDirty = false
		}

		inFlight := a.snapshotProjectInFlight()
		bestProj := ""
		bestRatio := math.Inf(1)
		m := len(spillActive)
		for i := 0; i < m; i++ {
			p := spillActive[(tieCursor+i)%m]
			t := spillTargets[p]
			if t < 1 {
				t = 1
			}
			ratio := float64(inFlight[p]) / float64(t)
			if bestProj == "" || ratio < bestRatio-1e-9 {
				bestProj = p
				bestRatio = ratio
			}
		}
		if bestProj == "" {
			break
		}
		tieCursor = (tieCursor + 1) % m

		free := a.workGate.Free()
		quantum := free
		if m > 1 {
			if t := spillTargets[bestProj]; t > inFlight[bestProj] {
				quantum = t - inFlight[bestProj]
			} else if q := free / m; q >= 1 {
				quantum = q
			} else {
				quantum = 1
			}
		}
		if quantum > free {
			quantum = free
		}
		if quantum > batchCap {
			quantum = batchCap
		}
		if remBudget := maxDispatch - totalDispatched; quantum > remBudget {
			quantum = remBudget
		}
		if quantum < 1 {
			break
		}
		claimed := a.scanProjectWithLimit(ctx, bestProj, quantum)
		if claimed == 0 {
			exhausted[bestProj] = true
			spillDirty = true
		} else {
			totalDispatched += claimed
		}
	}
}

func sanitizeProjectWeightsDirective(raw map[string]int) map[string]int {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]int, len(raw))
	for k, v := range raw {
		p := strings.TrimSpace(k)
		if p == "" || v <= 0 || !SafeProjectSubdir(p) {
			continue
		}
		if v > 10000 {
			v = 10000
		}
		out[p] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

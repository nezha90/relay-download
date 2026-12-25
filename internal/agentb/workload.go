package agentb

import (
	"sort"
	"sync"
	"time"

	"relay-download/internal/protocol"
)

// WorkloadTier classifies the receiver's live file-size distribution independently of
// the network line profile (2D orthogonal model: Line Profile x Workload File Size).
type WorkloadTier string

const (
	WorkloadUnknown WorkloadTier = "unknown"
	WorkloadSmall   WorkloadTier = "small"  // < 2 MiB (images, JSON/subtitle companions, short clips)
	WorkloadMedium  WorkloadTier = "medium" // 2 MiB .. 100 MiB (podcasts, standard media)
	WorkloadLarge   WorkloadTier = "large"  // 100 MiB .. 2 GiB (HD video, medium archives)
	WorkloadHuge    WorkloadTier = "huge"   // >= 2 GiB (TAR archives, 4K long video)

	workloadSmallMaxBytes      int64 = 2 << 20
	workloadLargeMinBytes      int64 = 100 << 20
	workloadHugeMinBytes       int64 = 2 << 30
	tinyCompanionMaxBytes      int64 = 256 << 10 // <= 256 KiB metadata/subtitle companion fast-lane threshold
	workloadSampleRingCap            = 64
	workloadSampleMaxAgeSec          = 120
	maxDynamicClaimBatch             = 256 // matches agent-a handleClaimBatch ceiling
	maxDynamicAckBatch               = 256 // safely within agent-a handleBatchAck 512 ceiling
	maxCompanionFastLaneSlots        = 32
)

// ClassifyFileSizeTier maps a representative file size (bytes) to its orthogonal WorkloadTier.
func ClassifyFileSizeTier(bytes int64) WorkloadTier {
	switch {
	case bytes <= 0:
		return WorkloadUnknown
	case bytes < workloadSmallMaxBytes:
		return WorkloadSmall
	case bytes < workloadLargeMinBytes:
		return WorkloadMedium
	case bytes < workloadHugeMinBytes:
		return WorkloadLarge
	default:
		return WorkloadHuge
	}
}

// workloadProfiler tracks recent claimed file sizes and queue hints in O(1) bounded memory,
// using byte-weighted median sizing so mixed batches (e.g. 20 MiB audio + 8 KiB .info.json)
// are never misclassified as small-file workloads.
type workloadProfiler struct {
	mu           sync.Mutex
	sizeRing     [workloadSampleRingCap]int64
	timeRing     [workloadSampleRingCap]int64
	pos          int
	count        int
	hintAvgBytes int64
	hintAtSec    int64
}

func newWorkloadProfiler() *workloadProfiler {
	return &workloadProfiler{}
}

// RecordQueueHint captures zero-RTT queue-level average size from Center's DiscoverCandidate
// (ReadyBytes / ReadyCount) before the first claim-batch completes.
func (w *workloadProfiler) RecordQueueHint(now time.Time, readyCount int, readyBytes int64) {
	if w == nil || readyCount <= 0 || readyBytes <= 0 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	avg := readyBytes / int64(readyCount)
	if avg <= 0 {
		return
	}
	w.mu.Lock()
	w.hintAvgBytes = avg
	w.hintAtSec = now.Unix()
	w.mu.Unlock()
}

// RecordClaimedSizes records exact ClaimResp.Size values from a claimed batch.
func (w *workloadProfiler) RecordClaimedSizes(now time.Time, sizes []int64) {
	if w == nil || len(sizes) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	sec := now.Unix()
	w.mu.Lock()
	for _, sz := range sizes {
		if sz <= 0 {
			continue
		}
		w.sizeRing[w.pos] = sz
		w.timeRing[w.pos] = sec
		w.pos = (w.pos + 1) % workloadSampleRingCap
		if w.count < workloadSampleRingCap {
			w.count++
		}
	}
	w.mu.Unlock()
}

// Classify returns the current orthogonal WorkloadTier and byte-weighted representative size.
// Byte-weighted median finds the file size at which 50% of cumulative bytes sit, making
// classification immune to 1:1 tiny companion files (.info.json/.vtt) alongside media files.
func (w *workloadProfiler) Classify(now time.Time) (WorkloadTier, int64) {
	if w == nil {
		return WorkloadUnknown, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	minSec := now.Unix() - workloadSampleMaxAgeSec

	w.mu.Lock()
	sizes := make([]int64, 0, w.count)
	var totalBytes int64
	for i := 0; i < w.count; i++ {
		if w.timeRing[i] >= minSec && w.sizeRing[i] > 0 {
			sizes = append(sizes, w.sizeRing[i])
			totalBytes += w.sizeRing[i]
		}
	}
	hintAvg := int64(0)
	if w.hintAtSec >= minSec {
		hintAvg = w.hintAvgBytes
	}
	w.mu.Unlock()

	if len(sizes) >= 3 && totalBytes > 0 {
		sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
		half := totalBytes / 2
		var acc int64
		rep := sizes[len(sizes)-1]
		for _, sz := range sizes {
			acc += sz
			if acc >= half {
				rep = sz
				break
			}
		}
		return ClassifyFileSizeTier(rep), rep
	}
	if hintAvg > 0 {
		return ClassifyFileSizeTier(hintAvg), hintAvg
	}
	if len(sizes) > 0 {
		sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
		rep := sizes[len(sizes)/2]
		return ClassifyFileSizeTier(rep), rep
	}
	return WorkloadUnknown, 0
}

// computeDynamicClaimBatch sizes each claim-batch RPC using queue avg file size and live
// workload classification so small-file bursts amortize WAN RTT (up to 256/RPC) while huge-file
// queues don't over-lock idle leases.
func computeDynamicClaimBatch(cfgBatch int, candReadyCount int, candReadyBytes int64, liveTier WorkloadTier, liveRepBytes int64) int {
	if cfgBatch < 1 {
		cfgBatch = 32
	}
	repBytes := liveRepBytes
	tier := liveTier
	if candReadyCount > 0 && candReadyBytes > 0 {
		candAvg := candReadyBytes / int64(candReadyCount)
		if tier == WorkloadUnknown || candAvg < workloadSmallMaxBytes {
			repBytes = candAvg
			tier = ClassifyFileSizeTier(candAvg)
		}
	}
	switch tier {
	case WorkloadSmall:
		target := 192
		if repBytes > 0 && repBytes <= tinyCompanionMaxBytes {
			target = maxDynamicClaimBatch
		}
		if cfgBatch > target {
			target = cfgBatch
		}
		if target > maxDynamicClaimBatch {
			target = maxDynamicClaimBatch
		}
		return target
	case WorkloadLarge, WorkloadHuge:
		if cfgBatch > 16 {
			return 16
		}
		return cfgBatch
	default:
		if cfgBatch > maxDynamicClaimBatch {
			return maxDynamicClaimBatch
		}
		return cfgBatch
	}
}

// computeElasticChunkWorkers determines the optimal parallel Range chunk concurrency for a single
// file based on file size, current streamGate budget, total active files in flight, concurrent
// large files, writable disk count, and network line profile. Returns 1 for single-stream
// downloads (zero chunk/bitmap overhead).
func computeElasticChunkWorkers(fileSize int64, cfgChunkConc, cfgChunkSizeMB, cfgChunkThreshMB, streamLimit, totalInFlight, activeLarge, activeDisks int, lineProfile string) int {
	if fileSize <= 0 {
		return 1
	}
	if activeLarge < 1 {
		activeLarge = 1
	}
	if totalInFlight < activeLarge {
		totalInFlight = activeLarge
	}
	if activeDisks < 1 {
		activeDisks = 1
	}

	// 1. Honor explicit operator/test chunk_concurrency > 1 above configured threshold,
	//    while still allowing elastic scale-up when a few huge files have ample spare streams.
	if cfgChunkConc > 1 {
		thresh := int64(cfgChunkThreshMB) << 20
		if thresh <= 0 {
			thresh = 4 << 20
		}
		if fileSize < thresh {
			return 1
		}
		workers := cfgChunkConc
		if fileSize >= workloadLargeMinBytes && streamLimit > 0 {
			elastic := elasticTargetForLargeFile(fileSize, streamLimit, totalInFlight, activeLarge, activeDisks, lineProfile)
			if elastic > workers {
				workers = elastic
			}
		}
		return clampWorkersToChunks(workers, fileSize, cfgChunkSizeMB)
	}

	// 2. Default mode (cfgChunkConc <= 1):
	//    - Small & medium files (< 100 MiB) ALWAYS stay single-stream.
	//    - Large files (100 MiB .. 2 GiB) stay single-stream whenever totalInFlight >= 8
	//      so high-concurrency queues (e.g. 28-200 concurrent podcast files) NEVER multiply
	//      TCP sockets or random-write HDD seeks; ONLY elastically chunk scarce large/huge
	//      files when genuine spare streamGate budget exists after accounting for sibling files.
	if fileSize < workloadLargeMinBytes {
		return 1
	}
	if fileSize < workloadHugeMinBytes && totalInFlight >= 8 {
		return 1
	}
	workers := elasticTargetForLargeFile(fileSize, streamLimit, totalInFlight, activeLarge, activeDisks, lineProfile)
	return clampWorkersToChunks(workers, fileSize, cfgChunkSizeMB)
}

func elasticTargetForLargeFile(fileSize int64, streamLimit, totalInFlight, activeLarge, activeDisks int, lineProfile string) int {
	if streamLimit < 2 {
		return 1
	}
	nonLargeInFlight := totalInFlight - activeLarge
	if nonLargeInFlight < 0 {
		nonLargeInFlight = 0
	}
	spareBudget := streamLimit - nonLargeInFlight
	if spareBudget < 2 {
		return 1
	}
	perFile := spareBudget / max(activeLarge, 1)
	if perFile < 2 {
		return 1
	}

	var maxPerFile int
	var perDiskCap int
	if fileSize >= workloadHugeMinBytes {
		maxPerFile = 32
		perDiskCap = activeDisks * 16
	} else {
		maxPerFile = 8
		perDiskCap = activeDisks * 8
	}
	if lineProfile == protocol.NetProfileCGNATFragile && maxPerFile > 16 {
		maxPerFile = 16
	}
	if perDiskCap < maxPerFile {
		maxPerFile = perDiskCap
	}
	if maxPerFile < 2 {
		maxPerFile = 2
	}
	if perFile > maxPerFile {
		perFile = maxPerFile
	}
	return perFile
}

func clampWorkersToChunks(workers int, fileSize int64, baseMB int) int {
	if workers <= 1 {
		return 1
	}
	cs := effectiveChunkSize(fileSize, baseMB)
	numChunks := int((fileSize + cs - 1) / cs)
	if numChunks < 2 {
		return 1
	}
	if workers > numChunks {
		workers = numChunks
	}
	return workers
}

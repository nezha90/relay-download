package agenta

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"

	"relay-download/internal/auth"
	"relay-download/internal/protocol"
	"relay-download/internal/transfer"
)

var (
	bucketFiles         = []byte("files")
	bucketPendingEvents = []byte("pending_events")

	ErrFileNotFound   = errors.New("file not found")
	ErrLeaseInvalid   = errors.New("lease invalid or expired")
	ErrChecksumFailed = errors.New("sha256 mismatch")
	ErrNoReadyFile    = errors.New("no ready file available")
)

type FileRecord struct {
	FileID         string     `json:"file_id"`
	ProjectID      string     `json:"project_id"`
	Filename       string     `json:"filename"`
	DataPath       string     `json:"data_path,omitempty"`
	Size           int64      `json:"size"`
	SHA256         string     `json:"sha256"`
	Status         string     `json:"status"`
	ClaimedBy      string     `json:"claimed_by,omitempty"`
	LeaseID        string     `json:"lease_id,omitempty"`
	LeaseToken     string     `json:"lease_token,omitempty"`
	LeaseTTLSec    int        `json:"lease_ttl_sec,omitempty"`
	LeaseExpiresAt *time.Time `json:"lease_expires_at,omitempty"`
	NextRetryAt    *time.Time `json:"next_retry_at,omitempty"`
	UploadedAt     time.Time  `json:"uploaded_at"`
	RetryCount     int        `json:"retry_count"`
}

func cloneFileRecord(r FileRecord) FileRecord {
	cp := r
	if r.LeaseExpiresAt != nil {
		t := *r.LeaseExpiresAt
		cp.LeaseExpiresAt = &t
	}
	if r.NextRetryAt != nil {
		t := *r.NextRetryAt
		cp.NextRetryAt = &t
	}
	return cp
}

type deletedEntry struct {
	leaseID        string
	leaseTokenHash string
	bNodeID        string
	deletedAt      time.Time
}

type affinityEntry struct {
	bNodeID   string
	expiresAt time.Time
}

const (
	maxAffinityEntries  = 200_000
	affinityTTL         = 10 * time.Minute
	stickyGraceWindow   = 45 * time.Second
	hrwGraceWindow      = 15 * time.Second
	receiverAliveWindow = 30 * time.Second
)

type Store struct {
	db      *bolt.DB
	claimMu sync.Mutex

	idxMu   sync.RWMutex
	records map[string]FileRecord

	mu          sync.Mutex
	deleted     map[string]deletedEntry
	deletedList []string

	affMu           sync.RWMutex
	groupAffinity   map[string]affinityEntry // projectID+"\x00"+groupKey -> sticky receiver
	receiverSeen    map[string]time.Time     // bNodeID -> last claim activity
	activeReceivers map[string][]string      // projectID -> sorted online receiver IDs from Center
	projectAffinity map[string]bool          // projectID -> group_affinity enabled (default true)
	affClaimCounter uint64
}

func OpenStore(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, err
	}
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open agent-a boltdb: %w", err)
	}
	records := make(map[string]FileRecord)
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketFiles)
		if err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(bucketPendingEvents); err != nil {
			return err
		}
		// Hydrate synchronized in-memory index once at startup for O(1) 10Gbps hot-path reads.
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var rec FileRecord
			if err := json.Unmarshal(v, &rec); err == nil && rec.FileID != "" {
				records[rec.FileID] = rec
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{
		db:              db,
		records:         records,
		deleted:         make(map[string]deletedEntry),
		groupAffinity:   make(map[string]affinityEntry),
		receiverSeen:    make(map[string]time.Time),
		activeReceivers: make(map[string][]string),
		projectAffinity: make(map[string]bool),
	}, nil
}

// SetRoutingState updates the Center-reported active receiver list and per-project affinity flags
// so ClaimBatch can route paired media assets (<video_id>.*) to the same receiver across nodes.
func (s *Store) SetRoutingState(activeReceivers map[string][]string, projectAffinity map[string]bool) {
	s.affMu.Lock()
	if activeReceivers != nil {
		cp := make(map[string][]string, len(activeReceivers))
		for k, v := range activeReceivers {
			cp[k] = append([]string(nil), v...)
		}
		s.activeReceivers = cp
	}
	if projectAffinity != nil {
		cp := make(map[string]bool, len(projectAffinity))
		for k, v := range projectAffinity {
			cp[k] = v
		}
		s.projectAffinity = cp
	}
	s.affMu.Unlock()
}

func (s *Store) isGroupAffinityEnabled(projectID string) bool {
	s.affMu.RLock()
	enabled, ok := s.projectAffinity[projectID]
	s.affMu.RUnlock()
	if !ok {
		return true
	}
	return enabled
}

func (s *Store) recordGroupAffinityLocked(projectID, groupKey, bNodeID string, now time.Time) {
	if s.groupAffinity == nil {
		s.groupAffinity = make(map[string]affinityEntry)
	}
	s.groupAffinity[projectID+"\x00"+groupKey] = affinityEntry{
		bNodeID:   bNodeID,
		expiresAt: now.Add(affinityTTL),
	}
	s.affClaimCounter++
	if len(s.groupAffinity) > maxAffinityEntries || s.affClaimCounter%4096 == 0 {
		for k, ent := range s.groupAffinity {
			if !ent.expiresAt.After(now) {
				delete(s.groupAffinity, k)
			}
		}
		// Hard cap safety if bursts exceed maxAffinityEntries within TTL.
		if len(s.groupAffinity) > maxAffinityEntries {
			drop := len(s.groupAffinity) - maxAffinityEntries*3/4
			for k := range s.groupAffinity {
				delete(s.groupAffinity, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
	}
}

func (s *Store) Close() error {
	return s.db.Close()
}

func putPendingEventTx(tx *bolt.Tx, ev *protocol.SummaryEvent) error {
	if ev == nil || ev.EventID == "" {
		return nil
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketPendingEvents).Put([]byte(ev.EventID), raw)
}

func (s *Store) PutReady(rec FileRecord, ev *protocol.SummaryEvent) error {
	rec.Status = protocol.FileStatusReady
	rec.ClaimedBy = ""
	rec.LeaseID = ""
	rec.LeaseToken = ""
	rec.LeaseExpiresAt = nil
	if rec.UploadedAt.IsZero() {
		rec.UploadedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// Use db.Batch so concurrent PUT uploads coalesce into a single BoltDB fsync while preserving ACID durability.
	if err := s.db.Batch(func(tx *bolt.Tx) error {
		if err := tx.Bucket(bucketFiles).Put([]byte(rec.FileID), raw); err != nil {
			return err
		}
		return putPendingEventTx(tx, ev)
	}); err != nil {
		return err
	}
	s.idxMu.Lock()
	s.records[rec.FileID] = cloneFileRecord(rec)
	s.idxMu.Unlock()
	return nil
}

func (s *Store) PutReadyBatch(recs []FileRecord, evs []*protocol.SummaryEvent) error {
	if len(recs) == 0 {
		return nil
	}
	now := time.Now().UTC()
	prepared := make([]FileRecord, len(recs))
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketFiles)
		for i := range recs {
			rec := recs[i]
			rec.Status = protocol.FileStatusReady
			rec.ClaimedBy = ""
			rec.LeaseID = ""
			rec.LeaseToken = ""
			rec.LeaseExpiresAt = nil
			if rec.UploadedAt.IsZero() {
				rec.UploadedAt = now
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(rec.FileID), raw); err != nil {
				return err
			}
			prepared[i] = rec
		}
		for _, ev := range evs {
			if err := putPendingEventTx(tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.idxMu.Lock()
	for _, rec := range prepared {
		s.records[rec.FileID] = cloneFileRecord(rec)
	}
	s.idxMu.Unlock()
	return nil
}

// Get returns a file record in O(1) directly from the synchronized in-memory index.
func (s *Store) Get(fileID string) (*FileRecord, error) {
	s.idxMu.RLock()
	rec, ok := s.records[fileID]
	s.idxMu.RUnlock()
	if !ok {
		return nil, ErrFileNotFound
	}
	cp := cloneFileRecord(rec)
	return &cp, nil
}

func (s *Store) DataPathFor(fileID string) string {
	s.idxMu.RLock()
	rec, ok := s.records[fileID]
	s.idxMu.RUnlock()
	if !ok {
		return ""
	}
	return rec.DataPath
}

func (s *Store) AllFilePaths() map[string]string {
	s.idxMu.RLock()
	out := make(map[string]string, len(s.records))
	for id, rec := range s.records {
		out[id] = rec.DataPath
	}
	s.idxMu.RUnlock()
	return out
}

// CountFilesInRoot returns the number of queued (ready or claimed) files residing under storage root.
func (s *Store) CountFilesInRoot(root, defaultReadyDir string) int {
	cleanRoot := filepath.Clean(strings.TrimSpace(root))
	if cleanRoot == "" || cleanRoot == "." {
		return 0
	}
	prefix := cleanRoot + string(filepath.Separator)
	s.idxMu.RLock()
	defer s.idxMu.RUnlock()
	n := 0
	for _, rec := range s.records {
		p := rec.DataPath
		if p == "" {
			p = filepath.Join(defaultReadyDir, rec.FileID+".dat")
		}
		if strings.HasPrefix(filepath.Clean(p), prefix) {
			n++
		}
	}
	return n
}

// ClaimNext atomically picks the oldest READY file for projectID that fits availDiskBytes
// and transitions it to CLAIMED with a fresh lease.
func (s *Store) ClaimNext(projectID, bNodeID string, availDiskBytes uint64, leaseTTL time.Duration) (*FileRecord, error) {
	recs, err := s.claimBatch(projectID, bNodeID, availDiskBytes, leaseTTL, 1, true)
	if err != nil {
		return nil, err
	}
	cp := cloneFileRecord(recs[0])
	return &cp, nil
}

// ClaimBatch selects up to maxCount oldest eligible files from the in-memory index in microseconds
// and persists ONLY the claimed records in a single BoltDB write transaction.
// When asset-group affinity is enabled (default), paired files sharing the same MediaAffinityKey
// (e.g. <video_id>.m4a + <video_id>.info.json) are claimed atomically together and routed to the
// same receiver node via sticky affinity + cross-node HRW rendezvous hashing with automatic failover.
func (s *Store) ClaimBatch(projectID, bNodeID string, availDiskBytes uint64, leaseTTL time.Duration, maxCount int) ([]FileRecord, error) {
	return s.claimBatch(projectID, bNodeID, availDiskBytes, leaseTTL, maxCount, false)
}

func (s *Store) claimBatch(projectID, bNodeID string, availDiskBytes uint64, leaseTTL time.Duration, maxCount int, strictMax bool) ([]FileRecord, error) {
	if maxCount <= 0 {
		maxCount = 1
	}
	if maxCount > 256 {
		maxCount = 256
	}

	s.claimMu.Lock()
	defer s.claimMu.Unlock()

	now := time.Now().UTC()
	affinityOn := s.isGroupAffinityEnabled(projectID)

	s.affMu.Lock()
	if s.receiverSeen == nil {
		s.receiverSeen = make(map[string]time.Time)
	}
	s.receiverSeen[bNodeID] = now
	receivers := append([]string(nil), s.activeReceivers[projectID]...)
	receiverSet := make(map[string]struct{}, len(receivers))
	for _, rID := range receivers {
		receiverSet[rID] = struct{}{}
	}
	s.affMu.Unlock()

	// Snapshot eligible candidates (and active unexpired claimed group owners) from RAM without BoltDB reads.
	s.idxMu.RLock()
	var candidates []FileRecord
	activeGroupOwner := make(map[string]string)
	for _, rec := range s.records {
		if rec.ProjectID != projectID {
			continue
		}
		isReady := rec.Status == protocol.FileStatusReady && (rec.NextRetryAt == nil || !rec.NextRetryAt.After(now))
		if !isReady && rec.Status == protocol.FileStatusClaimed && rec.LeaseExpiresAt != nil && !rec.LeaseExpiresAt.After(now) {
			isReady = true
		}
		if !isReady {
			if affinityOn && rec.Status == protocol.FileStatusClaimed && rec.ClaimedBy != "" && rec.LeaseExpiresAt != nil && rec.LeaseExpiresAt.After(now) {
				gk := transfer.MediaAffinityKey(rec.Filename)
				if _, exists := activeGroupOwner[gk]; !exists {
					activeGroupOwner[gk] = rec.ClaimedBy
				}
			}
			continue
		}
		if availDiskBytes > 0 && uint64(rec.Size) > availDiskBytes {
			continue
		}
		candidates = append(candidates, cloneFileRecord(rec))
	}
	s.idxMu.RUnlock()

	if len(candidates) == 0 {
		return nil, ErrNoReadyFile
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].UploadedAt.Equal(candidates[j].UploadedAt) {
			return candidates[i].FileID < candidates[j].FileID
		}
		return candidates[i].UploadedAt.Before(candidates[j].UploadedAt)
	})

	type assetGroup struct {
		key        string
		oldest     time.Time
		files      []FileRecord
		totalBytes uint64
		hasRetry   bool
	}

	var orderedGroups []*assetGroup
	if !affinityOn {
		orderedGroups = make([]*assetGroup, len(candidates))
		for i, c := range candidates {
			sz := uint64(0)
			if c.Size > 0 {
				sz = uint64(c.Size)
			}
			orderedGroups[i] = &assetGroup{
				key:        c.FileID,
				oldest:     c.UploadedAt,
				files:      []FileRecord{c},
				totalBytes: sz,
			}
		}
	} else {
		byKey := make(map[string]*assetGroup, len(candidates))
		for _, c := range candidates {
			gk := transfer.MediaAffinityKey(c.Filename)
			g, ok := byKey[gk]
			if !ok {
				g = &assetGroup{key: gk, oldest: c.UploadedAt}
				byKey[gk] = g
				orderedGroups = append(orderedGroups, g)
			}
			g.files = append(g.files, c)
			if c.UploadedAt.Before(g.oldest) {
				g.oldest = c.UploadedAt
			}
			if c.Size > 0 {
				g.totalBytes += uint64(c.Size)
			}
			if c.RetryCount > 0 || (c.Status == protocol.FileStatusClaimed && c.LeaseExpiresAt != nil && !c.LeaseExpiresAt.After(now)) {
				g.hasRetry = true
			}
		}
		sort.Slice(orderedGroups, func(i, j int) bool {
			if orderedGroups[i].oldest.Equal(orderedGroups[j].oldest) {
				return orderedGroups[i].key < orderedGroups[j].key
			}
			return orderedGroups[i].oldest.Before(orderedGroups[j].oldest)
		})

		// Filter out groups currently reserved for another live receiver (active sibling lease,
		// sticky affinity within grace window, or HRW rendezvous owner within grace window).
		// Retried / lease-expired groups bypass reservations so healthy receivers take over immediately.
		// Groups already sticky to bNodeID are prioritized first so paired assets finish together cleanly.
		s.affMu.RLock()
		isReceiverAlive := func(nodeID string) bool {
			if _, ok := receiverSet[nodeID]; ok {
				return true
			}
			if seen, ok := s.receiverSeen[nodeID]; ok && now.Sub(seen) <= receiverAliveWindow {
				return true
			}
			return false
		}
		var ownedFirst []*assetGroup
		var normalGroups []*assetGroup
		for _, g := range orderedGroups {
			if g.hasRetry {
				normalGroups = append(normalGroups, g)
				continue
			}
			if owner, ok := activeGroupOwner[g.key]; ok {
				if owner != bNodeID {
					continue
				}
				ownedFirst = append(ownedFirst, g)
				continue
			}
			if ent, ok := s.groupAffinity[projectID+"\x00"+g.key]; ok && ent.bNodeID != "" && now.Before(ent.expiresAt) {
				if ent.bNodeID == bNodeID {
					ownedFirst = append(ownedFirst, g)
					continue
				}
				if isReceiverAlive(ent.bNodeID) && now.Sub(g.oldest) < stickyGraceWindow {
					continue
				}
			} else if len(receivers) > 1 {
				if _, selfKnown := receiverSet[bNodeID]; selfKnown {
					hrw := transfer.RendezvousOwner(projectID, g.key, receivers)
					if hrw != "" && hrw != bNodeID && now.Sub(g.oldest) < hrwGraceWindow {
						continue
					}
				}
			}
			normalGroups = append(normalGroups, g)
		}
		s.affMu.RUnlock()
		orderedGroups = append(ownedFirst, normalGroups...)
	}

	if len(orderedGroups) == 0 {
		return nil, ErrNoReadyFile
	}

	var chosen []FileRecord
	var claimedGroupKeys []string
	exp := now.Add(leaseTTL)
	ttlSec := int(leaseTTL / time.Second)
	remainingBudget := availDiskBytes

	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketFiles)
		for _, grp := range orderedGroups {
			if len(chosen) >= maxCount {
				break
			}
			// Re-verify durable state of every file in this group inside the tx.
			var readyFiles []FileRecord
			var grpBytes uint64
			for _, cand := range grp.files {
				raw := b.Get([]byte(cand.FileID))
				if raw == nil {
					continue
				}
				var rec FileRecord
				if err := json.Unmarshal(raw, &rec); err != nil {
					continue
				}
				isReady := rec.Status == protocol.FileStatusReady && (rec.NextRetryAt == nil || !rec.NextRetryAt.After(now))
				if !isReady && rec.Status == protocol.FileStatusClaimed && rec.LeaseExpiresAt != nil && !rec.LeaseExpiresAt.After(now) {
					isReady = true
					rec.RetryCount++
				}
				if !isReady {
					continue
				}
				readyFiles = append(readyFiles, rec)
				if rec.Size > 0 {
					grpBytes += uint64(rec.Size)
				}
			}
			if len(readyFiles) == 0 {
				continue
			}

			// Never exceed maxCount when strictMax is set (e.g. single-file ClaimNext): claiming
			// extra siblings here would discard recs[1:] and orphan their leases until leaseTTL.
			// Sticky groupAffinity still pins the group to bNodeID so siblings follow immediately.
			if strictMax && len(chosen)+len(readyFiles) > maxCount {
				rem := maxCount - len(chosen)
				if rem <= 0 {
					break
				}
				readyFiles = readyFiles[:rem]
				grpBytes = 0
				for _, rec := range readyFiles {
					if rec.Size > 0 {
						grpBytes += uint64(rec.Size)
					}
				}
			}

			// Preserve atomic whole-group claiming: never split a ready group across batches.
			if affinityOn && len(chosen) > 0 && len(chosen)+len(readyFiles) > maxCount {
				continue
			}
			if availDiskBytes > 0 && grpBytes > remainingBudget {
				if len(chosen) > 0 || len(readyFiles) == 1 {
					continue
				}
				// Single group larger than available disk budget when nothing claimed yet: fall back to files that fit.
				var subset []FileRecord
				var subBytes uint64
				for _, rec := range readyFiles {
					sz := uint64(0)
					if rec.Size > 0 {
						sz = uint64(rec.Size)
					}
					if subBytes+sz <= remainingBudget {
						subset = append(subset, rec)
						subBytes += sz
					}
				}
				if len(subset) == 0 {
					continue
				}
				readyFiles = subset
				grpBytes = subBytes
			}

			for _, rec := range readyFiles {
				rec.Status = protocol.FileStatusClaimed
				rec.ClaimedBy = bNodeID
				rec.LeaseID = uuid.NewString()
				rec.LeaseToken = auth.GenerateRandomToken(24)
				rec.LeaseTTLSec = ttlSec
				e := exp
				rec.LeaseExpiresAt = &e
				rec.NextRetryAt = nil

				out, err := json.Marshal(&rec)
				if err != nil {
					return err
				}
				if err := b.Put([]byte(rec.FileID), out); err != nil {
					return err
				}
				chosen = append(chosen, rec)
			}
			if availDiskBytes > 0 {
				if grpBytes >= remainingBudget {
					remainingBudget = 0
				} else {
					remainingBudget -= grpBytes
				}
			}
			if affinityOn {
				claimedGroupKeys = append(claimedGroupKeys, grp.key)
			}
		}
		if len(chosen) == 0 {
			return ErrNoReadyFile
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	s.idxMu.Lock()
	for _, rec := range chosen {
		s.records[rec.FileID] = cloneFileRecord(rec)
	}
	s.idxMu.Unlock()

	if affinityOn && len(claimedGroupKeys) > 0 {
		s.affMu.Lock()
		for _, gk := range claimedGroupKeys {
			s.recordGroupAffinityLocked(projectID, gk, bNodeID, now)
		}
		s.affMu.Unlock()
	}
	return chosen, nil
}

// VerifyActiveLease checks the lease in O(1) from RAM — zero BoltDB reads on 10Gbps range streams.
func (s *Store) VerifyActiveLease(fileID, leaseToken string) (*FileRecord, error) {
	rec, err := s.Get(fileID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if rec.Status != protocol.FileStatusClaimed || rec.LeaseExpiresAt == nil || !rec.LeaseExpiresAt.After(now) {
		return nil, ErrLeaseInvalid
	}
	if !auth.EqualConstantTime(leaseToken, rec.LeaseToken) {
		return nil, ErrLeaseInvalid
	}
	return rec, nil
}

func (s *Store) RenewLease(fileID, leaseID, leaseToken, bNodeID string, leaseTTL time.Duration) (time.Time, error) {
	now := time.Now().UTC()
	// Fast O(1) RAM rejection for invalid/expired leases before hitting BoltDB.
	s.idxMu.RLock()
	cur, ok := s.records[fileID]
	s.idxMu.RUnlock()
	if !ok {
		return time.Time{}, ErrFileNotFound
	}
	if cur.Status != protocol.FileStatusClaimed || cur.LeaseExpiresAt == nil || !cur.LeaseExpiresAt.After(now) ||
		!auth.EqualConstantTime(leaseToken, cur.LeaseToken) ||
		(leaseID != "" && cur.LeaseID != leaseID) ||
		(bNodeID != "" && cur.ClaimedBy != bNodeID) {
		return time.Time{}, ErrLeaseInvalid
	}

	var newExp time.Time
	var updated FileRecord
	// Coalesce concurrent 10Gbps lease renewals via db.Batch.
	err := s.db.Batch(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketFiles)
		raw := b.Get([]byte(fileID))
		if raw == nil {
			return ErrFileNotFound
		}
		var rec FileRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.Status != protocol.FileStatusClaimed || rec.LeaseExpiresAt == nil || !rec.LeaseExpiresAt.After(now) {
			return ErrLeaseInvalid
		}
		if !auth.EqualConstantTime(leaseToken, rec.LeaseToken) {
			return ErrLeaseInvalid
		}
		if leaseID != "" && rec.LeaseID != leaseID {
			return ErrLeaseInvalid
		}
		if bNodeID != "" && rec.ClaimedBy != bNodeID {
			return ErrLeaseInvalid
		}
		newExp = now.Add(leaseTTL)
		e := newExp
		rec.LeaseExpiresAt = &e
		out, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(fileID), out); err != nil {
			return err
		}
		updated = rec
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}

	s.idxMu.Lock()
	if existing, ok := s.records[fileID]; ok && existing.LeaseID == updated.LeaseID {
		if existing.LeaseExpiresAt == nil || (updated.LeaseExpiresAt != nil && updated.LeaseExpiresAt.After(*existing.LeaseExpiresAt)) {
			s.records[fileID] = cloneFileRecord(updated)
		}
	}
	s.idxMu.Unlock()
	return newExp, nil
}

func (s *Store) IsRecentlyDeletedFor(fileID, leaseID, leaseToken, bNodeID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.deleted[fileID]
	if !ok {
		return false
	}
	if time.Since(ent.deletedAt) > 2*time.Hour {
		delete(s.deleted, fileID)
		return false
	}
	return ent.leaseID == leaseID && ent.bNodeID == bNodeID && auth.VerifyTokenHash(leaseToken, ent.leaseTokenHash)
}

func (s *Store) markDeleted(fileID, leaseID, leaseToken, bNodeID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.deleted[fileID]; !exists {
		s.deletedList = append(s.deletedList, fileID)
	}
	s.deleted[fileID] = deletedEntry{
		leaseID:        leaseID,
		leaseTokenHash: auth.HashToken(leaseToken),
		bNodeID:        bNodeID,
		deletedAt:      time.Now(),
	}
	const maxLRU = 100000
	for len(s.deletedList) > maxLRU {
		oldest := s.deletedList[0]
		s.deletedList = s.deletedList[1:]
		delete(s.deleted, oldest)
	}
}

// BatchAckAndRemove validates a batch of ACK items in a single BoltDB write transaction.
// Only items whose lease_id, lease_token, b_node_id, and sha256 ALL match the active record
// are removed from BoltDB and returned in deletedRecs for spool cleanup.
func (s *Store) BatchAckAndRemove(
	bNodeID string,
	items []protocol.BatchAckItem,
	removeFile func(fileID string) error,
	buildEvent func(rec FileRecord, durationMs int64) *protocol.SummaryEvent,
) ([]protocol.BatchAckItemResult, []FileRecord, error) {
	results := make([]protocol.BatchAckItemResult, len(items))
	type verifiedItem struct {
		rec        FileRecord
		leaseID    string
		leaseToken string
	}
	var verified []verifiedItem

	needTx := false
	var missingIdx []int
	for i, it := range items {
		results[i].FileID = it.FileID
		if it.FileID == "" || it.LeaseID == "" || it.LeaseToken == "" {
			results[i].Status = "lease_invalid"
			results[i].Error = "file_id, lease_id, and lease_token are required"
			continue
		}
		if s.IsRecentlyDeletedFor(it.FileID, it.LeaseID, it.LeaseToken, bNodeID) {
			results[i].Status = "already_deleted"
			continue
		}
	}

	// Fast O(1) RAM lease pre-validation BEFORE acquiring BoltDB's exclusive write lock so
	// invalid/forged/expired batch-ack payloads on public :8443 never stall live uploads/claims.
	s.idxMu.RLock()
	for i, it := range items {
		if results[i].Status != "" {
			continue
		}
		cur, ok := s.records[it.FileID]
		if !ok {
			missingIdx = append(missingIdx, i)
			continue
		}
		if cur.Status != protocol.FileStatusClaimed ||
			!auth.EqualConstantTime(it.LeaseToken, cur.LeaseToken) ||
			cur.LeaseID != it.LeaseID ||
			cur.ClaimedBy != bNodeID {
			results[i].Status = "lease_invalid"
			results[i].Error = "lease invalid or expired"
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(it.SHA256), cur.SHA256) {
			results[i].Status = "checksum_failed"
			results[i].Error = "sha256 mismatch"
			continue
		}
		needTx = true
	}
	s.idxMu.RUnlock()

	for _, i := range missingIdx {
		it := items[i]
		if s.IsRecentlyDeletedFor(it.FileID, it.LeaseID, it.LeaseToken, bNodeID) {
			results[i].Status = "already_deleted"
		} else {
			results[i].Status = "not_found"
			results[i].Error = "file not found"
		}
	}

	if needTx {
		err := s.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucketFiles)
			for i, it := range items {
				if results[i].Status != "" {
					continue
				}
				raw := b.Get([]byte(it.FileID))
				if raw == nil {
					if s.IsRecentlyDeletedFor(it.FileID, it.LeaseID, it.LeaseToken, bNodeID) {
						results[i].Status = "already_deleted"
					} else {
						results[i].Status = "not_found"
						results[i].Error = "file not found"
					}
					continue
				}
				var rec FileRecord
				if err := json.Unmarshal(raw, &rec); err != nil {
					results[i].Status = "error"
					results[i].Error = err.Error()
					continue
				}
				if rec.Status != protocol.FileStatusClaimed ||
					!auth.EqualConstantTime(it.LeaseToken, rec.LeaseToken) ||
					rec.LeaseID != it.LeaseID ||
					rec.ClaimedBy != bNodeID {
					results[i].Status = "lease_invalid"
					results[i].Error = "lease invalid or expired"
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(it.SHA256), rec.SHA256) {
					results[i].Status = "checksum_failed"
					results[i].Error = "sha256 mismatch"
					continue
				}
				if removeFile != nil {
					if err := removeFile(it.FileID); err != nil {
						results[i].Status = "error"
						results[i].Error = err.Error()
						continue
					}
				}
				if err := b.Delete([]byte(it.FileID)); err != nil {
					return err
				}
				if buildEvent != nil {
					if err := putPendingEventTx(tx, buildEvent(rec, it.DurationMs)); err != nil {
						return err
					}
				}
				results[i].Status = "deleted"
				verified = append(verified, verifiedItem{
					rec:        rec,
					leaseID:    it.LeaseID,
					leaseToken: it.LeaseToken,
				})
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}

	deletedRecs := make([]FileRecord, 0, len(verified))
	if len(verified) > 0 {
		// Record deleted tombstones BEFORE removing from s.records so concurrent duplicate ACKs
		// never hit a brief window returning not_found instead of already_deleted.
		for _, v := range verified {
			s.markDeleted(v.rec.FileID, v.leaseID, v.leaseToken, bNodeID)
			deletedRecs = append(deletedRecs, v.rec)
		}
		s.idxMu.Lock()
		for _, v := range verified {
			delete(s.records, v.rec.FileID)
		}
		s.idxMu.Unlock()
	}
	return results, deletedRecs, nil
}

// AckAndRemove validates the lease & SHA256, optionally invokes removeFile to unlink the backing file,
// then deletes the active record and enqueues the summary event in BoltDB atomically
// (or returns nil, true if already deleted).
func (s *Store) AckAndRemove(fileID, leaseID, leaseToken, bNodeID, sha256Hex string, removeFile func(fileID string) error, buildEvent func(rec FileRecord) *protocol.SummaryEvent) (*FileRecord, bool, error) {
	if s.IsRecentlyDeletedFor(fileID, leaseID, leaseToken, bNodeID) {
		return nil, true, nil
	}
	// Fast O(1) RAM lease pre-validation BEFORE taking BoltDB's exclusive write lock.
	s.idxMu.RLock()
	cur, ok := s.records[fileID]
	s.idxMu.RUnlock()
	if !ok {
		if s.IsRecentlyDeletedFor(fileID, leaseID, leaseToken, bNodeID) {
			return nil, true, nil
		}
		return nil, false, ErrFileNotFound
	}
	if cur.Status != protocol.FileStatusClaimed ||
		!auth.EqualConstantTime(leaseToken, cur.LeaseToken) ||
		cur.LeaseID != leaseID ||
		cur.ClaimedBy != bNodeID {
		return nil, false, ErrLeaseInvalid
	}
	if !strings.EqualFold(strings.TrimSpace(sha256Hex), cur.SHA256) {
		return nil, false, ErrChecksumFailed
	}

	var deletedRec FileRecord
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketFiles)
		raw := b.Get([]byte(fileID))
		if raw == nil {
			return ErrFileNotFound
		}
		if err := json.Unmarshal(raw, &deletedRec); err != nil {
			return err
		}
		if deletedRec.Status != protocol.FileStatusClaimed {
			return ErrLeaseInvalid
		}
		if !auth.EqualConstantTime(leaseToken, deletedRec.LeaseToken) || deletedRec.LeaseID != leaseID || deletedRec.ClaimedBy != bNodeID {
			return ErrLeaseInvalid
		}
		if !strings.EqualFold(strings.TrimSpace(sha256Hex), deletedRec.SHA256) {
			return ErrChecksumFailed
		}
		if removeFile != nil {
			if err := removeFile(fileID); err != nil {
				return err
			}
		}
		if err := b.Delete([]byte(fileID)); err != nil {
			return err
		}
		if buildEvent != nil {
			return putPendingEventTx(tx, buildEvent(deletedRec))
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrFileNotFound) && s.IsRecentlyDeletedFor(fileID, leaseID, leaseToken, bNodeID) {
			return nil, true, nil
		}
		return nil, false, err
	}
	s.markDeleted(fileID, leaseID, leaseToken, bNodeID)
	s.idxMu.Lock()
	delete(s.records, fileID)
	s.idxMu.Unlock()
	return &deletedRec, false, nil
}

func (s *Store) Nack(fileID, leaseID, leaseToken, bNodeID string, buildEvent func(rec FileRecord) *protocol.SummaryEvent) (*FileRecord, error) {
	// Fast O(1) RAM lease pre-validation BEFORE taking BoltDB's exclusive write lock.
	s.idxMu.RLock()
	cur, ok := s.records[fileID]
	s.idxMu.RUnlock()
	if !ok {
		return nil, ErrFileNotFound
	}
	if cur.Status != protocol.FileStatusClaimed ||
		!auth.EqualConstantTime(leaseToken, cur.LeaseToken) ||
		cur.LeaseID != leaseID ||
		cur.ClaimedBy != bNodeID {
		return nil, ErrLeaseInvalid
	}

	var rec FileRecord
	now := time.Now().UTC()
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketFiles)
		raw := b.Get([]byte(fileID))
		if raw == nil {
			return ErrFileNotFound
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.Status != protocol.FileStatusClaimed {
			return ErrLeaseInvalid
		}
		if !auth.EqualConstantTime(leaseToken, rec.LeaseToken) || rec.LeaseID != leaseID || rec.ClaimedBy != bNodeID {
			return ErrLeaseInvalid
		}
		rec.Status = protocol.FileStatusReady
		rec.ClaimedBy = ""
		rec.LeaseID = ""
		rec.LeaseToken = ""
		rec.LeaseTTLSec = 0
		rec.LeaseExpiresAt = nil
		rec.RetryCount++
		shift := rec.RetryCount - 1
		if shift > 4 {
			shift = 4
		}
		delay := (2 * time.Second) << shift
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		nextAt := now.Add(delay)
		rec.NextRetryAt = &nextAt
		out, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(fileID), out); err != nil {
			return err
		}
		if buildEvent != nil {
			return putPendingEventTx(tx, buildEvent(rec))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.idxMu.Lock()
	if existing, ok := s.records[fileID]; ok && existing.LeaseID == leaseID {
		s.records[fileID] = cloneFileRecord(rec)
	}
	s.idxMu.Unlock()
	s.affMu.Lock()
	delete(s.groupAffinity, rec.ProjectID+"\x00"+transfer.MediaAffinityKey(rec.Filename))
	s.affMu.Unlock()
	return &rec, nil
}

// ReapExpiredLeases checks the in-memory index first and skips BoltDB entirely when nothing expired.
func (s *Store) ReapExpiredLeases(now time.Time) (int, error) {
	s.idxMu.RLock()
	var expiredIDs []string
	for id, rec := range s.records {
		if (rec.Status == protocol.FileStatusClaimed && rec.LeaseExpiresAt != nil && !rec.LeaseExpiresAt.After(now)) ||
			(rec.Status == protocol.FileStatusReady && rec.NextRetryAt != nil && !rec.NextRetryAt.After(now)) {
			expiredIDs = append(expiredIDs, id)
		}
	}
	s.idxMu.RUnlock()
	if len(expiredIDs) == 0 {
		return 0, nil
	}

	s.claimMu.Lock()
	defer s.claimMu.Unlock()

	reaped := 0
	updated := make([]FileRecord, 0, len(expiredIDs))
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketFiles)
		for _, id := range expiredIDs {
			raw := b.Get([]byte(id))
			if raw == nil {
				continue
			}
			var rec FileRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				continue
			}
			changed := false
			if rec.Status == protocol.FileStatusClaimed && rec.LeaseExpiresAt != nil && !rec.LeaseExpiresAt.After(now) {
				rec.Status = protocol.FileStatusReady
				rec.ClaimedBy = ""
				rec.LeaseID = ""
				rec.LeaseToken = ""
				rec.LeaseTTLSec = 0
				rec.LeaseExpiresAt = nil
				rec.NextRetryAt = nil
				rec.RetryCount++
				changed = true
			} else if rec.Status == protocol.FileStatusReady && rec.NextRetryAt != nil && !rec.NextRetryAt.After(now) {
				rec.NextRetryAt = nil
				changed = true
			}
			if changed {
				out, err := json.Marshal(rec)
				if err != nil {
					return err
				}
				if err := b.Put([]byte(id), out); err != nil {
					return err
				}
				updated = append(updated, rec)
				reaped++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if len(updated) > 0 {
		s.idxMu.Lock()
		for _, rec := range updated {
			if _, ok := s.records[rec.FileID]; ok {
				s.records[rec.FileID] = cloneFileRecord(rec)
			}
		}
		s.idxMu.Unlock()
		s.affMu.Lock()
		for _, rec := range updated {
			delete(s.groupAffinity, rec.ProjectID+"\x00"+transfer.MediaAffinityKey(rec.Filename))
		}
		s.affMu.Unlock()
	}
	return reaped, nil
}

func (s *Store) ListLiveLimit(projectFilter string, limit int) ([]protocol.LiveFileItem, int, bool, error) {
	s.idxMu.RLock()
	items := make([]protocol.LiveFileItem, 0, len(s.records))
	for _, rec := range s.records {
		if projectFilter != "" && rec.ProjectID != projectFilter {
			continue
		}
		cp := cloneFileRecord(rec)
		items = append(items, protocol.LiveFileItem{
			FileID:         cp.FileID,
			ProjectID:      cp.ProjectID,
			Filename:       cp.Filename,
			Size:           cp.Size,
			SHA256:         cp.SHA256,
			Status:         cp.Status,
			ClaimedBy:      cp.ClaimedBy,
			LeaseExpiresAt: cp.LeaseExpiresAt,
			UploadedAt:     cp.UploadedAt,
			RetryCount:     cp.RetryCount,
		})
	}
	s.idxMu.RUnlock()

	sort.Slice(items, func(i, j int) bool {
		return items[i].UploadedAt.Before(items[j].UploadedAt)
	})
	total := len(items)
	truncated := false
	if limit > 0 && len(items) > limit {
		items = items[:limit]
		truncated = true
	}
	return items, total, truncated, nil
}

func (s *Store) ComputeStats(projectFilter string) (readyCount, claimedCount int, readyBytes, claimedBytes int64, err error) {
	s.idxMu.RLock()
	for _, rec := range s.records {
		if projectFilter != "" && rec.ProjectID != projectFilter {
			continue
		}
		switch rec.Status {
		case protocol.FileStatusReady:
			readyCount++
			readyBytes += rec.Size
		case protocol.FileStatusClaimed:
			claimedCount++
			claimedBytes += rec.Size
		}
	}
	s.idxMu.RUnlock()
	return readyCount, claimedCount, readyBytes, claimedBytes, nil
}

func (s *Store) ComputeAvailability() ([]protocol.ProjectAvailability, error) {
	byProj := make(map[string]*protocol.ProjectAvailability)
	now := time.Now().UTC()
	s.idxMu.RLock()
	for _, rec := range s.records {
		av, ok := byProj[rec.ProjectID]
		if !ok {
			av = &protocol.ProjectAvailability{ProjectID: rec.ProjectID}
			byProj[rec.ProjectID] = av
		}
		switch rec.Status {
		case protocol.FileStatusReady:
			if rec.NextRetryAt == nil || !rec.NextRetryAt.After(now) {
				av.ReadyCount++
				av.ReadyBytes += rec.Size
			}
		case protocol.FileStatusClaimed:
			av.ClaimedCount++
		}
	}
	s.idxMu.RUnlock()

	res := make([]protocol.ProjectAvailability, 0, len(byProj))
	for _, v := range byProj {
		res = append(res, *v)
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].ProjectID < res[j].ProjectID
	})
	return res, nil
}

func (s *Store) DeleteRecord(fileID string) error {
	if err := s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketFiles).Delete([]byte(fileID))
	}); err != nil {
		return err
	}
	s.idxMu.Lock()
	delete(s.records, fileID)
	s.idxMu.Unlock()
	return nil
}

func (s *Store) ListPendingEvents(limit int) ([]protocol.SummaryEvent, error) {
	var events []protocol.SummaryEvent
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketPendingEvents).Cursor()
		for k, v := c.First(); k != nil && len(events) < limit; k, v = c.Next() {
			var ev protocol.SummaryEvent
			if err := json.Unmarshal(v, &ev); err == nil {
				events = append(events, ev)
			}
		}
		return nil
	})
	return events, err
}

func (s *Store) DeletePendingEvents(ids []string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPendingEvents)
		for _, id := range ids {
			if err := b.Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
}

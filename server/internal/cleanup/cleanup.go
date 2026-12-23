// Package cleanup deletes files that expired, were downloaded for the last
// time or never received their content, sweeps abandoned uploads, deletes
// content left without a record and drops sessions that can no longer be used.
package cleanup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/blob"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

type Job struct {
	store *store.Store
	blobs blob.Store
	audit *audit.Recorder
	log   *slog.Logger
	now   func() time.Time

	// orphanIntervalStart is the first run or the last orphan sweep.
	orphanIntervalStart time.Time
}

// New returns a job that judges expiry by now.
func New(st *store.Store, blobs blob.Store, auditor *audit.Recorder, log *slog.Logger, now func() time.Time) *Job {
	return &Job{store: st, blobs: blobs, audit: auditor, log: log, now: now}
}

// orphanInterval spaces the orphan sweeps, which list the whole store: they
// catch rare leftovers, and on S3 every listed thousand objects is a request.
// The first sweep also waits an interval, so a vaultd started on the wrong
// database or the wrong storage deletes nothing before it can be stopped.
const orphanInterval = time.Hour

// maxOrphanDeletes bounds what one orphan sweep deletes. Leftovers are rare;
// many at once mean the database and the storage do not belong together.
const maxOrphanDeletes = 100

// Run performs one sweep. For files with content the blob goes first, so a
// failed deletion is retried on the next run instead of leaving an orphan.
// A record whose content never arrived is deleted conditionally, so an upload
// completing at the same moment keeps both its record and its bytes.
func (j *Job) Run(ctx context.Context) error {
	now := j.now()
	purges, err := j.store.Purgeable(ctx, now)
	if err != nil {
		return err
	}
	var errs []error
	purged := 0
	for _, p := range purges {
		// A file whose upload is running waits for a later run.
		if !j.store.Claim(p.ID) {
			continue
		}
		done, err := j.purge(ctx, p)
		j.store.Release(p.ID)
		if err != nil {
			errs = append(errs, err)
		}
		if done {
			purged++
		}
	}
	if purged > 0 {
		j.log.Info("purged files", "count", purged)
	}
	if err := j.store.ExpireTokens(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := j.store.ExpireSessions(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := j.store.ExpireTickets(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := j.audit.Purge(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := j.blobs.Sweep(ctx, now.Add(-store.UploadGrace)); err != nil {
		errs = append(errs, err)
	}
	if j.orphanSweepDue(now) {
		if err := j.deleteOrphans(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// orphanSweepDue reports whether an orphanInterval has passed since the first
// run or the last sweep, and starts the next interval when it has. A sweep
// that then fails waits like any other: a retry on the next run would bring
// a new limit with it, every minute.
func (j *Job) orphanSweepDue(now time.Time) bool {
	if j.orphanIntervalStart.IsZero() {
		j.orphanIntervalStart = now
	}
	if now.Sub(j.orphanIntervalStart) < orphanInterval {
		return false
	}
	j.orphanIntervalStart = now
	return true
}

func (j *Job) purge(ctx context.Context, p store.Purge) (bool, error) {
	if p.Pending {
		deleted, err := j.store.DeleteIfPending(ctx, p.ID)
		if err != nil {
			return false, fmt.Errorf("record %s: %w", p.ID, err)
		}
		return deleted, nil
	}
	if err := j.blobs.Delete(ctx, p.ID); err != nil {
		return false, fmt.Errorf("blob %s: %w", p.ID, err)
	}
	if err := j.store.DeleteFile(ctx, p.ID); err != nil {
		return false, fmt.Errorf("record %s: %w", p.ID, err)
	}
	event := audit.FilePurged
	if p.UsedUp {
		event = audit.FileUsedUp
	}
	j.audit.Record(ctx, event, p.ID, audit.Client{})
	return true, nil
}

// deleteOrphans deletes content that has no record. A crash between the two
// deletions, a content deletion that failed after its record was gone, or a
// lost answer from the store leaves such content behind. Each id is listed
// before its record is looked up, and a record always exists before its
// content, so content still being uploaded is never taken. A sweep deletes
// at most maxOrphanDeletes, failed deletions included, and leaves the rest
// to the next sweep, one orphanInterval later whether this one failed or not.
func (j *Job) deleteOrphans(ctx context.Context) error {
	var errs []error
	found, deleted := 0, 0
	for id, err := range j.blobs.IDs(ctx) {
		if err != nil {
			errs = append(errs, fmt.Errorf("list blobs: %w", err))
			break
		}
		exists, err := j.store.FileExists(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("record %s: %w", id, err))
			break
		}
		if exists {
			continue
		}
		found++
		if found > maxOrphanDeletes {
			continue // counted for the warning below
		}
		if err := j.blobs.Delete(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("orphaned blob %s: %w", id, err))
			continue
		}
		deleted++
	}
	if found > maxOrphanDeletes {
		j.log.Warn("more content without a record than one sweep deletes; check that the database and the storage belong together",
			"found", found, "deleted", deleted, "limit", maxOrphanDeletes)
	} else if deleted > 0 {
		j.log.Info("deleted orphaned content", "count", deleted)
	}
	return errors.Join(errs...)
}

// Loop runs a sweep immediately and then every interval until ctx is done;
// the first orphan sweep comes one orphanInterval after the first run.
// A run gets five intervals at most, so a stalled storage service delays
// cleanup instead of stopping it.
func (j *Job) Loop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 5*interval)
		err := j.Run(run)
		cancel()
		if err != nil && ctx.Err() == nil {
			j.log.Error("cleanup failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

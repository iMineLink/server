/*****************************************************************************

Copyright (c) 1995, 2017, Oracle and/or its affiliates. All Rights Reserved.
Copyright (c) 2013, 2023, MariaDB Corporation.
Copyright (c) 2013, 2014, Fusion-io

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation; version 2 of the License.

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program; if not, write to the Free Software Foundation, Inc.,
51 Franklin Street, Fifth Floor, Boston, MA 02110-1335 USA

*****************************************************************************/

/**************************************************//**
@file buf/buf0flu.cc
The database buffer buf_pool flush algorithm

Created 11/11/1995 Heikki Tuuri
*******************************************************/

#include "univ.i"
#include <my_service_manager.h>
#include <mysql/service_thd_wait.h>
#include <sql_class.h>

#include "buf0flu.h"
#include "buf0lru.h"
#include "buf0buf.h"
#include "buf0checksum.h"
#include "buf0dblwr.h"
#include "srv0start.h"
#include "page0zip.h"
#include "fil0fil.h"
#include "log0crypt.h"
#include "srv0mon.h"
#include "fil0pagecompress.h"
#include "fsp_binlog.h"
#include "trx0sys.h"
#include "lzo/lzo1x.h"
#include "snappy-c.h"
#ifdef __linux__
# include <sys/vfs.h>
# include <sched.h>
#endif
#ifndef _WIN32
# include <sys/resource.h>
#endif

/** Number of pages flushed via LRU. Protected by buf_pool.mutex.
Also included in buf_pool.stat.n_pages_written. */
ulint buf_lru_flush_page_count;

/** Number of pages freed without flushing. Protected by buf_pool.mutex. */
ulint buf_lru_freed_page_count;

/** Flag indicating if the page_cleaner is in active state. */
Atomic_relaxed<bool> buf_page_cleaner_is_active;

/** Factor for scan length to determine n_pages for intended oldest LSN
progress */
static constexpr ulint buf_flush_lsn_scan_factor = 3;

/** Average redo generation rate */
static lsn_t lsn_avg_rate = 0;

namespace {
/** Wrapper around Atomic_relaxed<lsn_t> that blocks direct operator=
so every write goes through its controlled CAS-based methods. */
class async_flush_lsn
{
  Atomic_relaxed<lsn_t> m_lsn;
public:
  operator lsn_t() const noexcept { return m_lsn; }
  lsn_t load() const noexcept { return m_lsn; }

  /** Initialize at startup (single-threaded). */
  void init() noexcept { m_lsn= 0; }

  /** Monotonic-max lock-free bump.
  @param lsn  new target
  @return whether the target was bumped */
  bool bump(lsn_t lsn) noexcept
  {
    lsn_t snapshot= m_lsn.load();
    while (snapshot < lsn)
      if (m_lsn.compare_exchange_weak(snapshot, lsn))
        return true;
    return false;
  }

  /** Clear via snapshot+CAS iff the freshly snapshotted target is at
  most threshold; a concurrent bump() between the snapshot and the CAS
  is preserved across the clear.
  @param threshold  clear iff the fresh snapshot is at most this value */
  void try_clear_if_at_most(lsn_t threshold) noexcept
  {
    lsn_t snapshot= m_lsn.load();
    if (!snapshot)
      return; /* already cleared: avoid a redundant atomic CAS */
    if (threshold >= snapshot)
      m_lsn.compare_exchange_strong(snapshot, 0);
  }

  /** Clear via CAS using the caller's expected value; a concurrent
  bump() that moved the target away from expected is preserved across
  the clear. */
  void try_clear(lsn_t expected) noexcept
  { m_lsn.compare_exchange_strong(expected, 0); }
};
}
/** Target oldest_modification for the page cleaner background flushing.
Bumped lock-free via monotonic-max CAS-loop from buf_flush_ahead();
cleared with CAS under buf_pool.flush_list_mutex from
buf_flush_page_cleaner() and buf_flush_sync_for_checkpoint(). */
static async_flush_lsn buf_flush_async_lsn;
/** Target oldest_modification for the page cleaner furious flushing;
writes are protected by buf_pool.flush_list_mutex */
static Atomic_relaxed<lsn_t> buf_flush_sync_lsn;

#ifdef UNIV_PFS_THREAD
mysql_pfs_key_t page_cleaner_thread_key;
#endif /* UNIV_PFS_THREAD */

/** Page cleaner structure */
static struct
{
  /** total elapsed time in adaptive flushing, in seconds */
  ulint flush_time;
  /** number of adaptive flushing passes */
  ulint flush_pass;
} page_cleaner;

/** Instrumentation: outcomes of buf_pool_t::page_cleaner_wakeup() and
buf_flush_ahead(furious=false) while the page cleaner is idle */
enum page_cleaner_wake
{
  /** page_cleaner_wakeup(true): a thread needs a free block */
  PAGE_CLEANER_WAKE_LRU,
  /** innodb_max_dirty_pages_pct_lwm is nonzero and reached */
  PAGE_CLEANER_WAKE_DIRTY_LWM,
  /** innodb_max_dirty_pages_pct_lwm is nonzero and
  srv_get_activity_count() did not change */
  PAGE_CLEANER_WAKE_ACTIVITY,
  /** innodb_max_dirty_pages_pct is reached */
  PAGE_CLEANER_WAKE_MAX_DIRTY,
  /** buf_flush_ahead(furious=false) */
  PAGE_CLEANER_WAKE_AHEAD,
  /** page_cleaner_wakeup() did not signal */
  PAGE_CLEANER_WAKE_IGNORED,
  /** number of outcomes */
  PAGE_CLEANER_WAKES
};

/** Page cleaner instrumentation, reported once per
buf_flush_page_cleaner() iteration. Only buf_flush_page_cleaner() and its
callees write these fields, unless a comment tells otherwise. */
static struct
{
  /** Counters of one iteration */
  struct iteration
  {
    /** timed waits that a signal ended before the timeout */
    size_t waits_signalled;
    /** timed waits that ended at the timeout */
    size_t waits_timeout;
    /** untimed waits (idle page cleaner) */
    size_t waits_idle;
    /** iterations that did not wait, because of need_LRU_eviction() */
    size_t waits_skipped;
    /** time in the waits for buf_pool.do_flush_list, in nanoseconds */
    ulonglong wait_ns;
    /** buf_flush_sync_for_checkpoint() calls */
    size_t furious;
    /** time in fil_flush_file_spaces() of
    buf_flush_sync_for_checkpoint(), in nanoseconds */
    ulonglong furious_fsync_ns;
    /** urgent LRU passes (need_LRU_eviction()) */
    size_t lru_urgent;
    /** flush_list passes towards buf_flush_async_lsn */
    size_t async;
    /** pages that the passes towards buf_flush_async_lsn wrote */
    size_t async_written;
    /** passes towards buf_flush_async_lsn that ended early for LRU
    eviction */
    size_t async_ended;
    /** iterations without a pass towards buf_flush_async_lsn, because
    the passes of the current second had used up the async budget */
    size_t async_deferred;
    /** flush_list passes of innodb_io_capacity pages (idle flushing) */
    size_t idle;
    /** adaptive flushing passes */
    size_t adaptive;
    /** pages that page_cleaner_flush_pages_recommendation() requested */
    size_t adaptive_requested;
    /** adaptive flushing passes that ended early for LRU eviction */
    size_t adaptive_ended;
    /** iterations without an adaptive flushing pass, because the
    passes of the current second had used up the recommendation */
    size_t adaptive_deferred;
    /** page_cleaner_flush_pages_recommendation() calls that used
    total_ratio=1, because innodb_max_dirty_pages_pct_lwm was 0 or not
    reached, or innodb_max_dirty_pages_pct was 0 */
    size_t adaptive_ratio_fixed;
    /** page_cleaner_flush_pages_recommendation() calls that updated
    avg_page_rate and lsn_avg_rate */
    size_t adaptive_avg_updates;
    /** pages that buf_flush_LRU() wrote */
    size_t lru_flushed;
    /** pages that buf_flush_LRU() evicted */
    size_t lru_evicted;
    /** buf_flush_LRU() calls */
    size_t lru_batches;
    /** buf_flush_LRU() calls that ended while threads waited for
    buf_pool.done_free */
    size_t lru_end_waiting;
    /** threads that waited for buf_pool.done_free at the end of those
    calls, summed over the calls */
    size_t lru_end_waiters;
    /** buf_flush_LRU() calls that ended with more waiting threads than
    blocks in buf_pool.free */
    size_t lru_end_short;
    /** smallest length of buf_pool.free at the end of a buf_flush_LRU()
    call; 0 if lru_batches is 0 */
    size_t lru_end_free_min;
    /** time in os_aio_wait_until_no_pending_writes(), in nanoseconds */
    ulonglong aio_wait_ns;
    /** log_checkpoint() and log_checkpoint_low() calls */
    size_t checkpoints;
    /** time in the checkpoint calls, in nanoseconds */
    ulonglong checkpoint_ns;
    /** buf_pool.flush_list entries that buf_do_flush_list_batch() visited;
    the batch counters are written under buf_pool.mutex, also by threads
    other than the page cleaner */
    size_t flush_list_scanned;
    /** entries that the batch removed because the page was clean */
    size_t flush_list_clean;
    /** entries that the batch skipped because the page was latched */
    size_t flush_list_latched;
    /** pages that the batch wrote */
    size_t flush_list_written;
    /** buf_pool.flush_list_mutex acquisitions by the batch */
    size_t flush_list_locks;
    /** time to acquire buf_pool.flush_list_mutex in the batch,
    in nanoseconds */
    ulonglong flush_list_wait_ns;
    /** part of flush_list_wait_ns at the entry of the batch */
    ulonglong flush_list_entry_wait_ns;
    /** longest acquisition of buf_pool.flush_list_mutex, in nanoseconds */
    ulonglong flush_list_max_wait_ns;
    /** time that the batch held buf_pool.flush_list_mutex, in nanoseconds */
    ulonglong flush_list_hold_ns;
    /** longest hold of buf_pool.flush_list_mutex, in nanoseconds */
    ulonglong flush_list_max_hold_ns;
    /** acquisitions of buf_pool.flush_list_mutex by the batch that
    found it locked */
    size_t flush_list_contended;
    /** contended acquisitions by wait time: less than 2, 20 and 200
    microseconds, and longer */
    size_t flush_list_contended_hist[4];
    /** buf_pool.mutex acquisitions by the page cleaner and the flush
    batches; written under buf_pool.mutex, also by threads other than
    the page cleaner */
    size_t pool_locks;
    /** acquisitions of buf_pool.mutex that found it locked */
    size_t pool_contended;
    /** time to acquire buf_pool.mutex in the contended acquisitions,
    in nanoseconds */
    ulonglong pool_wait_ns;
    /** longest contended acquisition of buf_pool.mutex, in nanoseconds */
    ulonglong pool_max_wait_ns;
    /** exclusive log_sys.latch acquisitions in the checkpoint paths */
    size_t log_latch_locks;
    /** time to acquire log_sys.latch, in nanoseconds */
    ulonglong log_latch_wait_ns;
    /** longest acquisition of log_sys.latch, in nanoseconds */
    ulonglong log_latch_max_wait_ns;
    /** time that the checkpoint paths held exclusive log_sys.latch,
    in nanoseconds */
    ulonglong log_latch_hold_ns;
    /** longest hold of exclusive log_sys.latch, in nanoseconds */
    ulonglong log_latch_max_hold_ns;
    /** redo log bytes of the FILE_MODIFY and FILE_CHECKPOINT records
    that the checkpoints wrote */
    lsn_t checkpoint_redo;
    /** most buf_flush_wait() threads asleep when
    buf_flush_sync_for_checkpoint() woke them */
    size_t flush_sleepers_max;
    /** transitions to idle because buf_pool.flush_list was empty */
    size_t idle_empty;
    /** transitions to idle because af_needed_for_redo() returned false */
    size_t idle_redo;
    /** af_needed_for_redo() calls */
    size_t af_checks;
    /** af_needed_for_redo() calls that returned true */
    size_t af_needed;
    /** buf_pool.get_oldest_modification(0) after the wait, or at the
    last af_needed_for_redo() call */
    lsn_t oldest_lsn;
    /** log_sys.get_lsn_approx() at the time of oldest_lsn */
    lsn_t oldest_lsn_at;
    /** page_cleaner_flush_pages_recommendation() calls */
    size_t recommendation_calls;
    /** buf_pool.flush_list scans in
    page_cleaner_flush_pages_recommendation() */
    size_t recommendation_scans;
    /** buf_pool.flush_list entries that the scans visited */
    size_t recommendation_scanned;
    /** entries of recommendation_scanned with a modification LSN
    (not yet written) */
    size_t recommendation_scan_dirty;
    /** LSN range of those entries (largest minus smallest
    oldest_modification() of each scan), summed over the scans, in bytes */
    lsn_t recommendation_scan_lsn;
    /** scans that found buf_pool.flush_list_mutex locked */
    size_t recommendation_contended;
    /** time to acquire buf_pool.flush_list_mutex for the scans,
    in nanoseconds */
    ulonglong recommendation_wait_ns;
    /** time that the scans held buf_pool.flush_list_mutex, in nanoseconds */
    ulonglong recommendation_hold_ns;
    /** longest hold of buf_pool.flush_list_mutex by a scan, in
    nanoseconds */
    ulonglong recommendation_max_hold_ns;
    /** scans after mtr_t::commit_log() acquired buf_pool.flush_list_mutex
    since the release before page_cleaner_flush_pages_recommendation() */
    size_t recommendation_moved;
    /** part of recommendation_wait_ns of recommendation_moved */
    ulonglong recommendation_moved_wait_ns;
    /** successful mysql_mutex_trylock() right after a scan released
    buf_pool.flush_list_mutex */
    size_t recommendation_warm;
    /** time of these mysql_mutex_trylock(), in nanoseconds */
    ulonglong recommendation_warm_wait_ns;
    /** scans on another CPU than the one that ended the wait for
    buf_pool.do_flush_list */
    size_t recommendation_migrated;
    /** part of recommendation_wait_ns of recommendation_migrated */
    ulonglong recommendation_migrated_wait_ns;
    /** time from the end of the wait for buf_pool.do_flush_list to the
    start of the scans, in nanoseconds */
    ulonglong recommendation_woken_ns;
  } it;
  /** start of the first iteration, from my_interval_timer() */
  ulonglong origin;
  /** start of the current iteration, from my_interval_timer() */
  ulonglong start;
  /** number of the current iteration */
  size_t n;
  /** export_vars.innodb_undo_truncations at the start of the iteration */
  ulong undo_truncations;
  /** time to write the lines of the previous iteration, in nanoseconds */
  ulonglong report_ns;
  /** process user CPU time at the start of the iteration, in
  microseconds */
  ulonglong utime_us;
  /** process system CPU time at the start of the iteration, in
  microseconds */
  ulonglong stime_us;
  /** process voluntary context switches at the start of the iteration */
  ulonglong nvcsw;
  /** process involuntary context switches at the start of the
  iteration */
  ulonglong nivcsw;
  /** page cleaner thread user CPU time at the start of the iteration,
  in microseconds */
  ulonglong thread_utime_us;
  /** page cleaner thread system CPU time at the start of the iteration,
  in microseconds */
  ulonglong thread_stime_us;
  /** page cleaner thread voluntary context switches at the start of
  the iteration */
  ulonglong thread_nvcsw;
  /** page cleaner thread involuntary context switches at the start of
  the iteration */
  ulonglong thread_nivcsw;
  /** srv_get_activity_count() at the start of the iteration */
  size_t activity_count;
  /** trx_sys.get_max_trx_id() at the start of the iteration */
  trx_id_t max_trx_id;
  /** srv_main_active_loops at the start of the iteration */
  size_t master_active_loops;
  /** srv_main_idle_loops at the start of the iteration */
  size_t master_idle_loops;
  /** page_cleaner_free_slow at the start of the iteration */
  size_t free_slow;
  /** page_cleaner_free_slow_ns at the start of the iteration */
  ulonglong free_slow_ns;
  /** page_cleaner_free_waits at the start of the iteration */
  size_t free_waits;
  /** page_cleaner_free_wait_ns at the start of the iteration */
  ulonglong free_wait_ns;
  /** buf_pool.stat.LRU_waits at the start of the iteration */
  size_t free_sleeps;
  /** page_cleaner_free_broadcasts at the start of the iteration */
  size_t free_broadcasts;
  /** page_cleaner_free_space_broadcasts at the start of the iteration */
  size_t free_space_broadcasts;
  /** page_cleaner_free_lru_broadcasts at the start of the iteration */
  size_t free_lru_broadcasts;
  /** page_cleaner_free_self_wakes at the start of the iteration */
  size_t free_self_wakes;
  /** page_cleaner_free_self_woken at the start of the iteration */
  size_t free_self_woken;
  /** page_cleaner_free_timeouts at the start of the iteration */
  size_t free_timeouts;
  /** page_cleaner_dblwr_batches at the start of the iteration */
  size_t dblwr_batches;
  /** page_cleaner_dblwr_pages at the start of the iteration */
  size_t dblwr_pages;
  /** page_cleaner_dblwr_batch_ns at the start of the iteration */
  ulonglong dblwr_batch_ns;
  /** page_cleaner_dblwr_fsync_ns at the start of the iteration */
  ulonglong dblwr_fsync_ns;
  /** page_cleaner_dblwr_waits at the start of the iteration */
  size_t dblwr_waits;
  /** page_cleaner_dblwr_wait_ns at the start of the iteration */
  ulonglong dblwr_wait_ns;
  /** page_cleaner_wal_calls at the start of the iteration */
  size_t wal_calls;
  /** page_cleaner_wal_ns at the start of the iteration */
  ulonglong wal_ns;
  /** my_interval_timer() after page_cleaner_log_latch_lock() */
  ulonglong log_latched;
  /** buf_pool.flush_list_commits when buf_flush_page_cleaner() released
  buf_pool.flush_list_mutex before a flush_list batch */
  uint32_t released_commits;
  /** page_cleaner_cpu() at the end of the wait for buf_pool.do_flush_list */
  int woken_cpu;
  /** my_interval_timer() at the end of the wait for buf_pool.do_flush_list */
  ulonglong woken;
  /** last MONITOR_FLUSH_PCT_FOR_LSN value */
  size_t pct_for_lsn;
  /** last MONITOR_FLUSH_PCT_FOR_DIRTY value */
  size_t pct_total;
  /** last MONITOR_FLUSH_AVG_PAGE_RATE value */
  size_t avg_page_rate;
  /** last MONITOR_FLUSH_N_TO_FLUSH_BY_AGE value */
  size_t pages_for_lsn;
  /** last budget of the passes towards buf_flush_async_lsn, in pages
  per second */
  size_t async_budget;
  /** position of the checkpoint age between
  log_sys.max_modified_age_async (0) and log_sys.max_checkpoint_age (1)
  at the last async budget */
  double async_x;
  /** log_sys.get_lsn_approx() at the start of the iteration */
  lsn_t lsn;
  /** buf_pool.stat.n_pages_read at the start of the iteration */
  size_t n_pages_read;
  /** buf_pool.stat.n_pages_written at the start of the iteration */
  size_t n_pages_written;
  /** furious_requests at the start of the iteration */
  size_t furious_requests;
  /** LRU_wakeups at the start of the iteration */
  size_t LRU_wakeups;
  /** page_cleaner_wakes at the start of the iteration */
  size_t wakes[PAGE_CLEANER_WAKES];
  /** flush_waits_raised at the start of the iteration */
  size_t flush_waits_raised;
  /** flush_waits_waited at the start of the iteration */
  size_t flush_waits_waited;
  /** flush_waits_immediate at the start of the iteration */
  size_t flush_waits_immediate;
  /** log_sys.write_to_log at the start of the iteration */
  size_t log_writes;
  /** log_sys.write_lsn at the start of the iteration */
  lsn_t write_lsn;
  /** log_sys.get_flushed_lsn() at the start of the iteration */
  lsn_t flushed_lsn;
  /** margin_spins at the start of the iteration */
  size_t margin_spins;
  /** margin_latch_hold_ns at the start of the iteration */
  ulonglong margin_latch_hold_ns;
  /** margin_mutex_hold_ns at the start of the iteration */
  ulonglong margin_mutex_hold_ns;
  /** buf_pool.flush_list_commits at the start of the iteration */
  uint32_t flush_list_commits;
  /** buf_pool.flush_list_commits_contended at the start of the
  iteration */
  uint32_t flush_list_commits_contended;
  /** mtr_wait_ns at the start of the iteration */
  ulonglong mtr_wait_ns;
  /** mtr_contended_hist at the start of the iteration */
  size_t mtr_contended_hist[4];
  /** mtr_hold_samples at the start of the iteration */
  size_t mtr_hold_samples;
  /** mtr_hold_ns at the start of the iteration */
  ulonglong mtr_hold_ns;
  /** flush_wait_sleeps at the start of the iteration */
  size_t flush_wait_sleeps;
  /** flush_wait_polls at the start of the iteration */
  size_t flush_wait_polls;
  /** margin_calls at the start of the iteration */
  size_t margin_calls;
  /** margin_stall_ns at the start of the iteration */
  ulonglong margin_stall_ns;
  /** margin_wait_rounds at the start of the iteration */
  size_t margin_wait_rounds;
  /** margin_latch_wait_ns at the start of the iteration */
  ulonglong margin_latch_wait_ns;
  /** margin_mutex_wait_ns at the start of the iteration */
  ulonglong margin_mutex_wait_ns;
  /** margin_mutex_contended at the start of the iteration */
  size_t margin_mutex_contended;
  /** flush_wait_latch_wait_ns at the start of the iteration */
  ulonglong flush_wait_latch_wait_ns;
  /** flush_wait_mutex_wait_ns at the start of the iteration */
  ulonglong flush_wait_mutex_wait_ns;
  /** flush_wait_hold_ns at the start of the iteration */
  ulonglong flush_wait_hold_ns;
  /** mtr_log_latch.hist at the start of the iteration */
  size_t mtr_log_hist[4];
  /** mtr_log_latch.wait_ns at the start of the iteration */
  ulonglong mtr_log_wait_ns;
  /** mtr_log_latch.upgrades at the start of the iteration */
  size_t mtr_log_upgrades;
  /** mtr_log_latch.upgrade_wait_ns at the start of the iteration */
  ulonglong mtr_log_upgrade_wait_ns;
  /** mtr_log_latch.upgrade_hold_ns at the start of the iteration */
  ulonglong mtr_log_upgrade_hold_ns;
  /** mtr_log_latch.full_hold_ns at the start of the iteration */
  ulonglong log_full_hold_ns;
  /** mtr_log_latch.full_calls at the start of the iteration */
  size_t log_full_calls[PAGE_CLEANER_LOG_FULL_ROLES];
  /** mtr_log_latch.full_ns at the start of the iteration */
  ulonglong log_full_ns[PAGE_CLEANER_LOG_FULL_ROLES];
  /** mtr_log_latch.full_ex_wait_ns at the start of the iteration */
  ulonglong log_full_ex_wait_ns;
  /** page_cleaner_log_writes at the start of the iteration */
  size_t log_writes_by[PAGE_CLEANER_LOG_SOURCES];
  /** page_cleaner_log_syncs at the start of the iteration */
  size_t log_syncs_by[PAGE_CLEANER_LOG_SOURCES];
  /** holder_calls at the start of the iteration */
  size_t holder_calls[PAGE_CLEANER_HOLDERS];
  /** holder_contended at the start of the iteration */
  size_t holder_contended[PAGE_CLEANER_HOLDERS];
  /** holder_wait_ns at the start of the iteration */
  ulonglong holder_wait_ns[PAGE_CLEANER_HOLDERS];
  /** holder_hold_ns at the start of the iteration */
  ulonglong holder_hold_ns[PAGE_CLEANER_HOLDERS];
} page_cleaner_stat;

/** @return the CPU that runs the calling thread, or -1 if unknown */
static int page_cleaner_cpu() noexcept
{
#ifdef __linux__
  return sched_getcpu();
#else
  return -1;
#endif
}

/** buf_flush_ahead(furious=true) calls that raised buf_flush_sync_lsn;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_furious_requests;
/** page_cleaner_wakeup(true) calls from threads that need a free block;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_LRU_wakeups;
/** outcomes of the wake-up requests while the page cleaner is idle;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_wakes[PAGE_CLEANER_WAKES];
/** buf_flush_wait() calls that raised buf_flush_sync_lsn; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_flush_waits_raised;
/** buf_flush_wait() calls that waited without raising buf_flush_sync_lsn;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_flush_waits_waited;
/** buf_flush_wait() calls that returned without waiting; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_flush_waits_immediate;

/** buf_flush_wait() rounds that slept on buf_pool.done_flush_list;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_flush_wait_sleeps;
/** buf_flush_wait() rounds that only waited for pending page writes,
because another thread had raised buf_flush_sync_lsn; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_flush_wait_polls;

/** time that buf_flush_wait() waited for log_sys.latch after a release,
in nanoseconds; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_flush_wait_latch_wait_ns;
/** time that buf_flush_wait() waited for buf_pool.flush_list_mutex after
a release, in nanoseconds; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_flush_wait_mutex_wait_ns;
/** time that buf_flush_wait() held buf_pool.flush_list_mutex after
acquiring it again, in nanoseconds; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_flush_wait_hold_ns;

/** mtr_t::finish_write() waits for shared log_sys.latch after a failed
rd_lock_try(). Many threads hold the latch at the same time, so the
counters use fetch_add(). Only contended commits write this cache line. */
static struct alignas(CPU_LEVEL1_DCACHE_LINESIZE)
{
  /** waits by page_cleaner_wait_bucket() */
  Atomic_relaxed<size_t> hist[4];
  /** total wait time, in nanoseconds */
  Atomic_relaxed<ulonglong> wait_ns;
  /** longest wait since the page cleaner reset it; approximate, because
  concurrent updates can be lost */
  Atomic_relaxed<ulonglong> max_wait_ns;
  /** page_cleaner_mtr_log_upgrade() calls; written under exclusive
  log_sys.latch */
  Atomic_relaxed<size_t> upgrades;
  /** time to acquire exclusive log_sys.latch in those calls,
  in nanoseconds; written under exclusive log_sys.latch */
  Atomic_relaxed<ulonglong> upgrade_wait_ns;
  /** longest of those waits since the page cleaner reset it */
  Atomic_relaxed<ulonglong> upgrade_max_wait_ns;
  /** my_interval_timer() after the exclusive log_sys.latch acquisition
  of page_cleaner_mtr_log_upgrade() or page_cleaner_log_full_latched().
  Only one thread can hold the exclusive latch, so one value is enough;
  written and read under exclusive log_sys.latch */
  Atomic_relaxed<ulonglong> ex_latched;
  /** hold of exclusive log_sys.latch after page_cleaner_mtr_log_upgrade(),
  in nanoseconds; written under exclusive log_sys.latch */
  Atomic_relaxed<ulonglong> upgrade_hold_ns;
  /** longest of those holds since the page cleaner reset it */
  Atomic_relaxed<ulonglong> upgrade_max_hold_ns;
  /** hold of exclusive log_sys.latch by PAGE_CLEANER_LOG_FULL_FIRST,
  in nanoseconds; written under exclusive log_sys.latch */
  Atomic_relaxed<ulonglong> full_hold_ns;
  /** longest of those holds since the page cleaner reset it */
  Atomic_relaxed<ulonglong> full_max_hold_ns;
  /** log_t::append_prepare_wait() calls by role */
  Atomic_relaxed<size_t> full_calls[PAGE_CLEANER_LOG_FULL_ROLES];
  /** time in log_t::append_prepare_wait() by role, in nanoseconds */
  Atomic_relaxed<ulonglong> full_ns[PAGE_CLEANER_LOG_FULL_ROLES];
  /** time to acquire exclusive log_sys.latch in
  log_t::append_prepare_wait(), in nanoseconds */
  Atomic_relaxed<ulonglong> full_ex_wait_ns;
} page_cleaner_mtr_log_latch;

/** page_cleaner_holder_lock() calls; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_holder_calls[PAGE_CLEANER_HOLDERS];
/** page_cleaner_holder_lock() calls that found buf_pool.flush_list_mutex
locked; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t>
  page_cleaner_holder_contended[PAGE_CLEANER_HOLDERS];
/** time to acquire buf_pool.flush_list_mutex in page_cleaner_holder_lock(),
in nanoseconds; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong>
  page_cleaner_holder_wait_ns[PAGE_CLEANER_HOLDERS];
/** hold time of buf_pool.flush_list_mutex until
page_cleaner_holder_unlock(), in nanoseconds; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong>
  page_cleaner_holder_hold_ns[PAGE_CLEANER_HOLDERS];

/** mtr_t::commit_log() waits for buf_pool.flush_list_mutex after a failed
mysql_mutex_trylock(), in nanoseconds; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_mtr_wait_ns;
/** longest of those waits since the page cleaner reset it */
static Atomic_relaxed<ulonglong> page_cleaner_mtr_max_wait_ns;
/** those waits by page_cleaner_wait_bucket() */
static Atomic_relaxed<size_t> page_cleaner_mtr_contended_hist[4];
/** mtr_t::commit_log() holds of buf_pool.flush_list_mutex that were
timed (1 in page_cleaner_mtr_hold_sample); written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_mtr_hold_samples;
/** time of those holds, in nanoseconds */
static Atomic_relaxed<ulonglong> page_cleaner_mtr_hold_ns;
/** longest of those holds since the page cleaner reset it */
static Atomic_relaxed<ulonglong> page_cleaner_mtr_max_hold_ns;

/** buf_flush_wait() threads asleep on buf_pool.done_flush_list;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_flush_sleepers;
/** log_t::checkpoint_margin() calls */
static Atomic_relaxed<size_t> page_cleaner_margin_calls;
/** time in log_t::checkpoint_margin(), added when a call ends,
in nanoseconds */
static Atomic_relaxed<ulonglong> page_cleaner_margin_stall_ns;
/** log_t::checkpoint_margin() rounds whose buf_flush_wait() waited;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_margin_wait_rounds;
/** time that log_t::checkpoint_margin() rounds waited for exclusive
log_sys.latch, in nanoseconds; written under exclusive log_sys.latch */
static Atomic_relaxed<ulonglong> page_cleaner_margin_latch_wait_ns;
/** time that log_t::checkpoint_margin() rounds waited for
buf_pool.flush_list_mutex, in nanoseconds; written under
buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_margin_mutex_wait_ns;
/** log_t::checkpoint_margin() rounds that found
buf_pool.flush_list_mutex locked; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_margin_mutex_contended;
/** threads in log_t::checkpoint_margin() */
static Atomic_relaxed<size_t> page_cleaner_margin_threads;
/** most threads in log_t::checkpoint_margin() since the page cleaner
reset it; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_margin_threads_max;
/** log_t::checkpoint_margin() rounds whose buf_flush_wait() returned
without waiting; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<size_t> page_cleaner_margin_spins;
/** time that log_t::checkpoint_margin() rounds held log_sys.latch,
in nanoseconds; in a round whose buf_flush_wait() waited, only the hold
until the first release; written under buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_margin_latch_hold_ns;
/** time that log_t::checkpoint_margin() rounds held
buf_pool.flush_list_mutex, in nanoseconds, like margin_latch_hold_ns;
written under buf_pool.flush_list_mutex */
static Atomic_relaxed<ulonglong> page_cleaner_margin_mutex_hold_ns;

/** buf_LRU_get_free_block() calls that found buf_pool.free empty and got
a block; written under buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_slow;
/** time of those calls from finding buf_pool.free empty to getting a
block, in nanoseconds; written under buf_pool.mutex */
static Atomic_relaxed<ulonglong> page_cleaner_free_slow_ns;
/** those calls that waited for buf_pool.done_free; written under
buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_waits;
/** time of those waits, in nanoseconds; written under buf_pool.mutex */
static Atomic_relaxed<ulonglong> page_cleaner_free_wait_ns;
/** longest of those waits since the page cleaner reset it */
static Atomic_relaxed<ulonglong> page_cleaner_free_max_wait_ns;
/** signals and broadcasts of buf_pool.done_free while at least one
thread waited; written under buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_broadcasts;
/** those of page_cleaner_free_broadcasts at the end of
buf_flush_list_space(); written under buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_space_broadcasts;
/** those of page_cleaner_free_broadcasts at the end of buf_flush_LRU();
written under buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_lru_broadcasts;
/** signals that buf_LRU_block_free_non_file_page() skipped while at
least one thread waited, because buf_LRU_get_free_block() freed the
block for itself; not in page_cleaner_free_broadcasts; written under
buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_self_wakes;
/** the futile wake-ups that those signals would have caused (one per
signal); written under buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_self_woken;
/** waits for buf_pool.done_free that timed out; written under
buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_timeouts;
/** threads that wait for buf_pool.done_free; written under
buf_pool.mutex */
static Atomic_relaxed<size_t> page_cleaner_free_waiters;
/** largest page_cleaner_free_waiters since the page cleaner reset it */
static Atomic_relaxed<size_t> page_cleaner_free_waiters_max;

/** doublewrite batches; written under buf_dblwr.mutex */
static Atomic_relaxed<size_t> page_cleaner_dblwr_batches;
/** pages in the doublewrite batches; written under buf_dblwr.mutex */
static Atomic_relaxed<size_t> page_cleaner_dblwr_pages;
/** my_interval_timer() when the running doublewrite batch was submitted;
written and read under buf_dblwr.mutex */
static ulonglong page_cleaner_dblwr_submitted;
/** time from the submission of a doublewrite batch to the end of
buf_dblwr_t::write_completed(), in nanoseconds; written under
buf_dblwr.mutex */
static Atomic_relaxed<ulonglong> page_cleaner_dblwr_batch_ns;
/** time in fil_flush_file_spaces() of buf_dblwr_t::write_completed(),
in nanoseconds; written under buf_dblwr.mutex */
static Atomic_relaxed<ulonglong> page_cleaner_dblwr_fsync_ns;
/** buf_dblwr_t::flush_buffered_writes() calls that waited for the
previous batch; written under buf_dblwr.mutex */
static Atomic_relaxed<size_t> page_cleaner_dblwr_waits;
/** time of those waits, in nanoseconds; written under buf_dblwr.mutex */
static Atomic_relaxed<ulonglong> page_cleaner_dblwr_wait_ns;

/** log_write_up_to() calls before page writes (write-ahead logging) */
static Atomic_relaxed<size_t> page_cleaner_wal_calls;
/** time of those calls, in nanoseconds */
static Atomic_relaxed<ulonglong> page_cleaner_wal_ns;
/** longest of those calls since the page cleaner reset it */
static Atomic_relaxed<ulonglong> page_cleaner_wal_max_ns;

/** the source of the redo log writes and syncs of the current thread */
static thread_local page_cleaner_log_source page_cleaner_log_tag;
/** log_t::write_buf() calls by source; written under exclusive
log_sys.latch */
static Atomic_relaxed<size_t>
  page_cleaner_log_writes[PAGE_CLEANER_LOG_SOURCES];
/** log_t::flush() calls that made the log durable, by source */
static Atomic_relaxed<size_t>
  page_cleaner_log_syncs[PAGE_CLEANER_LOG_SOURCES];

/** @return wait time bucket: less than 2, 20 and 200 microseconds,
and longer
@param ns  wait time in nanoseconds */
static size_t page_cleaner_wait_bucket(ulonglong ns) noexcept
{ return ns < 2000 ? 0 : ns < 20000 ? 1 : ns < 200000 ? 2 : 3; }

void page_cleaner_mtr_wait(ulonglong start) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
  const ulonglong wait= my_interval_timer() - start;
  buf_pool.flush_list_commits_contended=
    buf_pool.flush_list_commits_contended + 1;
  page_cleaner_mtr_wait_ns= page_cleaner_mtr_wait_ns + wait;
  if (wait > page_cleaner_mtr_max_wait_ns)
    page_cleaner_mtr_max_wait_ns= wait;
  auto &bucket= page_cleaner_mtr_contended_hist[page_cleaner_wait_bucket
                                                (wait)];
  bucket= bucket + 1;
}

void page_cleaner_mtr_hold(ulonglong locked) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
  const ulonglong hold= my_interval_timer() - locked;
  page_cleaner_mtr_hold_samples= page_cleaner_mtr_hold_samples + 1;
  page_cleaner_mtr_hold_ns= page_cleaner_mtr_hold_ns + hold;
  if (hold > page_cleaner_mtr_max_hold_ns)
    page_cleaner_mtr_max_hold_ns= hold;
}

void page_cleaner_mtr_log_wait(ulonglong start) noexcept
{
  auto &w= page_cleaner_mtr_log_latch;
  const ulonglong wait= my_interval_timer() - start;
  w.hist[page_cleaner_wait_bucket(wait)].fetch_add(1);
  w.wait_ns.fetch_add(wait);
  if (wait > w.max_wait_ns)
    w.max_wait_ns= wait;
}

void page_cleaner_mtr_log_upgrade(ulonglong start) noexcept
{
  ut_ad(log_sys.latch_have_wr());
  auto &w= page_cleaner_mtr_log_latch;
  const ulonglong now= my_interval_timer(), wait= now - start;
  w.ex_latched= now;
  w.upgrades= w.upgrades + 1;
  w.upgrade_wait_ns= w.upgrade_wait_ns + wait;
  if (wait > w.upgrade_max_wait_ns)
    w.upgrade_max_wait_ns= wait;
}

void page_cleaner_mtr_log_upgrade_release() noexcept
{
  ut_ad(log_sys.latch_have_wr());
  auto &w= page_cleaner_mtr_log_latch;
  const ulonglong hold= my_interval_timer() - w.ex_latched;
  w.upgrade_hold_ns= w.upgrade_hold_ns + hold;
  if (hold > w.upgrade_max_hold_ns)
    w.upgrade_max_hold_ns= hold;
}

void page_cleaner_log_full_latched() noexcept
{
  ut_ad(log_sys.latch_have_wr());
  page_cleaner_mtr_log_latch.ex_latched= my_interval_timer();
}

void page_cleaner_log_full_release() noexcept
{
  ut_ad(log_sys.latch_have_wr());
  auto &w= page_cleaner_mtr_log_latch;
  const ulonglong hold= my_interval_timer() - w.ex_latched;
  w.full_hold_ns= w.full_hold_ns + hold;
  if (hold > w.full_max_hold_ns)
    w.full_max_hold_ns= hold;
}

void page_cleaner_log_full_wait(page_cleaner_log_full_role role,
                                ulonglong start, ulonglong ex_wait) noexcept
{
  auto &w= page_cleaner_mtr_log_latch;
  w.full_calls[role].fetch_add(1);
  w.full_ns[role].fetch_add(my_interval_timer() - start);
  if (ex_wait)
    w.full_ex_wait_ns.fetch_add(ex_wait);
}

ulonglong page_cleaner_holder_lock(page_cleaner_holder holder) noexcept
{
  const ulonglong start= my_interval_timer();
  const bool contended= mysql_mutex_trylock(&buf_pool.flush_list_mutex);
  if (contended)
    mysql_mutex_lock(&buf_pool.flush_list_mutex);
  const ulonglong now= my_interval_timer();
  auto &calls= page_cleaner_holder_calls[holder];
  calls= calls + 1;
  if (contended)
  {
    auto &c= page_cleaner_holder_contended[holder];
    c= c + 1;
  }
  auto &wait_ns= page_cleaner_holder_wait_ns[holder];
  wait_ns= wait_ns + (now - start);
  return now;
}

void page_cleaner_holder_unlock(page_cleaner_holder holder, ulonglong locked,
                                ulonglong released) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
  auto &hold_ns= page_cleaner_holder_hold_ns[holder];
  hold_ns= hold_ns + ((released ? released : my_interval_timer()) - locked);
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);
}

void page_cleaner_free_block(ulonglong start, ulonglong waited) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);
  const ulonglong now= my_interval_timer();
  page_cleaner_free_slow= page_cleaner_free_slow + 1;
  page_cleaner_free_slow_ns= page_cleaner_free_slow_ns + (now - start);
  if (waited)
  {
    const ulonglong wait= now - waited;
    page_cleaner_free_waits= page_cleaner_free_waits + 1;
    page_cleaner_free_wait_ns= page_cleaner_free_wait_ns + wait;
    if (wait > page_cleaner_free_max_wait_ns)
      page_cleaner_free_max_wait_ns= wait;
    ut_ad(page_cleaner_free_waiters);
    page_cleaner_free_waiters= page_cleaner_free_waiters - 1;
  }
}

void page_cleaner_free_wait_start() noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);
  const size_t waiters= page_cleaner_free_waiters + 1;
  page_cleaner_free_waiters= waiters;
  if (waiters > page_cleaner_free_waiters_max)
    page_cleaner_free_waiters_max= waiters;
}

void page_cleaner_free_timeout() noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);
  page_cleaner_free_timeouts= page_cleaner_free_timeouts + 1;
}

void page_cleaner_free_broadcast(page_cleaner_free_site site) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);
  if (!page_cleaner_free_waiters)
    return;
  if (site == PAGE_CLEANER_FREE_SELF)
  {
    page_cleaner_free_self_wakes= page_cleaner_free_self_wakes + 1;
    page_cleaner_free_self_woken= page_cleaner_free_self_woken + 1;
    return;
  }
  page_cleaner_free_broadcasts= page_cleaner_free_broadcasts + 1;
  switch (site) {
  case PAGE_CLEANER_FREE_BLOCK:
  case PAGE_CLEANER_FREE_SELF:
    break;
  case PAGE_CLEANER_FREE_SPACE:
    page_cleaner_free_space_broadcasts=
      page_cleaner_free_space_broadcasts + 1;
    break;
  case PAGE_CLEANER_FREE_LRU:
    page_cleaner_free_lru_broadcasts= page_cleaner_free_lru_broadcasts + 1;
    break;
  }
}

void page_cleaner_dblwr_wait(ulonglong start) noexcept
{
  page_cleaner_dblwr_waits= page_cleaner_dblwr_waits + 1;
  page_cleaner_dblwr_wait_ns=
    page_cleaner_dblwr_wait_ns + (my_interval_timer() - start);
}

void page_cleaner_dblwr_batch(size_t pages) noexcept
{
  page_cleaner_dblwr_submitted= my_interval_timer();
  page_cleaner_dblwr_batches= page_cleaner_dblwr_batches + 1;
  page_cleaner_dblwr_pages= page_cleaner_dblwr_pages + pages;
}

void page_cleaner_dblwr_done(ulonglong fsync_start) noexcept
{
  const ulonglong now= my_interval_timer();
  page_cleaner_dblwr_fsync_ns=
    page_cleaner_dblwr_fsync_ns + (now - fsync_start);
  page_cleaner_dblwr_batch_ns=
    page_cleaner_dblwr_batch_ns + (now - page_cleaner_dblwr_submitted);
}

void page_cleaner_log_source_set(page_cleaner_log_source source) noexcept
{
  page_cleaner_log_tag= source;
}

void page_cleaner_log_written() noexcept
{
  auto &writes= page_cleaner_log_writes[page_cleaner_log_tag];
  writes= writes + 1;
}

void page_cleaner_log_flushed() noexcept
{
  page_cleaner_log_syncs[page_cleaner_log_tag].fetch_add(1);
}

/** Write and durably flush the redo log before a page write, and add the
time to the page cleaner counters.
@param lsn  FIL_PAGE_LSN of the page */
static ATTRIBUTE_NOINLINE void page_cleaner_log_write_up_to(lsn_t lsn)
  noexcept
{
  const ulonglong start= my_interval_timer();
  page_cleaner_log_tag= PAGE_CLEANER_LOG_WAL;
  log_write_up_to(lsn, true);
  page_cleaner_log_tag= PAGE_CLEANER_LOG_OTHER;
  const ulonglong ns= my_interval_timer() - start;
  page_cleaner_wal_calls.fetch_add(1);
  page_cleaner_wal_ns.fetch_add(ns);
  if (ns > page_cleaner_wal_max_ns)
    page_cleaner_wal_max_ns= ns;
}

void page_cleaner_margin_latch(ulonglong start, ulonglong latched) noexcept
{
  ut_ad(log_sys.latch_have_wr());
  page_cleaner_margin_latch_wait_ns=
    page_cleaner_margin_latch_wait_ns + (latched - start);
}

ulonglong page_cleaner_margin_enter() noexcept
{
  page_cleaner_margin_calls.fetch_add(1);
  page_cleaner_margin_threads.fetch_add(1);
  return my_interval_timer();
}

void page_cleaner_margin_exit(ulonglong start) noexcept
{
  page_cleaner_margin_stall_ns.fetch_add(my_interval_timer() - start);
  page_cleaner_margin_threads.fetch_sub(1);
}

void page_cleaner_margin_round(ulonglong start, ulonglong latched,
                               ulonglong mutex_start, ulonglong locked,
                               bool contended, ulonglong released) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
  if (!released)
  {
    released= my_interval_timer();
    page_cleaner_margin_spins= page_cleaner_margin_spins + 1;
  }
  else
    page_cleaner_margin_wait_rounds= page_cleaner_margin_wait_rounds + 1;
  page_cleaner_margin_latch_wait_ns=
    page_cleaner_margin_latch_wait_ns + (latched - start);
  page_cleaner_margin_mutex_wait_ns=
    page_cleaner_margin_mutex_wait_ns + (locked - mutex_start);
  if (contended)
    page_cleaner_margin_mutex_contended=
      page_cleaner_margin_mutex_contended + 1;
  page_cleaner_margin_latch_hold_ns=
    page_cleaner_margin_latch_hold_ns + (released - latched);
  page_cleaner_margin_mutex_hold_ns=
    page_cleaner_margin_mutex_hold_ns + (released - locked);
  const size_t threads= page_cleaner_margin_threads;
  if (threads > page_cleaner_margin_threads_max)
    page_cleaner_margin_threads_max= threads;
}

/** Acquire buf_pool.flush_list_mutex for a flush_list batch, and account
the time to acquire it.
@param entry  whether this is the acquisition at the entry of the batch
@return the time of the acquisition, from my_interval_timer() */
static ulonglong page_cleaner_flush_list_lock(bool entry) noexcept
{
  auto &it= page_cleaner_stat.it;
  const ulonglong start= my_interval_timer();
  const bool contended= mysql_mutex_trylock(&buf_pool.flush_list_mutex);
  if (contended)
    mysql_mutex_lock(&buf_pool.flush_list_mutex);
  const ulonglong now= my_interval_timer(), wait= now - start;
  it.flush_list_locks++;
  it.flush_list_wait_ns+= wait;
  if (entry)
    it.flush_list_entry_wait_ns+= wait;
  if (wait > it.flush_list_max_wait_ns)
    it.flush_list_max_wait_ns= wait;
  if (contended)
  {
    it.flush_list_contended++;
    it.flush_list_contended_hist[page_cleaner_wait_bucket(wait)]++;
  }
  return now;
}

/** Acquire buf_pool.mutex in the page cleaner or in a flush batch, and
account the time to acquire it when another thread holds it. */
static void page_cleaner_pool_lock() noexcept
{
  auto &it= page_cleaner_stat.it;
  if (mysql_mutex_trylock(&buf_pool.mutex))
  {
    const ulonglong start= my_interval_timer();
    mysql_mutex_lock(&buf_pool.mutex);
    const ulonglong wait= my_interval_timer() - start;
    it.pool_contended++;
    it.pool_wait_ns+= wait;
    if (wait > it.pool_max_wait_ns)
      it.pool_max_wait_ns= wait;
  }
  it.pool_locks++;
}

/** Acquire exclusive log_sys.latch in a page cleaner checkpoint path, and
account the time to acquire it. */
static void page_cleaner_log_latch_lock() noexcept
{
  auto &it= page_cleaner_stat.it;
  const ulonglong start= my_interval_timer();
  log_sys.latch.wr_lock();
  const ulonglong now= my_interval_timer(), wait= now - start;
  page_cleaner_stat.log_latched= now;
  it.log_latch_locks++;
  it.log_latch_wait_ns+= wait;
  if (wait > it.log_latch_max_wait_ns)
    it.log_latch_max_wait_ns= wait;
}

/** Account a hold of exclusive log_sys.latch in a page cleaner checkpoint
path, before the caller releases it. */
static void page_cleaner_log_latch_hold() noexcept
{
  auto &it= page_cleaner_stat.it;
  const ulonglong hold= my_interval_timer() - page_cleaner_stat.log_latched;
  it.log_latch_hold_ns+= hold;
  if (hold > it.log_latch_max_hold_ns)
    it.log_latch_max_hold_ns= hold;
}

/** Account a hold of buf_pool.flush_list_mutex by a flush_list batch.
@param since  page_cleaner_flush_list_lock() or the start of the batch */
static void page_cleaner_flush_list_hold(ulonglong since) noexcept
{
  auto &it= page_cleaner_stat.it;
  const ulonglong hold= my_interval_timer() - since;
  it.flush_list_hold_ns+= hold;
  if (hold > it.flush_list_max_hold_ns)
    it.flush_list_max_hold_ns= hold;
}

/* @} */

#ifdef UNIV_DEBUG
/** Validate the flush list. */
static void buf_flush_validate_low() noexcept;

/** Validates the flush list some of the time. */
static void buf_flush_validate_skip() noexcept
{
/** Try buf_flush_validate_low() every this many times */
# define BUF_FLUSH_VALIDATE_SKIP	23

	/** The buf_flush_validate_low() call skip counter.
	Use a signed type because of the race condition below. */
	static int buf_flush_validate_count = BUF_FLUSH_VALIDATE_SKIP;

	/* There is a race condition below, but it does not matter,
	because this call is only for heuristic purposes. We want to
	reduce the call frequency of the costly buf_flush_validate_low()
	check in debug builds. */
	if (--buf_flush_validate_count > 0) {
		return;
	}

	buf_flush_validate_count = BUF_FLUSH_VALIDATE_SKIP;
	buf_flush_validate_low();
}
#endif /* UNIV_DEBUG */

void buf_pool_t::page_cleaner_wakeup(bool for_LRU) noexcept
{
  mysql_mutex_assert_owner(&flush_list_mutex);
  ut_d(buf_flush_validate_skip());
  if (for_LRU)
    page_cleaner_LRU_wakeups= page_cleaner_LRU_wakeups + 1;
  if (!page_cleaner_idle())
  {
    if (for_LRU)
      /* Ensure that the page cleaner is not in a timed wait. */
      pthread_cond_signal(&do_flush_list);
    return;
  }
  double dirty_pct= double(UT_LIST_GET_LEN(buf_pool.flush_list)) * 100.0 /
    double(UT_LIST_GET_LEN(buf_pool.LRU) + UT_LIST_GET_LEN(buf_pool.free));
  double pct_lwm= srv_max_dirty_pages_pct_lwm;

  /* if pct_lwm != 0.0, adaptive flushing is enabled.
  signal buf page cleaner thread
  - if pct_lwm <= dirty_pct then it will invoke adaptive flushing flow
  - if pct_lwm > dirty_pct then it will invoke idle flushing flow.

  idle_flushing:
  dirty_pct < innodb_max_dirty_pages_pct_lwm so it could be an
  idle flushing use-case.

  Why is last_activity_count not updated always?
  - let's first understand when is server activity count updated.
  - it is updated on commit of a transaction trx_t::commit() and not
    on adding a page to the flush list.
  - page_cleaner_wakeup is called when a page is added to the flush list.

  - now let's say the first user thread, updates the count from X -> Y but
    is yet to commit the transaction (so activity count is still Y).
    followup user threads will see the updated count as (Y) that is matching
    the universal server activity count (Y), giving a false impression that
    the server is idle.

  How to avoid this?
  - by allowing last_activity_count to updated when page-cleaner is made
    active and has work to do. This ensures that the last_activity signal
    is consumed by the page-cleaner before the next one is generated. */
  page_cleaner_wake wake;
  if (for_LRU)
    wake= PAGE_CLEANER_WAKE_LRU;
  else if (pct_lwm != 0.0 && pct_lwm <= dirty_pct)
    wake= PAGE_CLEANER_WAKE_DIRTY_LWM;
  else if (pct_lwm != 0.0 && last_activity_count == srv_get_activity_count())
    wake= PAGE_CLEANER_WAKE_ACTIVITY;
  else if (srv_max_buf_pool_modified_pct <= dirty_pct)
    wake= PAGE_CLEANER_WAKE_MAX_DIRTY;
  else
    wake= PAGE_CLEANER_WAKE_IGNORED;
  page_cleaner_wakes[wake]= page_cleaner_wakes[wake] + 1;
  if (wake != PAGE_CLEANER_WAKE_IGNORED)
  {
    page_cleaner_idle_flag= false;
    pthread_cond_signal(&do_flush_list);
  }
}

/** Remove a block from flush_list.
@param bpage   buffer pool page */
void buf_pool_t::delete_from_flush_list(buf_page_t *bpage) noexcept
{
  ut_ad(!fsp_is_system_temporary(bpage->id().space()));
  mysql_mutex_assert_owner(&flush_list_mutex);
  flush_hp.adjust(bpage);
  UT_LIST_REMOVE(flush_list, bpage);
  flush_list_bytes-= bpage->physical_size();
  bpage->clear_oldest_modification();
#ifdef UNIV_DEBUG
  buf_flush_validate_skip();
#endif /* UNIV_DEBUG */
}

/** Remove all dirty pages belonging to a given tablespace when we are
deleting the data file of that tablespace.
The pages still remain a part of LRU and are evicted from
the list as they age towards the tail of the LRU.
@param id    tablespace identifier */
void buf_flush_remove_pages(uint32_t id) noexcept
{
  const page_id_t first(id, 0), end(id + 1, 0);
  ut_ad(id);

  for (;;)
  {
    mysql_mutex_lock(&buf_pool.mutex);
    bool deferred= false;

    mysql_mutex_lock(&buf_pool.flush_list_mutex);

    for (buf_page_t *bpage= UT_LIST_GET_LAST(buf_pool.flush_list); bpage; )
    {
      const auto s= bpage->state();
      ut_ad(s >= buf_page_t::REMOVE_HASH);
      ut_ad(s < buf_page_t::READ_FIX || s >= buf_page_t::WRITE_FIX);
      buf_page_t *prev= UT_LIST_GET_PREV(list, bpage);

      const page_id_t bpage_id(bpage->id());

      if (bpage_id < first || bpage_id >= end);
      else if (s >= buf_page_t::WRITE_FIX)
        deferred= true;
      else
        buf_pool.delete_from_flush_list(bpage);

      bpage= prev;
    }

    mysql_mutex_unlock(&buf_pool.mutex);
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);

    if (!deferred)
      break;

    os_aio_wait_until_no_pending_writes(true);
  }
}

/*******************************************************************//**
Relocates a buffer control block on the flush_list.
Note that it is assumed that the contents of bpage have already been
copied to dpage.
IMPORTANT: When this function is called bpage and dpage are not
exact copies of each other. For example, they both will have different
::state. Also the ::list pointers in dpage may be stale. We need to
use the current list node (bpage) to do the list manipulation because
the list pointers could have changed between the time that we copied
the contents of bpage to the dpage and the flush list manipulation
below. */
ATTRIBUTE_COLD
void
buf_flush_relocate_on_flush_list(
/*=============================*/
	buf_page_t*	bpage,	/*!< in/out: control block being moved */
	buf_page_t*	dpage)	/*!< in/out: destination block */
  noexcept
{
	buf_page_t*	prev;

	mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
	ut_ad(!fsp_is_system_temporary(bpage->id().space()));

	const lsn_t lsn = bpage->oldest_modification();

	if (!lsn) {
		return;
	}

	ut_ad(lsn == 1 || lsn > 2);
	ut_ad(dpage->oldest_modification() == lsn);

	/* Important that we adjust the hazard pointer before removing
	the bpage from the flush list. */
	buf_pool.flush_hp.adjust(bpage);

	prev = UT_LIST_GET_PREV(list, bpage);
	UT_LIST_REMOVE(buf_pool.flush_list, bpage);

	bpage->clear_oldest_modification();

	if (lsn == 1) {
		buf_pool.flush_list_bytes -= dpage->physical_size();
		dpage->list.prev = nullptr;
		dpage->list.next = nullptr;
		dpage->clear_oldest_modification();
	} else if (prev) {
		ut_ad(prev->oldest_modification());
		UT_LIST_INSERT_AFTER(buf_pool.flush_list, prev, dpage);
	} else {
		UT_LIST_ADD_FIRST(buf_pool.flush_list, dpage);
	}

	ut_d(buf_flush_validate_low());
}

void buf_page_t::write_complete(bool persistent, bool error, uint32_t state)
  noexcept
{
  ut_ad(!persistent == fsp_is_system_temporary(id().space()));
  ut_ad(state >= WRITE_FIX);
  ut_ad(!frame ||
        frame == reinterpret_cast<buf_block_t*>(this)->frame_address());

  if (UNIV_LIKELY(!error))
  {
    ut_d(lsn_t om= oldest_modification());
    ut_ad(om >= 2);
    ut_ad(persistent == (om > 2));
    /* We use release memory order to guarantee that callers of
    oldest_modification_acquire() will observe the block as
    being detached from buf_pool.flush_list, after reading the value 0. */
    oldest_modification_.store(persistent, std::memory_order_release);
  }
  zip.fix.fetch_sub((state >= WRITE_FIX_REINIT)
                    ? (WRITE_FIX_REINIT - UNFIXED)
                    : (WRITE_FIX - UNFIXED));
  lock.u_unlock(true);
}

inline void buf_pool_t::n_flush_inc() noexcept
{
  mysql_mutex_assert_owner(&flush_list_mutex);
  page_cleaner_status+= LRU_FLUSH;
}

inline void buf_pool_t::n_flush_dec() noexcept
{
  mysql_mutex_assert_owner(&flush_list_mutex);
  ut_ad(page_cleaner_status >= LRU_FLUSH);
  if ((page_cleaner_status-= LRU_FLUSH) < LRU_FLUSH)
    pthread_cond_broadcast(&done_flush_LRU);
}

/** Complete write of a file page from buf_pool.
@param request write request
@param error   whether the write may have failed */
void buf_page_write_complete(const IORequest &request, bool error) noexcept
{
  ut_ad(request.is_write());
  ut_ad(!srv_read_only_mode);
  buf_page_t *bpage= request.bpage;
  ut_ad(bpage);
  const auto state= bpage->state();
  /* io-fix can only be cleared by buf_page_t::write_complete()
  and buf_page_t::read_complete() */
  ut_ad(state >= buf_page_t::WRITE_FIX);
  ut_ad(!buf_dblwr.is_inside(bpage->id()));
  ut_ad(request.node->space->id == bpage->id().space());

  if (request.slot)
    request.slot->release();

  if (UNIV_UNLIKELY(MONITOR_IS_ON(MONITOR_MODULE_BUF_PAGE)))
    buf_page_monitor(*bpage, false);
  DBUG_PRINT("ib_buf", ("write page %u:%u",
                        bpage->id().space(), bpage->id().page_no()));

  mysql_mutex_assert_not_owner(&buf_pool.mutex);
  mysql_mutex_assert_not_owner(&buf_pool.flush_list_mutex);

  const bool persistent= bpage->oldest_modification() != 2;

  if (UNIV_UNLIKELY(!persistent) && UNIV_LIKELY(!error))
  {
    /* We must hold buf_pool.mutex while releasing the block, so that
    no other thread can access it before we have freed it. */
    mysql_mutex_lock(&buf_pool.mutex);
    bpage->write_complete(persistent, error, state);
    buf_LRU_free_page(bpage, true);
    mysql_mutex_unlock(&buf_pool.mutex);
  }
  else
  {
    bpage->write_complete(persistent, error, state);
    if (request.is_doublewritten())
    {
      ut_ad(state < buf_page_t::WRITE_FIX_REINIT);
      ut_ad(persistent);
      buf_dblwr.write_completed();
    }
  }
}

/** Calculate a ROW_FORMAT=COMPRESSED page checksum and update the page.
@param[in,out]	page		page to update
@param[in]	size		compressed page size */
void buf_flush_update_zip_checksum(buf_frame_t *page, ulint size) noexcept
{
  ut_ad(size > 0);
  mach_write_to_4(page + FIL_PAGE_SPACE_OR_CHKSUM,
                  page_zip_calc_checksum(page, size, false));
}

/** Assign the full crc32 checksum for non-compressed page.
@param[in,out]	page	page to be updated */
void buf_flush_assign_full_crc32_checksum(byte* page) noexcept
{
	ut_d(bool compressed = false);
	ut_d(bool corrupted = false);
	ut_d(const uint size = buf_page_full_crc32_size(page, &compressed,
							&corrupted));
	ut_ad(!compressed);
	ut_ad(!corrupted);
	ut_ad(size == uint(srv_page_size));
	const ulint payload = srv_page_size - FIL_PAGE_FCRC32_CHECKSUM;
	mach_write_to_4(page + payload, my_crc32c(0, page, payload));
}

/** Initialize a page for writing to the tablespace.
@param[in]	block			buffer block; NULL if bypassing
					the buffer pool
@param[in,out]	page			page frame
@param[in,out]	page_zip_		compressed page, or NULL if
					uncompressed
@param[in]	use_full_checksum	whether tablespace uses full checksum */
void
buf_flush_init_for_writing(
	const buf_block_t*	block,
	byte*			page,
	void*			page_zip_,
	bool			use_full_checksum) noexcept
{
	if (block && block->page.frame != page) {
		/* If page is encrypted in full crc32 format then
		checksum stored already as a part of fil_encrypt_buf() */
		ut_ad(use_full_checksum);
		return;
	}

	ut_ad(!block || block->page.frame == page);
	ut_ad(page);

	if (page_zip_) {
		page_zip_des_t*	page_zip;
		ulint		size;

		page_zip = static_cast<page_zip_des_t*>(page_zip_);
		ut_ad(!block || &block->page.zip == page_zip);
		size = page_zip_get_size(page_zip);

		ut_ad(size);
		ut_ad(ut_is_2pow(size));
		ut_ad(size <= UNIV_ZIP_SIZE_MAX);

		switch (fil_page_get_type(page)) {
		case FIL_PAGE_TYPE_ALLOCATED:
		case FIL_PAGE_INODE:
		case FIL_PAGE_IBUF_BITMAP:
		case FIL_PAGE_TYPE_FSP_HDR:
		case FIL_PAGE_TYPE_XDES:
			/* These are essentially uncompressed pages. */
			memcpy(page_zip->data, page, size);
			/* fall through */
		case FIL_PAGE_TYPE_ZBLOB:
		case FIL_PAGE_TYPE_ZBLOB2:
		case FIL_PAGE_INDEX:
		case FIL_PAGE_RTREE:
			buf_flush_update_zip_checksum(page_zip->data, size);
			return;
		}

		ib::error() << "The compressed page to be written"
			" seems corrupt:";
		ut_print_buf(stderr, page, size);
		fputs("\nInnoDB: Possibly older version of the page:", stderr);
		ut_print_buf(stderr, page_zip->data, size);
		putc('\n', stderr);
		ut_error;
	}

	if (use_full_checksum) {
		static_assert(FIL_PAGE_FCRC32_END_LSN % 4 == 0, "aligned");
		static_assert(FIL_PAGE_LSN % 4 == 0, "aligned");
		memcpy_aligned<4>(page + srv_page_size
				  - FIL_PAGE_FCRC32_END_LSN,
				  FIL_PAGE_LSN + 4 + page, 4);
		return buf_flush_assign_full_crc32_checksum(page);
	}

	static_assert(FIL_PAGE_END_LSN_OLD_CHKSUM % 8 == 0, "aligned");
	static_assert(FIL_PAGE_LSN % 8 == 0, "aligned");
	memcpy_aligned<8>(page + srv_page_size - FIL_PAGE_END_LSN_OLD_CHKSUM,
			  FIL_PAGE_LSN + page, 8);

	if (block && srv_page_size == 16384) {
		/* The page type could be garbage in old files
		created before MySQL 5.5. Such files always
		had a page size of 16 kilobytes. */
		uint16_t page_type = fil_page_get_type(page);
		uint16_t reset_type = page_type;

		switch (block->page.id().page_no() % 16384) {
		case 0:
			reset_type = block->page.id().page_no() == 0
				? FIL_PAGE_TYPE_FSP_HDR
				: FIL_PAGE_TYPE_XDES;
			break;
		case 1:
			reset_type = FIL_PAGE_IBUF_BITMAP;
			break;
		case FSP_TRX_SYS_PAGE_NO:
			if (block->page.id()
			    == page_id_t(TRX_SYS_SPACE, TRX_SYS_PAGE_NO)) {
				reset_type = FIL_PAGE_TYPE_TRX_SYS;
				break;
			}
			/* fall through */
		default:
			switch (page_type) {
			case FIL_PAGE_INDEX:
			case FIL_PAGE_TYPE_INSTANT:
			case FIL_PAGE_RTREE:
			case FIL_PAGE_UNDO_LOG:
			case FIL_PAGE_INODE:
			case FIL_PAGE_IBUF_FREE_LIST:
			case FIL_PAGE_TYPE_ALLOCATED:
			case FIL_PAGE_TYPE_SYS:
			case FIL_PAGE_TYPE_TRX_SYS:
			case FIL_PAGE_TYPE_BLOB:
			case FIL_PAGE_TYPE_ZBLOB:
			case FIL_PAGE_TYPE_ZBLOB2:
				break;
			case FIL_PAGE_TYPE_FSP_HDR:
			case FIL_PAGE_TYPE_XDES:
			case FIL_PAGE_IBUF_BITMAP:
				/* These pages should have
				predetermined page numbers
				(see above). */
			default:
				reset_type = FIL_PAGE_TYPE_UNKNOWN;
				break;
			}
		}

		if (UNIV_UNLIKELY(page_type != reset_type)) {
			ib::info()
				<< "Resetting invalid page "
				<< block->page.id() << " type "
				<< page_type << " to "
				<< reset_type << " when flushing.";
			fil_page_set_type(page, reset_type);
		}
	}

	const uint32_t checksum = buf_calc_page_crc32(page);
	mach_write_to_4(page + FIL_PAGE_SPACE_OR_CHKSUM, checksum);
	mach_write_to_4(page + srv_page_size - FIL_PAGE_END_LSN_OLD_CHKSUM,
			checksum);
}

/** Reserve a buffer for compression.
@param[in,out]  slot    reserved slot */
static void buf_tmp_reserve_compression_buf(buf_tmp_buffer_t* slot) noexcept
{
  if (slot->comp_buf)
    return;
  /* Both Snappy and LZO compression methods require that the output
  buffer be bigger than input buffer. Adjust the allocated size. */
  ulint size= srv_page_size;
  if (provider_service_lzo->is_loaded)
    size= LZO1X_1_15_MEM_COMPRESS;
  else if (provider_service_snappy->is_loaded)
    size= snappy_max_compressed_length(size);
  slot->comp_buf= static_cast<byte*>(aligned_malloc(size, srv_page_size));
}

/** Encrypt a buffer of temporary tablespace
@param[in]      offset  Page offset
@param[in]      s       Page to encrypt
@param[in,out]  d       Output buffer
@return encrypted buffer or NULL */
static byte *buf_tmp_page_encrypt(ulint offset, const byte *s, byte *d)
  noexcept
{
  /* Calculate the start offset in a page */
  uint srclen= static_cast<uint>(srv_page_size) -
    (FIL_PAGE_FILE_FLUSH_LSN_OR_KEY_VERSION +
     FIL_PAGE_FCRC32_CHECKSUM);
  const byte* src= s + FIL_PAGE_FILE_FLUSH_LSN_OR_KEY_VERSION;
  byte* dst= d + FIL_PAGE_FILE_FLUSH_LSN_OR_KEY_VERSION;

  memcpy(d, s, FIL_PAGE_FILE_FLUSH_LSN_OR_KEY_VERSION);

  if (!log_tmp_block_encrypt(src, srclen, dst, (offset * srv_page_size), true))
    return NULL;

  const ulint payload= srv_page_size - FIL_PAGE_FCRC32_CHECKSUM;
  mach_write_to_4(d + payload, my_crc32c(0, d, payload));

  srv_stats.pages_encrypted.inc();
  srv_stats.n_temp_blocks_encrypted.inc();
  return d;
}

/** Encryption and page_compression hook that is called just before
a page is written to disk.
@param[in,out]  space   tablespace
@param[in,out]  bpage   buffer page
@param[in]      s       physical page frame that is being encrypted
@param[in,out]  size    payload size in bytes
@return page frame to be written to file
(may be src_frame or an encrypted/compressed copy of it) */
static byte *buf_page_encrypt(fil_space_t *space, buf_page_t *bpage, byte *s,
                              buf_tmp_buffer_t **slot, size_t *size) noexcept
{
  ut_ad(!bpage->is_freed());
  ut_ad(space->id == bpage->id().space());
  ut_ad(!*slot);

  const uint32_t page_no= bpage->id().page_no();

  switch (page_no) {
  case TRX_SYS_PAGE_NO:
    if (bpage->id().space() != TRX_SYS_SPACE)
      break;
    /* The TRX_SYS page is neither encrypted nor compressed, because
    it contains the address of the doublewrite buffer. */
    /* fall through */
  case 0:
    /* Page 0 of a tablespace is not encrypted/compressed */
    return s;
  }

  fil_space_crypt_t *crypt_data= space->crypt_data;
  bool encrypted, page_compressed;
  if (space->is_temporary())
  {
    ut_ad(!crypt_data);
    encrypted= innodb_encrypt_temporary_tables;
    page_compressed= false;
  }
  else
  {
    encrypted= crypt_data && !crypt_data->not_encrypted() &&
      crypt_data->type != CRYPT_SCHEME_UNENCRYPTED &&
      (!crypt_data->is_default_encryption() || srv_encrypt_tables);
    page_compressed= space->is_compressed();
  }

  const bool full_crc32= space->full_crc32();

  if (!encrypted)
  {
    /* No need to encrypt. Clear key-version & crypt-checksum. */
    static_assert(FIL_PAGE_FCRC32_KEY_VERSION % 4 == 0, "alignment");
    static_assert(FIL_PAGE_FILE_FLUSH_LSN_OR_KEY_VERSION % 4 == 2,
                  "not perfect alignment");
    if (full_crc32)
      memset_aligned<4>(s + FIL_PAGE_FCRC32_KEY_VERSION, 0, 4);
    else
      memset_aligned<2>(s + FIL_PAGE_FILE_FLUSH_LSN_OR_KEY_VERSION, 0, 8);
    if (!page_compressed)
      return s;
  }

  static_assert(FIL_PAGE_FCRC32_END_LSN % 4 == 0, "alignment");
  static_assert(FIL_PAGE_LSN % 8 == 0, "alignment");
  if (full_crc32)
    memcpy_aligned<4>(s + srv_page_size - FIL_PAGE_FCRC32_END_LSN,
                      FIL_PAGE_LSN + 4 + s, 4);

  ut_ad(!bpage->zip_size() || !page_compressed);
  /* Find free slot from temporary memory array */
  *slot= buf_pool.io_buf_reserve(true);
  ut_a(*slot);
  (*slot)->allocate();

  byte *d= (*slot)->crypt_buf;

  if (!page_compressed)
  {
not_compressed:
    d= space->is_temporary()
      ? buf_tmp_page_encrypt(page_no, s, d)
      : fil_space_encrypt(space, page_no, s, d);
  }
  else
  {
    ut_ad(!space->is_temporary());
    /* First we compress the page content */
    buf_tmp_reserve_compression_buf(*slot);
    byte *tmp= (*slot)->comp_buf;
    ulint len= fil_page_compress(s, tmp, space->flags,
                                 fil_space_get_block_size(space, page_no),
                                 encrypted);

    if (!len)
      goto not_compressed;

    *size= len;

    if (full_crc32)
    {
      ut_d(bool compressed = false);
      len= buf_page_full_crc32_size(tmp,
#ifdef UNIV_DEBUG
                                    &compressed,
#else
                                    NULL,
#endif
                                    NULL);
      ut_ad(compressed);
    }

    /* Workaround for MDEV-15527. */
    memset(tmp + len, 0 , srv_page_size - len);

    if (encrypted)
      tmp= fil_space_encrypt(space, page_no, tmp, d);

    if (full_crc32)
    {
      static_assert(FIL_PAGE_FCRC32_CHECKSUM == 4, "alignment");
      mach_write_to_4(tmp + len - 4, my_crc32c(0, tmp, len - 4));
    }

    d= tmp;
  }

  (*slot)->out_buf= d;
  return d;
}

/** Free a page whose underlying file page has been freed. */
ATTRIBUTE_COLD void buf_pool_t::release_freed_page(buf_page_t *bpage) noexcept
{
  mysql_mutex_assert_owner(&mutex);
  ut_d(const lsn_t oldest_modification= bpage->oldest_modification();)
  if (fsp_is_system_temporary(bpage->id().space()))
  {
    ut_ad(bpage->frame);
    ut_ad(oldest_modification == 2);
    bpage->clear_oldest_modification();
  }
  else
  {
    mysql_mutex_lock(&flush_list_mutex);
    ut_ad(oldest_modification > 2);
    delete_from_flush_list(bpage);
    mysql_mutex_unlock(&flush_list_mutex);
  }

  bpage->lock.u_unlock(true);
  buf_LRU_free_page(bpage, true);
}

/** Write a flushable page to a file or free a freeable block.
@param space       tablespace
@return whether a page write was initiated and buf_pool.mutex released */
bool buf_page_t::flush(fil_space_t *space) noexcept
{
  mysql_mutex_assert_not_owner(&buf_pool.flush_list_mutex);
  ut_ad(in_file());
  ut_ad(in_LRU_list);
  ut_ad((space->is_temporary()) == (space == fil_system.temp_space));
  ut_ad(space->referenced());

  const auto s= state();

  const lsn_t lsn=
    mach_read_from_8(my_assume_aligned<8>
                     (FIL_PAGE_LSN + (zip.data ? zip.data : frame)));
  ut_ad(lsn
        ? lsn >= oldest_modification() || oldest_modification() == 2
        : (space->is_temporary() || space->is_being_imported()));

  if (s < UNFIXED)
  {
    ut_a(s >= FREED);
    if (!space->is_temporary() && !space->is_being_imported())
    {
    freed:
      if (lsn > log_sys.get_flushed_lsn())
      {
        mysql_mutex_unlock(&buf_pool.mutex);
        page_cleaner_log_write_up_to(lsn);
        mysql_mutex_lock(&buf_pool.mutex);
      }
    }
    buf_pool.release_freed_page(this);
    return false;
  }

  if (UNIV_UNLIKELY(lsn < space->get_create_lsn()))
  {
    ut_ad(!space->is_temporary());
    ut_ad(!space->is_being_imported());
    goto freed;
  }

  ut_d(const auto f=) zip.fix.fetch_add(WRITE_FIX - UNFIXED);
  ut_ad(f >= UNFIXED);
  ut_ad(f < READ_FIX);
  ut_ad((space == fil_system.temp_space)
        ? oldest_modification() == 2
        : oldest_modification() > 2);

  /* Increment the I/O operation count used for selecting LRU policy. */
  buf_LRU_stat_inc_io();
  mysql_mutex_unlock(&buf_pool.mutex);

  IORequest::Type type= IORequest::WRITE_ASYNC;

  /* Apart from the U-lock, this block will also be protected by
  is_write_fixed() and oldest_modification()>1.
  Thus, it cannot be relocated or removed. */

  buf_block_t *block= reinterpret_cast<buf_block_t*>(this);
  page_t *write_frame= zip.data;

  space->reacquire();
  size_t size;
#if defined HAVE_FALLOC_PUNCH_HOLE_AND_KEEP_SIZE || defined _WIN32
  size_t orig_size;
#endif
  buf_tmp_buffer_t *slot= nullptr;
  byte *page= frame;

  if (UNIV_UNLIKELY(!frame)) /* ROW_FORMAT=COMPRESSED */
  {
    ut_ad(!space->full_crc32());
    ut_ad(!space->is_compressed()); /* not page_compressed */
    size= zip_size();
#if defined HAVE_FALLOC_PUNCH_HOLE_AND_KEEP_SIZE || defined _WIN32
    orig_size= size;
#endif
    buf_flush_update_zip_checksum(write_frame, size);
    write_frame= buf_page_encrypt(space, this, write_frame, &slot, &size);
    ut_ad(size == zip_size());
  }
  else
  {
    size= block->physical_size();
#if defined HAVE_FALLOC_PUNCH_HOLE_AND_KEEP_SIZE || defined _WIN32
    orig_size= size;
#endif

    if (space->full_crc32())
    {
      /* innodb_checksum_algorithm=full_crc32 is not implemented for
      ROW_FORMAT=COMPRESSED pages. */
      ut_ad(!write_frame);
      page= buf_page_encrypt(space, this, page, &slot, &size);
      buf_flush_init_for_writing(block, page, nullptr, true);
    }
    else
    {
      buf_flush_init_for_writing(block, page, write_frame ? &zip : nullptr,
                                 false);
      page= buf_page_encrypt(space, this, write_frame ? write_frame : page,
                             &slot, &size);
    }

#if defined HAVE_FALLOC_PUNCH_HOLE_AND_KEEP_SIZE || defined _WIN32
    if (size != orig_size)
    {
      switch (space->chain.start->punch_hole) {
      case 1:
        type= IORequest::PUNCH;
        break;
      case 2:
        size= orig_size;
      }
    }
#endif
    write_frame= page;
  }

  if ((s & LRU_MASK) == REINIT || !space->use_doublewrite())
  {
    if (!space->is_temporary() && !space->is_being_imported() &&
        lsn > log_sys.get_flushed_lsn())
      page_cleaner_log_write_up_to(lsn);
    ut_ad(space->is_temporary() || !space->full_crc32() ||
          !buf_page_is_corrupted(true, write_frame, space->flags));
    space->io(IORequest{type, this, slot}, physical_offset(), size,
              write_frame, this);
  }
  else
    buf_dblwr.add_to_batch(IORequest{this, slot, space->chain.start, type},
                           size);
  return true;
}

/** Check whether a page can be flushed from the buf_pool.
@param id          page identifier
@param fold        id.fold()
@return whether the page can be flushed */
static bool buf_flush_check_neighbor(const page_id_t id, ulint fold) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);
  ut_ad(fold == id.fold());

  /* FIXME: cell_get() is being invoked while holding buf_pool.mutex */
  const buf_page_t *bpage=
    buf_pool.page_hash.get(id, buf_pool.page_hash.cell_get(fold));

  return bpage && bpage->oldest_modification() > 1 && !bpage->is_io_fixed();
}

/** Check which neighbors of a page can be flushed from the buf_pool.
@param space       tablespace
@param id          page identifier of a dirty page
@param contiguous  whether to consider contiguous areas of pages
@return last page number that can be flushed */
static page_id_t buf_flush_check_neighbors(const fil_space_t &space,
                                           page_id_t &id, bool contiguous)
  noexcept
{
  ut_ad(id.page_no() < space.size +
        (space.physical_size() == 2048 ? 1
         : space.physical_size() == 1024 ? 3 : 0));
  /* When flushed, dirty blocks are searched in neighborhoods of this
  size, and flushed along with the original page. */
  const ulint s= buf_pool.curr_size() / 16;
  const uint32_t read_ahead= buf_pool.read_ahead_area;
  const uint32_t buf_flush_area= read_ahead > s
    ? static_cast<uint32_t>(s) : read_ahead;
  page_id_t low= id - (id.page_no() % buf_flush_area);
  page_id_t high= low + buf_flush_area;
  high.set_page_no(std::min(high.page_no(), space.last_page_number()));

  if (!contiguous)
  {
    high= std::max(id + 1, high);
    id= low;
    return high;
  }

  /* Determine the contiguous dirty area around id. */
  const ulint id_fold= id.fold();

  page_cleaner_pool_lock();

  if (id > low)
  {
    ulint fold= id_fold;
    for (page_id_t i= id - 1;; --i)
    {
      fold--;
      if (!buf_flush_check_neighbor(i, fold))
      {
        low= i + 1;
        break;
      }
      if (i == low)
        break;
    }
  }

  page_id_t i= id;
  id= low;
  ulint fold= id_fold;
  while (++i < high)
  {
    ++fold;
    if (!buf_flush_check_neighbor(i, fold))
      break;
  }

  mysql_mutex_unlock(&buf_pool.mutex);
  return i;
}

MY_ATTRIBUTE((warn_unused_result))
/** Apply freed_ranges to the file.
@param writable whether the file is writable
@return number of pages written or hole-punched */
uint32_t fil_space_t::flush_freed(bool writable) noexcept
{
  mysql_mutex_assert_not_owner(&buf_pool.flush_list_mutex);
  mysql_mutex_assert_not_owner(&buf_pool.mutex);

  const bool punch_hole= chain.start->punch_hole == 1;
  if (!punch_hole && !srv_immediate_scrub_data_uncompressed)
    return 0;
  if (srv_is_undo_tablespace(id))
    /* innodb_undo_log_truncate=ON can take care of these better */
    return 0;

  for (;;)
  {
    freed_range_mutex.lock();
    if (freed_ranges.empty())
    {
      freed_range_mutex.unlock();
      return 0;
    }
    const lsn_t flush_lsn= last_freed_lsn;
    if (log_sys.get_flushed_lsn() >= flush_lsn)
      break;
    freed_range_mutex.unlock();
    log_write_up_to(flush_lsn, true);
  }

  const unsigned physical{physical_size()};

  range_set freed= std::move(freed_ranges);
  uint32_t written= 0;

  if (!writable);
  else if (punch_hole)
  {
    for (const auto &range : freed)
    {
      written+= range.last - range.first + 1;
      reacquire();
      io(IORequest(IORequest::PUNCH_RANGE),
         os_offset_t{range.first} * physical,
         (range.last - range.first + 1) * physical, nullptr);
    }
  }
  else
  {
    for (const auto &range : freed)
    {
      written+= range.last - range.first + 1;
      for (os_offset_t i= range.first; i <= range.last; i++)
      {
        reacquire();
        io(IORequest(IORequest::WRITE_ASYNC), i * physical, physical,
           const_cast<byte*>(field_ref_zero));
      }
    }
  }

  freed_range_mutex.unlock();
  return written;
}

/** Flushes to disk all flushable pages within the flush area
and also write zeroes or punch the hole for the freed ranges of pages.
@param space       tablespace
@param page_id     page identifier
@param bpage       buffer page
@param contiguous  whether to consider contiguous areas of pages
@param n_flushed   number of pages flushed so far in this batch
@param n_to_flush  maximum number of pages we are allowed to flush
@return number of pages flushed */
static ulint buf_flush_try_neighbors(fil_space_t *space,
                                     const page_id_t page_id,
                                     buf_page_t *bpage,
                                     bool contiguous,
                                     ulint n_flushed,
                                     ulint n_to_flush) noexcept
{
  ut_ad(space->id == page_id.space());
  ut_ad(bpage->id() == page_id);

  {
    const lsn_t lsn=
      mach_read_from_8(my_assume_aligned<8>
                       (FIL_PAGE_LSN +
                        (bpage->zip.data ? bpage->zip.data : bpage->frame)));
    ut_ad(lsn >= bpage->oldest_modification());
    if (UNIV_UNLIKELY(lsn < space->get_create_lsn()))
    {
      ut_a(!bpage->flush(space));
      mysql_mutex_unlock(&buf_pool.mutex);
      return 0;
    }
  }

  mysql_mutex_unlock(&buf_pool.mutex);

  ulint count= 0;
  page_id_t id= page_id;
  page_id_t high= buf_flush_check_neighbors(*space, id, contiguous);

  ut_ad(page_id >= id);
  ut_ad(page_id < high);

  for (ulint id_fold= id.fold(); id < high; ++id, ++id_fold)
  {
    if (UNIV_UNLIKELY(space->is_stopping_writes()))
    {
      if (bpage)
        bpage->lock.u_unlock(true);
      break;
    }

    if (count + n_flushed >= n_to_flush)
    {
      if (id > page_id)
        break;
      /* If the page whose neighbors we are flushing has not been
      flushed yet, we must flush the page that we selected originally. */
      id= page_id;
      id_fold= id.fold();
    }

    const buf_pool_t::hash_chain &chain= buf_pool.page_hash.cell_get(id_fold);
    page_cleaner_pool_lock();

    if (buf_page_t *b= buf_pool.page_hash.get(id, chain))
    {
      ut_ad(b->in_file());
      if (id == page_id)
      {
        ut_ad(bpage == b);
        bpage= nullptr;
        ut_ad(b->oldest_modification() > 1);
      flush:
        if (b->flush(space))
        {
          ++count;
          continue;
        }
      }
      /* We avoid flushing 'non-old' blocks in an eviction flush,
      because the flushed blocks are soon freed */
      else if (b->oldest_modification() > 1 && b->lock.u_lock_try(true))
      {
        /* For the buf_pool.watch[] sentinels, oldest_modification() == 0 */
        if (b->oldest_modification() < 2)
          b->lock.u_unlock(true);
        else
          goto flush;
      }
    }

    mysql_mutex_unlock(&buf_pool.mutex);
  }

  if (count > 1)
  {
    MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_NEIGHBOR_TOTAL_PAGE,
                                 MONITOR_FLUSH_NEIGHBOR_COUNT,
                                 MONITOR_FLUSH_NEIGHBOR_PAGES, count - 1);
  }

  return count;
}

/*******************************************************************//**
This utility moves the uncompressed frames of pages to the free list.
Note that this function does not actually flush any data to disk. It
just detaches the uncompressed frames from the compressed pages at the
tail of the unzip_LRU and puts those freed frames in the free list.
@return number of blocks moved to the free list. */
static ulint buf_free_from_unzip_LRU_list_batch() noexcept
{
	ulint		scanned = 0;
	ulint		count = 0;

	mysql_mutex_assert_owner(&buf_pool.mutex);

	buf_block_t*	block = UT_LIST_GET_LAST(buf_pool.unzip_LRU);

	while (block
	       && UT_LIST_GET_LEN(buf_pool.free) < buf_pool.LRU_scan_depth
	       && UT_LIST_GET_LEN(buf_pool.unzip_LRU)
	       > UT_LIST_GET_LEN(buf_pool.LRU) / 10) {

		++scanned;
		if (buf_LRU_free_page(&block->page, false)) {
			/* Block was freed. buf_pool.mutex potentially
			released and reacquired */
			++count;
			block = UT_LIST_GET_LAST(buf_pool.unzip_LRU);
		} else {
			block = UT_LIST_GET_PREV(unzip_LRU, block);
		}
	}

	mysql_mutex_assert_owner(&buf_pool.mutex);

	if (scanned) {
		MONITOR_INC_VALUE_CUMULATIVE(
			MONITOR_LRU_BATCH_SCANNED,
			MONITOR_LRU_BATCH_SCANNED_NUM_CALL,
			MONITOR_LRU_BATCH_SCANNED_PER_CALL,
			scanned);
	}

	return(count);
}

/** Acquire a tablespace reference for writing.
@param id      tablespace identifier
@return tablespace
@retval nullptr if the tablespace is missing or inaccessible */
fil_space_t *fil_space_t::get_for_write(uint32_t id) noexcept
{
  mysql_mutex_lock(&fil_system.mutex);
  fil_space_t *space= fil_space_get_by_id(id);
  const uint32_t n= space ? space->acquire_low(STOPPING_WRITES) : 0;

  if (n & STOPPING_WRITES)
    space= nullptr;
  else if ((n & CLOSING) && !space->prepare_acquired())
    space= nullptr;

  mysql_mutex_unlock(&fil_system.mutex);
  return space;
}

/** Start writing out pages for a tablespace.
@param id   tablespace identifier
@return tablespace and number of pages written */
static std::pair<fil_space_t*, uint32_t> buf_flush_space(const uint32_t id)
  noexcept
{
  if (fil_space_t *space= fil_space_t::get_for_write(id))
    return {space, space->flush_freed(true)};
  return {nullptr, 0};
}

struct flush_counters_t
{
  /** number of dirty pages flushed */
  ulint flushed;
  /** number of clean pages evicted */
  ulint evicted;
};

/** Discard a dirty page, and release buf_pool.flush_list_mutex.
@param bpage      dirty page whose tablespace is not accessible */
static void buf_flush_discard_page(buf_page_t *bpage) noexcept
{
  ut_ad(bpage->in_file());
  ut_ad(bpage->oldest_modification());

  buf_pool.delete_from_flush_list(bpage);
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);

  ut_d(const auto state= bpage->state());
  ut_ad(state == buf_page_t::FREED || state == buf_page_t::UNFIXED ||
        state == buf_page_t::REINIT);
  bpage->lock.u_unlock(true);
  buf_LRU_free_page(bpage, true);
}

/** Adjust to_withdraw during buf_pool_t::shrink() */
ATTRIBUTE_COLD static size_t buf_flush_LRU_to_withdraw(size_t to_withdraw,
                                                       const buf_page_t &bpage)
  noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);
  if (!buf_pool.is_shrinking())
    return 0;
  const size_t size{buf_pool.size_in_bytes_requested};
  if (buf_pool.will_be_withdrawn(bpage.frame, size) ||
      buf_pool.will_be_withdrawn(bpage.zip.data, size))
    to_withdraw--;
  return to_withdraw;
}

/** Flush dirty blocks from the end buf_pool.LRU,
and move clean blocks to buf_pool.free.
@param max         maximum number of blocks to flush
@param n           counts of flushed and evicted pages
@param to_withdraw buf_pool.to_withdraw() */
static void buf_flush_LRU_list_batch(ulint max, flush_counters_t *n,
                                     size_t to_withdraw) noexcept
{
  size_t scanned= 0;
  mysql_mutex_assert_owner(&buf_pool.mutex);
  size_t free_limit{buf_pool.LRU_scan_depth};
  if (UNIV_UNLIKELY(to_withdraw > free_limit))
    to_withdraw= free_limit;
  const auto neighbors= UT_LIST_GET_LEN(buf_pool.LRU) < BUF_LRU_OLD_MIN_LEN
    ? 0 : buf_pool.flush_neighbors;
  fil_space_t *space= nullptr;
  uint32_t last_space_id= FIL_NULL;
  static_assert(FIL_NULL > SRV_TMP_SPACE_ID, "consistency");
  static_assert(FIL_NULL > SRV_SPACE_ID_UPPER_BOUND, "consistency");

  /* BUF_LRU_MIN_LEN (256) is too high value for low buffer pool(BP) size. For
  example, for BP size lower than 80M and 16 K page size, the limit is more than
  5% of total BP and for lowest BP 6M, it is 80% of the BP. Non-data objects
  like explicit locks could occupy part of the BP pool reducing the pages
  available for LRU. If LRU reaches minimum limit and if no free pages are
  available, server would hang with page cleaner not able to free any more
  pages. To avoid such hang, we adjust the LRU limit lower than the limit for
  data objects as checked in buf_LRU_check_size_of_non_data_objects() i.e. one
  page less than 5% of BP. */
  const size_t buf_lru_min_len=
    std::min((buf_pool.usable_size()) / 20 - 1, size_t{BUF_LRU_MIN_LEN});

  for (buf_page_t *bpage= UT_LIST_GET_LAST(buf_pool.LRU);
       bpage &&
       ((UT_LIST_GET_LEN(buf_pool.LRU) > buf_lru_min_len &&
         UT_LIST_GET_LEN(buf_pool.free) < free_limit) ||
        to_withdraw ||
        recv_recovery_is_on());
       ++scanned, bpage= buf_pool.lru_hp.get())
  {
    buf_page_t *prev= UT_LIST_GET_PREV(LRU, bpage);
    buf_pool.lru_hp.set(prev);

    if (bpage->make_young_if_needed<true>())
    {
      if (UNIV_UNLIKELY(scanned && !(scanned & 511)))
      {
        mysql_mutex_unlock(&buf_pool.mutex);
        page_cleaner_pool_lock();
      }
      continue;
    }

    auto state= bpage->state();
    ut_ad(state >= buf_page_t::FREED);
    ut_ad(bpage->in_LRU_list);

    if (!bpage->oldest_modification())
    {
    evict:
      if (state != buf_page_t::FREED &&
          (state >= buf_page_t::READ_FIX || (~buf_page_t::LRU_MASK & state)))
        continue;
      if (UNIV_UNLIKELY(to_withdraw != 0))
        to_withdraw= buf_flush_LRU_to_withdraw(to_withdraw, *bpage);
      buf_LRU_free_page(bpage, true);
      ++n->evicted;
      if (UNIV_LIKELY(scanned & 31))
        continue;
      mysql_mutex_unlock(&buf_pool.mutex);
    reacquire_mutex:
      page_cleaner_pool_lock();
      continue;
    }

    if (state < buf_page_t::READ_FIX && bpage->lock.u_lock_try(true))
    {
      ut_ad(!bpage->is_io_fixed());
      switch (bpage->oldest_modification()) {
      case 2:
        /* LRU flushing will always evict pages of the temporary tablespace,
        in buf_page_write_complete(). */
        ++n->evicted;
        break;
      case 1:
        mysql_mutex_lock(&buf_pool.flush_list_mutex);
        if (ut_d(lsn_t lsn=) bpage->oldest_modification())
        {
          ut_ad(lsn == 1); /* It must be clean while we hold bpage->lock */
          buf_pool.delete_from_flush_list(bpage);
        }
        mysql_mutex_unlock(&buf_pool.flush_list_mutex);
        /* fall through */
      case 0:
        bpage->lock.u_unlock(true);
        goto evict;
      }
      /* Block is ready for flush. Dispatch an IO request. */
      const page_id_t page_id(bpage->id());
      const uint32_t space_id= page_id.space();
      if (!space || space->id != space_id)
      {
        if (last_space_id != space_id)
        {
          buf_pool.lru_hp.set(bpage);
          mysql_mutex_unlock(&buf_pool.mutex);
          if (space)
            space->release();
          auto p= buf_flush_space(space_id);
          space= p.first;
          last_space_id= space_id;
          if (!space)
          {
            page_cleaner_pool_lock();
            goto no_space;
          }
          page_cleaner_pool_lock();
          buf_pool.stat.n_pages_written+= p.second;
        }
        else
        {
          ut_ad(!space);
          goto no_space;
        }
      }
      else if (space->is_stopping_writes())
      {
        space->release();
        space= nullptr;
      no_space:
        mysql_mutex_lock(&buf_pool.flush_list_mutex);
        buf_flush_discard_page(bpage);
        ++n->evicted;
        continue;
      }

      if (state < buf_page_t::UNFIXED)
        goto flush;

      if (n->flushed >= max && !recv_recovery_is_on())
      {
        bpage->lock.u_unlock(true);
        break;
      }

      if (neighbors && space->is_rotational() && UNIV_LIKELY(!to_withdraw) &&
          /* Skip neighbourhood flush from LRU list if we haven't yet reached
          half of the free page target. */
          UT_LIST_GET_LEN(buf_pool.free) * 2 >= free_limit)
        n->flushed+= buf_flush_try_neighbors(space, page_id, bpage,
                                             neighbors == 1,
                                             n->flushed, max);
      else
      {
      flush:
        if (UNIV_UNLIKELY(to_withdraw != 0))
          to_withdraw= buf_flush_LRU_to_withdraw(to_withdraw, *bpage);
        if (bpage->flush(space))
          ++n->flushed;
        else
          continue;
      }

      goto reacquire_mutex;
    }
    else
      /* Can't evict or dispatch this block. Go to previous. */
      ut_ad(buf_pool.lru_hp.is_hp(prev));
  }

  buf_pool.lru_hp.set(nullptr);

  if (space)
    space->release();

  if (scanned)
  {
    MONITOR_INC_VALUE_CUMULATIVE(MONITOR_LRU_BATCH_SCANNED,
                                 MONITOR_LRU_BATCH_SCANNED_NUM_CALL,
                                 MONITOR_LRU_BATCH_SCANNED_PER_CALL,
                                 scanned);
  }
}

/** Flush and move pages from LRU or unzip_LRU list to the free list.
Whether LRU or unzip_LRU is used depends on the state of the system.
@param max    maximum number of blocks to flush
@param n      counts of flushed and evicted pages */
static void buf_do_LRU_batch(ulint max, flush_counters_t *n) noexcept
{
  const size_t to_withdraw= buf_pool.to_withdraw();
  if (!to_withdraw && buf_LRU_evict_from_unzip_LRU())
    buf_free_from_unzip_LRU_list_batch();
  n->evicted= 0;
  n->flushed= 0;
  buf_flush_LRU_list_batch(max, n, to_withdraw);

  mysql_mutex_assert_owner(&buf_pool.mutex);
  buf_lru_freed_page_count+= n->evicted;
  buf_lru_flush_page_count+= n->flushed;
  buf_pool.stat.n_pages_written+= n->flushed;
}

/** This utility flushes dirty blocks from the end of the flush_list.
The calling thread is not allowed to own any latches on pages!
@param max_n    maximum mumber of blocks to flush
@param lsn      once an oldest_modification>=lsn is found, terminate the batch
@param evict    whether to terminate the batch on need_LRU_eviction()
                (adaptive flushing with lsn=LSN_MAX, or async flushing)
@return number of blocks for which the write request was queued */
static ulint buf_do_flush_list_batch(ulint max_n, lsn_t lsn, bool evict)
  noexcept
{
  ulint count= 0;
  ulint scanned= 0;

  mysql_mutex_assert_owner(&buf_pool.mutex);
  mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
  ulonglong held_since= my_interval_timer();

  const auto neighbors= UT_LIST_GET_LEN(buf_pool.LRU) < BUF_LRU_OLD_MIN_LEN
    ? 0 : buf_pool.flush_neighbors;
  fil_space_t *space= nullptr;
  uint32_t last_space_id= FIL_NULL;
  static_assert(FIL_NULL > SRV_TMP_SPACE_ID, "consistency");
  static_assert(FIL_NULL > SRV_SPACE_ID_UPPER_BOUND, "consistency");

  /* Start from the end of the list looking for a suitable block to be
  flushed. */
  ulint len= UT_LIST_GET_LEN(buf_pool.flush_list);

  for (buf_page_t *bpage= UT_LIST_GET_LAST(buf_pool.flush_list);
       bpage && len && count < max_n; ++scanned, len--)
  {
    const lsn_t oldest_modification= bpage->oldest_modification();
    if (oldest_modification >= lsn)
      break;
    ut_ad(bpage->in_file());

    /* An adaptive or async batch writes up to innodb_io_capacity_max
    pages, which can take longer than it takes the buffer pool to use
    up the free blocks that buf_flush_LRU() left. The page cleaner is
    the only thread that refills buf_pool.free in batches, so let it
    return to the LRU eviction. Write at least innodb_lru_scan_depth
    pages first: need_LRU_eviction() can already hold at the start,
    and the flushing would make no progress. We hold buf_pool.mutex,
    which protects the lengths of buf_pool.free and buf_pool.LRU. */
    if (evict && count >= buf_pool.LRU_scan_depth &&
        buf_pool.need_LRU_eviction())
    {
      if (lsn == LSN_MAX)
        page_cleaner_stat.it.adaptive_ended++;
      else
        page_cleaner_stat.it.async_ended++;
      break;
    }

    /* Unlike the LRU sweeps, this visits blocks in the order of
    oldest_modification. Moving a hot block that is not old would not
    save it from eviction. */
    bpage->make_young_if_needed<false, true>();

    {
      buf_page_t *prev= UT_LIST_GET_PREV(list, bpage);

      if (oldest_modification == 1)
      {
      clear:
        page_cleaner_stat.it.flush_list_clean++;
        buf_pool.delete_from_flush_list(bpage);
      skip:
        bpage= prev;
        if (scanned & 31)
          continue;
        /* Release the buf_pool.flush_list_mutex every now and then
        in order to reduce the wait time in buf_flush_ahead().
        We attempt to preserve the pointer position while yielding.
        Any thread that would remove 'prev' from buf_pool.flush_list
        must adjust the hazard pointer. */
        buf_pool.flush_hp.set(prev);
        page_cleaner_flush_list_hold(held_since);
        mysql_mutex_unlock(&buf_pool.flush_list_mutex);
        goto next;
      }

      ut_ad(oldest_modification > 2);

      if (!bpage->lock.u_lock_try(true))
      {
        page_cleaner_stat.it.flush_list_latched++;
        goto skip;
      }

      ut_ad(!bpage->is_io_fixed());

      if (bpage->oldest_modification() == 1)
      {
        bpage->lock.u_unlock(true);
        goto clear;
      }

      /* In order not to degenerate this scan to O(n*n) we attempt to
      preserve the pointer position. Any thread that would remove 'prev'
      from buf_pool.flush_list must adjust the hazard pointer.

      Note: A concurrent execution of buf_flush_list_space() may
      terminate this scan prematurely. The buf_pool.flush_list_active
      should prevent multiple threads from executing
      buf_do_flush_list_batch() concurrently,
      but buf_flush_list_space() is ignoring that. */
      buf_pool.flush_hp.set(prev);
    }

    {
      const page_id_t page_id(bpage->id());
      const uint32_t space_id= page_id.space();
      if (!space || space->id != space_id)
      {
        if (last_space_id != space_id)
        {
          page_cleaner_flush_list_hold(held_since);
          mysql_mutex_unlock(&buf_pool.flush_list_mutex);
          mysql_mutex_unlock(&buf_pool.mutex);
          if (space)
            space->release();
          auto p= buf_flush_space(space_id);
          space= p.first;
          last_space_id= space_id;
          page_cleaner_pool_lock();
          buf_pool.stat.n_pages_written+= p.second;
          held_since= page_cleaner_flush_list_lock(false);
        }
        else
          ut_ad(!space);
      }
      else if (space->is_stopping_writes())
      {
        space->release();
        space= nullptr;
      }

      if (!space)
        buf_flush_discard_page(bpage);
      else
      {
        page_cleaner_flush_list_hold(held_since);
        mysql_mutex_unlock(&buf_pool.flush_list_mutex);
        do
        {
          if (neighbors && space->is_rotational())
            count+= buf_flush_try_neighbors(space, page_id, bpage,
                                            neighbors == 1, count, max_n);
          else if (bpage->flush(space))
            ++count;
          else
            continue;
          page_cleaner_pool_lock();
        }
        while (0);
      }
    }

  next:
    held_since= page_cleaner_flush_list_lock(false);
    bpage= buf_pool.flush_hp.get();
  }

  buf_pool.flush_hp.set(nullptr);

  if (space)
    space->release();

  page_cleaner_stat.it.flush_list_scanned+= scanned;
  page_cleaner_stat.it.flush_list_written+= count;
  page_cleaner_flush_list_hold(held_since);

  if (scanned)
  {
    MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_BATCH_SCANNED,
                                 MONITOR_FLUSH_BATCH_SCANNED_NUM_CALL,
                                 MONITOR_FLUSH_BATCH_SCANNED_PER_CALL,
                                 scanned);
  }

  return count;
}

/** Write out dirty blocks from buf_pool.flush_list.
The caller must invoke buf_dblwr.flush_buffered_writes()
after releasing buf_pool.mutex.
@param max_n    wished maximum mumber of blocks flushed
@param lsn      buf_pool.get_oldest_modification(LSN_MAX) target
@param evict    whether to end the batch on need_LRU_eviction()
@return the number of processed pages
@retval 0 if a buf_pool.flush_list batch is already running */
static ulint buf_flush_list_holding_mutex(ulint max_n= ULINT_UNDEFINED,
                                          lsn_t lsn= LSN_MAX,
                                          bool evict= false) noexcept
{
  ut_ad(lsn);
  mysql_mutex_assert_owner(&buf_pool.mutex);

  page_cleaner_flush_list_lock(true);
  if (buf_pool.flush_list_active())
  {
nothing_to_do:
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);
    return 0;
  }
  if (!buf_pool.get_oldest_modification(0))
  {
    pthread_cond_broadcast(&buf_pool.done_flush_list);
    goto nothing_to_do;
  }
  buf_pool.flush_list_set_active();
  const ulint n_flushed= buf_do_flush_list_batch(max_n, lsn, evict);
  if (n_flushed)
    buf_pool.stat.n_pages_written+= n_flushed;
  buf_pool.flush_list_set_inactive();
  pthread_cond_broadcast(&buf_pool.done_flush_list);
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);

  if (n_flushed)
    MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_BATCH_TOTAL_PAGE,
                                 MONITOR_FLUSH_BATCH_COUNT,
                                 MONITOR_FLUSH_BATCH_PAGES,
                                 n_flushed);

  DBUG_PRINT("ib_buf", ("flush_list completed, " ULINTPF " pages", n_flushed));
  return n_flushed;
}

/** Write out dirty blocks from buf_pool.flush_list.
@param max_n    wished maximum mumber of blocks flushed
@param lsn      buf_pool.get_oldest_modification(LSN_MAX) target
@return the number of processed pages
@retval 0 if a buf_pool.flush_list batch is already running */
static ulint buf_flush_list(ulint max_n= ULINT_UNDEFINED,
                            lsn_t lsn= LSN_MAX) noexcept
{
  page_cleaner_pool_lock();
  ulint n= buf_flush_list_holding_mutex(max_n, lsn);
  mysql_mutex_unlock(&buf_pool.mutex);
  buf_dblwr.flush_buffered_writes();
  return n;
}

/** Try to flush all the dirty pages that belong to a given tablespace.
@param space       tablespace
@param n_flushed   number of pages written
@return whether the flush for some pages might not have been initiated */
bool buf_flush_list_space(fil_space_t *space, ulint *n_flushed) noexcept
{
  const auto space_id= space->id;
  ut_ad(space_id < SRV_SPACE_ID_UPPER_BOUND);

  bool may_have_skipped= false;
  ulint max_n_flush= srv_io_capacity;
  ulint n_flush= 0;

  bool acquired= space->acquire_for_write();
  {
    const uint32_t written{space->flush_freed(acquired)};
    mysql_mutex_lock(&buf_pool.mutex);
    if (written)
      buf_pool.stat.n_pages_written+= written;
  }
  mysql_mutex_lock(&buf_pool.flush_list_mutex);

  for (buf_page_t *bpage= UT_LIST_GET_LAST(buf_pool.flush_list); bpage; )
  {
    ut_ad(bpage->oldest_modification());
    ut_ad(bpage->in_file());

    buf_page_t *prev= UT_LIST_GET_PREV(list, bpage);
    if (bpage->oldest_modification() == 1)
    clear:
      buf_pool.delete_from_flush_list(bpage);
    else if (bpage->id().space() != space_id);
    else if (!bpage->lock.u_lock_try(true))
      may_have_skipped= true;
    else if (bpage->oldest_modification() == 1)
    {
      bpage->lock.u_unlock(true);
      goto clear;
    }
    else
    {
      /* In order not to degenerate this scan to O(n*n) we attempt to
      preserve the pointer position. Any thread that would remove 'prev'
      from buf_pool.flush_list must adjust the hazard pointer.

      Note: Multiple executions of buf_flush_list_space() may be
      interleaved, and also buf_do_flush_list_batch() may be running
      concurrently. This may terminate our iteration prematurely,
      leading us to return may_have_skipped=true. */
      buf_pool.flush_hp.set(prev);

      if (!acquired)
      was_freed:
        buf_flush_discard_page(bpage);
      else
      {
        if (space->is_stopping_writes())
        {
          space->release();
          acquired= false;
          goto was_freed;
        }
        mysql_mutex_unlock(&buf_pool.flush_list_mutex);
        if (bpage->flush(space))
        {
          ++n_flush;
          if (!--max_n_flush)
          {
            mysql_mutex_lock(&buf_pool.mutex);
            mysql_mutex_lock(&buf_pool.flush_list_mutex);
            may_have_skipped= true;
            goto done;
          }
          mysql_mutex_lock(&buf_pool.mutex);
        }
      }

      mysql_mutex_lock(&buf_pool.flush_list_mutex);
      if (!buf_pool.flush_hp.is_hp(prev))
        may_have_skipped= true;
      bpage= buf_pool.flush_hp.get();
      continue;
    }

    bpage= prev;
  }

  /* Note: this loop may have been executed concurrently with
  buf_do_flush_list_batch() as well as other threads executing
  buf_flush_list_space(). We should always return true from
  buf_flush_list_space() if that should be the case; in
  buf_do_flush_list_batch() we will simply perform less work. */
done:
  buf_pool.flush_hp.set(nullptr);
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);

  buf_pool.stat.n_pages_written+= n_flush;

  buf_pool.try_LRU_scan= true;
  page_cleaner_free_broadcast(PAGE_CLEANER_FREE_SPACE);
  pthread_cond_broadcast(&buf_pool.done_free);
  mysql_mutex_unlock(&buf_pool.mutex);

  if (n_flushed)
    *n_flushed= n_flush;

  if (acquired)
    space->release();

  if (space->is_being_imported())
    os_aio_wait_until_no_pending_writes(true);
  else
    buf_dblwr.flush_buffered_writes();

  return may_have_skipped;
}

/** Write out dirty blocks from buf_pool.LRU,
and move clean blocks to buf_pool.free.
The caller must invoke buf_dblwr.flush_buffered_writes()
after releasing buf_pool.mutex.
@param max_n    wished maximum mumber of blocks flushed
@return number of pages written */
static ulint buf_flush_LRU(ulint max_n) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.mutex);

  flush_counters_t n;
  buf_do_LRU_batch(max_n, &n);

  ulint pages= n.flushed;
  ulint evicted= n.evicted;

  /* If we have exhausted flush quota, it is likely we exited before
  generating enough free pages. Call once more with 0 flush to generate
  free pages immediately as required. */
  if (pages >= max_n)
    buf_do_LRU_batch(0, &n);

  evicted+= n.evicted;
  page_cleaner_stat.it.lru_flushed+= pages;
  page_cleaner_stat.it.lru_evicted+= evicted;
  if (evicted)
  {
    buf_pool.try_LRU_scan= true;
    page_cleaner_free_broadcast(PAGE_CLEANER_FREE_LRU);
    pthread_cond_broadcast(&buf_pool.done_free);
  }
  else if (!pages && !buf_pool.try_LRU_scan)
    /* For example, with the minimum innodb_buffer_pool_size=6M and
    the default innodb_page_size=16k there are only a little over 316
    pages in the buffer pool. The buffer pool can easily be exhausted
    by a workload of some dozen concurrent connections. The system could
    reach a deadlock like the following:

    (1) Many threads are waiting in buf_LRU_get_free_block()
    for buf_pool.done_free.
    (2) Some threads are waiting for a page latch which is held by
    another thread that is waiting in buf_LRU_get_free_block().
    (3) This thread is the only one that could make progress, but
    we fail to do so because all the pages that we scanned are
    buffer-fixed or latched by some thread. */
    buf_pool.LRU_warn();

  /* Instrumentation: whether the batch ended with waiting threads, and
  with fewer free blocks than waiting threads */
  auto &it= page_cleaner_stat.it;
  const size_t free_len= UT_LIST_GET_LEN(buf_pool.free);
  if (!it.lru_batches++ || free_len < it.lru_end_free_min)
    it.lru_end_free_min= free_len;
  if (const size_t waiters= page_cleaner_free_waiters)
  {
    it.lru_end_waiting++;
    it.lru_end_waiters+= waiters;
    it.lru_end_short+= waiters > free_len;
  }

  return pages;
}

#ifdef HAVE_PMEM
# include "cache.h"
#endif


inline void log_t::write_checkpoint(lsn_t checkpoint, lsn_t end_lsn) noexcept
{
  ut_ad(!srv_read_only_mode);
  ut_ad(end_lsn >= checkpoint);
  ut_d(const lsn_t current_lsn{get_lsn()});
  ut_ad(end_lsn <= current_lsn);
  ut_ad(end_lsn + SIZE_OF_FILE_CHECKPOINT +
        8 * is_encrypted() <= current_lsn ||
        srv_shutdown_state > SRV_SHUTDOWN_INITIATED);

  auto n= next_checkpoint_no;
  const size_t offset{(n & 1) ? CHECKPOINT_2 : CHECKPOINT_1};
  static_assert(CPU_LEVEL1_DCACHE_LINESIZE >= 64, "efficiency");
  static_assert(CPU_LEVEL1_DCACHE_LINESIZE <= 4096, "compatibility");
  byte* c= my_assume_aligned<CPU_LEVEL1_DCACHE_LINESIZE>
    (is_mmap() ? buf + offset : checkpoint_buf);
  memset_aligned<CPU_LEVEL1_DCACHE_LINESIZE>(c, 0, CPU_LEVEL1_DCACHE_LINESIZE);
  mach_write_to_8(my_assume_aligned<8>(c), checkpoint);
  mach_write_to_8(my_assume_aligned<8>(c + 8), end_lsn);
  mach_write_to_4(my_assume_aligned<4>(c + 60), my_crc32c(0, c, 60));

  lsn_t resizing;

#ifdef HAVE_PMEM
  if (is_mmap())
  {
    ut_ad(!is_opened());
    resizing= resize_lsn.load(std::memory_order_relaxed);

    if (resizing > 1 && resizing <= checkpoint)
    {
      memcpy_aligned<64>(resize_buf + CHECKPOINT_1, c, 64);
      header_write(resize_buf, resizing, is_encrypted());
      pmem_persist(resize_buf, resize_target);
    }
    pmem_persist(c, 64);
  }
  else
#endif
  {
    ut_ad(!is_mmap());
    page_cleaner_log_latch_hold();
    latch.wr_unlock();
    log_write_and_flush_prepare();
    resizing= resize_lsn.load(std::memory_order_relaxed);
    ut_ad(ut_is_2pow(write_size));
    ut_ad(write_size >= 512);
    ut_ad(write_size <= 4096);
    log.write(offset, {c, write_size});
    if (resizing > 1 && resizing <= checkpoint)
    {
      resize_log.write(CHECKPOINT_1, {c, write_size});
      byte *buf= static_cast<byte*>(aligned_malloc(4096, 4096));
      memset_aligned<4096>(buf, 0, 4096);
      header_write(buf, resizing, is_encrypted());
      resize_log.write(0, {buf, 4096});
      aligned_free(buf);
    }

    if (!log_write_through)
      ut_a(log.flush());
    page_cleaner_log_latch_lock();
    resizing= resize_lsn.load(std::memory_order_relaxed);
  }

  next_checkpoint_no++;
  last_checkpoint_lsn= checkpoint;

  DBUG_PRINT("ib_log", ("checkpoint ended at " LSN_PF ", flushed to " LSN_PF,
                        checkpoint, get_flushed_lsn()));
  if (overwrite_warned)
  {
    sql_print_information("InnoDB: Crash recovery was broken "
                          "between LSN=" LSN_PF
                          " and checkpoint LSN=" LSN_PF ".",
                          overwrite_warned, checkpoint);
    overwrite_warned= 0;
  }

  lsn_t resizing_completed= 0;

  if (resizing > 1 && resizing <= checkpoint)
  {
    ut_ad(is_mmap() == !resize_flush_buf);
    ut_ad(is_mmap() == !resize_log.is_opened());

    if (!is_mmap())
    {
      if (!log_write_through)
        ut_a(resize_log.flush());
      IF_WIN(log.close(),);
    }

    if (resize_rename())
    {
      /* Resizing failed. Discard the ib_logfile101. */
#ifdef HAVE_PMEM
      if (is_mmap())
      {
        ut_ad(!is_opened());
        my_munmap(resize_buf, resize_target);
      }
      else
#endif
      {
        ut_ad(!is_mmap());
        ut_free_dodump(resize_buf, buf_size);
        ut_free_dodump(resize_flush_buf, buf_size);
#ifdef _WIN32
        ut_ad(!log.is_opened());
        bool success;
        log.m_file=
          os_file_create_func(get_log_file_path().c_str(), OS_FILE_OPEN,
                              OS_LOG_FILE, false, &success);
        ut_a(success);
        ut_a(log.is_opened());
#endif
      }
    }
    else
    {
      /* Adopt the resized log. */
#ifdef HAVE_PMEM
      if (is_mmap())
      {
        ut_ad(!is_opened());
        my_munmap(buf, file_size);
        buf= resize_buf;
        buf_size= unsigned(std::min<uint64_t>(resize_target - START_OFFSET,
                                              buf_size_max));
      }
      else
#endif
      {
        ut_ad(!is_mmap());
        IF_WIN(,log.close());
        std::swap(log, resize_log);
        ut_free_dodump(buf, buf_size);
        ut_free_dodump(flush_buf, buf_size);
        buf= resize_buf;
        flush_buf= resize_flush_buf;
      }
      srv_log_file_size= resizing_completed= file_size= resize_target;
      first_lsn= resizing;
      set_capacity();
    }
    ut_ad(!resize_log.is_opened());
    resize_buf= nullptr;
    resize_flush_buf= nullptr;
    resize_target= 0;
    resize_lsn.store(0, std::memory_order_relaxed);
    resize_initiator= nullptr;
    writer_update(false);
  }

  page_cleaner_log_latch_hold();
  log_resize_release();

  if (UNIV_LIKELY(resizing <= 1));
  else if (resizing > checkpoint)
    buf_flush_ahead(resizing, false);
  else if (resizing_completed)
    ib::info() << "Resized log to " << ib::bytes_iec{resizing_completed}
      << "; start LSN=" << resizing;
  else
    buf_flush_ahead(end_lsn + 1, false);
}

/** Initiate a log checkpoint, discarding the start of the log.
@param oldest_lsn   the checkpoint LSN
@param end_lsn      log_sys.get_lsn() */
static void log_checkpoint_low(lsn_t oldest_lsn, lsn_t end_lsn) noexcept
{
  ut_ad(!srv_read_only_mode);
  ut_ad(!recv_no_log_write);
  ut_ad(log_sys.latch_have_wr());
  ut_ad(oldest_lsn <= end_lsn);
  ut_ad(end_lsn == log_sys.get_lsn());

  if (oldest_lsn == log_sys.last_checkpoint_lsn ||
      (oldest_lsn == end_lsn &&
       !log_sys.resize_in_progress() &&
       oldest_lsn == log_sys.last_checkpoint_lsn +
       log_sys.is_encrypted() * 8 + SIZE_OF_FILE_CHECKPOINT))
  {
    /* Do nothing, because nothing was logged (other than a
    FILE_CHECKPOINT record) since the previous checkpoint. */
    page_cleaner_log_latch_hold();
    log_sys.latch.wr_unlock();
    return;
  }

  ut_ad(!recv_no_log_write);
  ut_ad(oldest_lsn > log_sys.last_checkpoint_lsn);
  /* Repeat the FILE_MODIFY records after the checkpoint, in case some
  log records between the checkpoint and log_sys.lsn need them.
  Finally, write a FILE_CHECKPOINT record. Redo log apply expects to
  see a FILE_CHECKPOINT after the checkpoint, except on clean
  shutdown, where the log will be empty after the checkpoint.

  It is important that we write out the redo log before any further
  dirty pages are flushed to the tablespace files.  At this point,
  because we hold exclusive log_sys.latch,
  mtr_t::commit() in other threads will be blocked,
  and no pages can be added to buf_pool.flush_list. */
  const lsn_t flush_lsn{fil_names_clear(oldest_lsn)};
  page_cleaner_stat.it.checkpoint_redo+= flush_lsn - end_lsn;
  ut_ad(flush_lsn >= end_lsn +
        SIZE_OF_FILE_CHECKPOINT + 8 * log_sys.is_encrypted());
  ut_ad(flush_lsn > log_sys.get_flushed_lsn());

  if (false);
#ifdef HAVE_PMEM
  else if (log_sys.is_mmap())
    log_sys.persist(flush_lsn);
#endif
  else
  {
    page_cleaner_log_latch_hold();
    log_sys.latch.wr_unlock();
    page_cleaner_log_tag= PAGE_CLEANER_LOG_CKPT;
    log_write_up_to(flush_lsn, true);
    page_cleaner_log_tag= PAGE_CLEANER_LOG_OTHER;
    page_cleaner_log_latch_lock();
  }

  ut_ad(oldest_lsn > log_sys.last_checkpoint_lsn);
  ut_ad(log_sys.get_flushed_lsn() >= flush_lsn);

  log_sys.write_checkpoint(oldest_lsn, end_lsn);
}

void mtr_t::write_binlog(page_id_t page_id, uint16_t offset,
                         const void *buf, size_t size) noexcept
{
  ut_ad(!srv_read_only_mode);
  ut_ad(m_log_mode == MTR_LOG_ALL);

  bool alloc{size < mtr_buf_t::MAX_DATA_SIZE - (1 + 3 + 3 + 5 + 5)};
  byte *end= log_write<WRITE>(page_id, nullptr, size, alloc, offset);
  if (alloc)
  {
    ::memcpy(end, buf, size);
    m_log.close(end + size);
  }
  else
  {
    m_log.close(end);
    m_log.push(static_cast<const byte*>(buf), uint32_t(size));
  }
  m_modifications= true;
}

/** Make a checkpoint. Note that this function does not flush dirty
blocks from the buffer pool: it only checks what is lsn of the oldest
modification in the pool, and writes information about the lsn in
log file. Use log_make_checkpoint() to flush also the pool. */
static void log_checkpoint() noexcept
{
  ut_ad(!recv_recovery_is_on());

#if defined HAVE_valgrind && !__has_feature(memory_sanitizer)
  /* The built-in scheduler in Valgrind may neglect some threads for a
  long time.  Under Valgrind, let us explicitly wait for page write
  completion in order to avoid a result difference in the test
  innodb.page_cleaner. */
  os_aio_wait_until_no_pending_writes(false);
#endif

  fil_flush_file_spaces();
  binlog_write_up_to_now();

  page_cleaner_log_latch_lock();
  const lsn_t end_lsn= log_sys.get_lsn();
  mysql_mutex_lock(&buf_pool.flush_list_mutex);
  const lsn_t oldest_lsn= buf_pool.get_oldest_modification(end_lsn);
  // FIXME: limit oldest_lsn below binlog split write LSN
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);
  log_checkpoint_low(oldest_lsn, end_lsn);
}

/** Account a release of buf_pool.flush_list_mutex in buf_flush_wait().
@param released  the first release; set by the first call
@param held      the time after acquiring the mutex again, or 0 */
static void page_cleaner_flush_wait_release(ulonglong &released,
                                            ulonglong held) noexcept
{
  const ulonglong now= my_interval_timer();
  if (!released)
    released= now;
  if (held)
    page_cleaner_flush_wait_hold_ns=
      page_cleaner_flush_wait_hold_ns + (now - held);
}

/** Wait for all dirty pages up to an LSN to be written out.
NOTE: The calling thread is not allowed to hold any buffer page latches!
@param lsn       the checkpoint to wait for
@param checkpoint whether an empty checkpoint needs to be written
@return my_interval_timer() at the first release of log_sys.latch
@retval 0 if the call returned without waiting */
ATTRIBUTE_COLD ulonglong buf_flush_wait(lsn_t lsn, bool checkpoint) noexcept
{
  mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);
  ut_ad(log_sys.latch_have_wr());
  bool raised= false;
  /* first release of log_sys.latch; the time after acquiring
  buf_pool.flush_list_mutex again */
  ulonglong released= 0, held= 0;

  lsn_t oldest_lsn;
  if (!checkpoint);
  else if (lsn == log_sys.get_lsn() &&
           lsn == log_sys.last_checkpoint_lsn +
           SIZE_OF_FILE_CHECKPOINT + 8 * log_sys.is_encrypted());
  else if (buf_flush_sync_lsn < lsn)
    goto set_target;
  else
    goto wake;

  while ((oldest_lsn= buf_pool.get_oldest_modification(lsn)) < lsn)
  {
    if (buf_flush_sync_lsn < lsn)
    {
    set_target:
      raised= true;
      buf_flush_sync_lsn= lsn;
    wake:
      page_cleaner_flush_wait_release(released, held);
      page_cleaner_flush_wait_sleeps= page_cleaner_flush_wait_sleeps + 1;
      log_sys.latch.wr_unlock();
      ut_ad(buf_page_cleaner_is_active);
      buf_pool.page_cleaner_set_idle(false);
      pthread_cond_signal(&buf_pool.do_flush_list);
      MONITOR_INC(MONITOR_FLUSH_SYNC_WAITS);
      page_cleaner_flush_sleepers= page_cleaner_flush_sleepers + 1;
      my_cond_wait(&buf_pool.done_flush_list,
                   &buf_pool.flush_list_mutex.m_mutex);
      page_cleaner_flush_sleepers= page_cleaner_flush_sleepers - 1;
    }
    else
    {
      page_cleaner_flush_wait_release(released, held);
      page_cleaner_flush_wait_polls= page_cleaner_flush_wait_polls + 1;
      log_sys.latch.wr_unlock();
    }
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);
    os_aio_wait_until_no_pending_writes(false);

    const ulonglong start= my_interval_timer();
    log_sys.latch.wr_lock();
    const ulonglong latched= my_interval_timer();
    mysql_mutex_lock(&buf_pool.flush_list_mutex);
    held= my_interval_timer();
    page_cleaner_flush_wait_latch_wait_ns=
      page_cleaner_flush_wait_latch_wait_ns + (latched - start);
    page_cleaner_flush_wait_mutex_wait_ns=
      page_cleaner_flush_wait_mutex_wait_ns + (held - latched);

    if (checkpoint)
    {
      lsn= log_sys.get_lsn();
      if (lsn != log_sys.last_checkpoint_lsn +
          SIZE_OF_FILE_CHECKPOINT + 8 * log_sys.is_encrypted())
      {
        raised= true;
        buf_flush_sync_lsn= lsn;
        log_sys.set_check_for_checkpoint(true);
        goto wake;
      }
    }
  }

  if (oldest_lsn >= buf_flush_sync_lsn)
  {
    buf_flush_sync_lsn= 0;
    pthread_cond_broadcast(&buf_pool.done_flush_list);
  }

  if (held)
    page_cleaner_flush_wait_hold_ns=
      page_cleaner_flush_wait_hold_ns + (my_interval_timer() - held);
  if (raised)
    page_cleaner_flush_waits_raised= page_cleaner_flush_waits_raised + 1;
  else if (released)
    page_cleaner_flush_waits_waited= page_cleaner_flush_waits_waited + 1;
  else
    page_cleaner_flush_waits_immediate=
      page_cleaner_flush_waits_immediate + 1;
  return released;
}

/** Initiate more eager page flushing if the log checkpoint age is too old.
@param lsn      buf_pool.get_oldest_modification(LSN_MAX) target
@param furious  true=furious flushing, false=limit to innodb_io_capacity */
ATTRIBUTE_COLD void buf_flush_ahead(lsn_t lsn, bool furious) noexcept
{
  ut_ad(!srv_read_only_mode);

  DBUG_EXECUTE_IF("ib_log_checkpoint_avoid_hard", return;);
  ulonglong locked;

  if (!furious)
  {
    if (!buf_flush_async_lsn.bump(lsn))
      return;

    /* In non-furious mode, concurrent writes to the log will remain
    possible, and we are gently requesting buf_flush_page_cleaner()
    to do more work to avoid a later call with furious=true.
    We will only wake the buf_flush_page_cleaner() from an indefinite
    my_cond_wait(), but we will not disturb the regular 1-second sleep.

    To reduce contention for a gentle request case, the idle flag of
    buf_pool is read outside of a buf_pool.flush_list_mutex critical
    section, allowing early return.

    If the decision to return early was (unlikely) wrong, subsequent
    wake-side paths (including further buf_flush_ahead() calls under
    redo-log pressure) are expected to perform the wake eventually. */
    if (!buf_pool.page_cleaner_idle())
      return;

    /* Signal under buf_pool.flush_list_mutex. */
    locked= page_cleaner_holder_lock(PAGE_CLEANER_HOLDER_AHEAD);
    page_cleaner_wakes[PAGE_CLEANER_WAKE_AHEAD]=
      page_cleaner_wakes[PAGE_CLEANER_WAKE_AHEAD] + 1;
    goto wake;
  }

  /* The furious path forces a log checkpoint via
  log_sys.set_check_for_checkpoint(true), so the buf_flush_sync_lsn
  bump, the checkpoint flag, and the cleaner wake must all be observed
  together by any thread synchronising on buf_pool.flush_list_mutex. */
  if (buf_flush_sync_lsn < lsn)
  {
    locked= page_cleaner_holder_lock(PAGE_CLEANER_HOLDER_AHEAD);
    if (buf_flush_sync_lsn < lsn)
    {
      buf_flush_sync_lsn= lsn;
      page_cleaner_furious_requests= page_cleaner_furious_requests + 1;
      /* Request any concurrent threads to wait for this batch to complete,
      in log_free_check(). */
      log_sys.set_check_for_checkpoint(true);
      /* Immediately wake up buf_flush_page_cleaner(), even when it
      is in the middle of a 1-second my_cond_timedwait(). */
    wake:
      buf_pool.page_cleaner_set_idle(false);
      pthread_cond_signal(&buf_pool.do_flush_list);
    }
    page_cleaner_holder_unlock(PAGE_CLEANER_HOLDER_AHEAD, locked);
  }
}

/** Conduct checkpoint-related flushing for innodb_flush_sync=ON,
and try to initiate checkpoints until the target is met.
@param lsn   target checkpoint */
ATTRIBUTE_COLD ATTRIBUTE_NOINLINE
static void buf_flush_sync_for_checkpoint(lsn_t lsn) noexcept
{
  ut_ad(!srv_read_only_mode);
  mysql_mutex_assert_not_owner(&buf_pool.flush_list_mutex);

  /* During furious flush, we need to keep generating free pages. Otherwise
  concurrent mtrs could be blocked holding latches for the pages to be flushed
  causing deadlock in rare occasion.

  Ideally we should be acquiring buffer pool mutex for the check but it is more
  expensive and we are not using the mutex while calling need_LRU_eviction() as
  of today. It is a quick and dirty read of the LRU and free list length.
  Atomic read of try_LRU_scan should eventually let us do the eviction.
  Correcting the inaccuracy would need more consideration to avoid any possible
  performance regression. */
  if (buf_pool.need_LRU_eviction())
  {
    mysql_mutex_lock(&buf_pool.flush_list_mutex);
    buf_pool.page_cleaner_set_idle(false);
    buf_pool.n_flush_inc();
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);

    page_cleaner_pool_lock();
    /* Confirm that eviction is needed after acquiring buffer pool mutex. */
    if (buf_pool.need_LRU_eviction())
      /* We intend to only evict pages keeping maximum flush bandwidth for
      flush list pages advancing checkpoint. However, if the LRU tail is full
      of dirty pages, we might need some flushing. */
      std::ignore= buf_flush_LRU(srv_io_capacity);
    mysql_mutex_unlock(&buf_pool.mutex);

    mysql_mutex_lock(&buf_pool.flush_list_mutex);
    buf_pool.n_flush_dec();
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);
  }

  if (srv_shutdown_state > SRV_SHUTDOWN_INITIATED)
  {
    service_manager_extend_timeout(INNODB_EXTEND_TIMEOUT_INTERVAL,
                                   "Waiting to flush the buffer pool");
  }

  const ulint n_flushed= buf_flush_list(srv_max_io_capacity, lsn);
  if (n_flushed)
  {
    MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_SYNC_TOTAL_PAGE,
                                 MONITOR_FLUSH_SYNC_COUNT,
                                 MONITOR_FLUSH_SYNC_PAGES, n_flushed);
  }

  ulonglong t= my_interval_timer();
  os_aio_wait_until_no_pending_writes(false);
  ulonglong t2= my_interval_timer();
  page_cleaner_stat.it.aio_wait_ns+= t2 - t;
  fil_flush_file_spaces();
  t= my_interval_timer();
  page_cleaner_stat.it.furious_fsync_ns+= t - t2;
  binlog_write_up_to_now();

  page_cleaner_log_latch_lock();
  const lsn_t newest_lsn= log_sys.get_lsn();
  mysql_mutex_lock(&buf_pool.flush_list_mutex);
  lsn_t measure= buf_pool.get_oldest_modification(0);
  const lsn_t checkpoint_lsn= measure ? measure : newest_lsn;
  // FIXME: limit checkpoint_lsn below binlog split write LSN

  if (!recv_recovery_is_on() &&
      checkpoint_lsn > log_sys.last_checkpoint_lsn +
      SIZE_OF_FILE_CHECKPOINT + 8 * log_sys.is_encrypted())
  {
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);
    t= my_interval_timer();
    log_checkpoint_low(checkpoint_lsn, newest_lsn);
    page_cleaner_stat.it.checkpoints++;
    page_cleaner_stat.it.checkpoint_ns+= my_interval_timer() - t;
    page_cleaner_log_latch_lock();
    mysql_mutex_lock(&buf_pool.flush_list_mutex);
    measure= buf_pool.get_oldest_modification(0);
  }

  if (measure);
  else if (srv_shutdown_state < SRV_SHUTDOWN_CLEANUP ||
           log_sys.get_lsn() == log_sys.last_checkpoint_lsn +
           SIZE_OF_FILE_CHECKPOINT + 8 * log_sys.is_encrypted())
    measure= LSN_MAX;
  else
    buf_flush_sync_lsn= newest_lsn;

  /* After attempting log checkpoint, check if we have reached our target. */
  if (measure >= buf_flush_sync_lsn)
    buf_flush_sync_lsn= 0;
  else
    buf_flush_async_lsn.try_clear_if_at_most(measure);

  page_cleaner_log_latch_hold();
  log_sys.latch.wr_unlock();
  if (page_cleaner_flush_sleepers > page_cleaner_stat.it.flush_sleepers_max)
    page_cleaner_stat.it.flush_sleepers_max= page_cleaner_flush_sleepers;
  /* wake up buf_flush_wait() */
  pthread_cond_broadcast(&buf_pool.done_flush_list);
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);
  page_cleaner_stat.it.furious++;
}

/** Check if the adaptive flushing threshold is recommended based on
redo log capacity filled threshold.
@param oldest_lsn     buf_pool.get_oldest_modification()
@return true if adaptive flushing is recommended. */
static bool af_needed_for_redo(lsn_t oldest_lsn) noexcept
{
  /* We may have oldest_lsn > log_sys.get_lsn_approx() if
  log_t::write_buf() or log_t::persist() are executing concurrently
  with this. In that case, age > af_lwm should hold, and
  buf_flush_page_cleaner() would execute one more timed wait. (Not a
  big problem.) */

  const lsn_t lsn= log_sys.get_lsn_approx();
  lsn_t age= lsn - oldest_lsn;
  lsn_t af_lwm= static_cast<lsn_t>(srv_adaptive_flushing_lwm *
    static_cast<double>(log_sys.log_capacity) / 100);

  /* if age > af_lwm adaptive flushing is recommended */
  auto &it= page_cleaner_stat.it;
  it.af_checks++;
  it.oldest_lsn= oldest_lsn;
  it.oldest_lsn_at= lsn;
  if (age > af_lwm)
  {
    it.af_needed++;
    return true;
  }
  return false;
}

/*********************************************************************//**
Calculates if flushing is required based on redo generation rate.
@return percent of io_capacity to flush to manage redo space */
static
ulint
af_get_pct_for_lsn(
/*===============*/
	lsn_t	age)	/*!< in: current age of LSN. */
{
	lsn_t	af_lwm = static_cast<lsn_t>(
		srv_adaptive_flushing_lwm
		* static_cast<double>(log_sys.log_capacity) / 100);

	if (age < af_lwm) {
		/* No adaptive flushing. */
		return(0);
	}

	lsn_t lsn_age_factor = (age * 100) / log_sys.max_modified_age_async;

	ut_ad(srv_max_io_capacity >= srv_io_capacity);
	return static_cast<ulint>(
		(static_cast<double>(srv_max_io_capacity / srv_io_capacity
				     * lsn_age_factor)
		 * sqrt(static_cast<double>(lsn_age_factor))
		 / 7.5));
}

/** This function is called approximately once every second by
buf_flush_page_cleaner() if innodb_max_dirty_pages_pct_lwm>0
and innodb_adaptive_flushing=ON.
Based on various factors it decides if there is a need to do flushing.
@return number of pages recommended to be flushed
@param last_pages_in  number of pages flushed in previous batch
@param oldest_lsn     buf_pool.get_oldest_modification(0)
@param pct_lwm        innodb_max_dirty_pages_pct_lwm, or 0 to ignore it
@param dirty_blocks   UT_LIST_GET_LEN(buf_pool.flush_list)
@param dirty_pct      100*flush_list.count / (LRU.count + free.count) */
static ulint page_cleaner_flush_pages_recommendation(ulint last_pages_in,
                                                     lsn_t oldest_lsn,
                                                     double pct_lwm,
                                                     ulint dirty_blocks,
                                                     double dirty_pct) noexcept
{
	static	lsn_t		prev_lsn = 0;
	static	ulint		sum_pages = 0;
	static	ulint		avg_page_rate = 0;
	static	ulint		n_iterations = 0;
	static	time_t		prev_time;
	lsn_t			lsn_rate;
	ulint			n_pages = 0;

	const lsn_t cur_lsn = log_sys.get_lsn_approx();
	/* We may have cur_lsn < oldest_lsn if
	log_t::write_buf() or log_t::persist() were executing concurrently. */
	ulint pct_for_lsn = cur_lsn < oldest_lsn
                ? 0 : af_get_pct_for_lsn(cur_lsn - oldest_lsn);
	time_t curr_time = time(nullptr);
	const double max_pct = srv_max_buf_pool_modified_pct;
	page_cleaner_stat.it.recommendation_calls++;

	if (!prev_lsn || !pct_for_lsn) {
		prev_time = curr_time;
		prev_lsn = cur_lsn;

		if (srv_io_capacity >= dirty_blocks) {
			n_pages = dirty_blocks;
		} else {
			if (max_pct > 1.0) {
				dirty_pct/= max_pct;
			}
			n_pages= ulint(dirty_pct * double(srv_io_capacity));

			if (n_pages < dirty_blocks) {
				n_pages= srv_io_capacity;

			} else {
				/* Set maximum IO capacity upper bound. */
				n_pages= std::min<ulint>(srv_max_io_capacity,
							 dirty_blocks);
			}
		}

func_exit:
		page_cleaner.flush_pass++;
		return n_pages;
	}

	sum_pages += last_pages_in;

	const ulint time_elapsed = std::max<ulint>(ulint(curr_time - prev_time), 1);

	/* We update our variables every innodb_flushing_avg_loops
	iterations to smooth out transition in workload. */
	if (++n_iterations >= srv_flushing_avg_loops
	    || time_elapsed >= srv_flushing_avg_loops) {

		avg_page_rate = (sum_pages / time_elapsed + avg_page_rate) / 2;

		/* How much LSN we have generated since last call. */
		lsn_rate = (cur_lsn - prev_lsn) / time_elapsed;

		lsn_avg_rate = (lsn_avg_rate + lsn_rate) / 2;

		if (page_cleaner.flush_pass) {
			page_cleaner.flush_time /= page_cleaner.flush_pass;
		}

		prev_lsn = cur_lsn;
		prev_time = curr_time;

		MONITOR_SET(MONITOR_FLUSH_ADAPTIVE_AVG_TIME,
			    page_cleaner.flush_time);
		MONITOR_SET(MONITOR_FLUSH_ADAPTIVE_AVG_PASS,
			    page_cleaner.flush_pass);

		page_cleaner.flush_time = 0;
		page_cleaner.flush_pass = 0;

		n_iterations = 0;
		sum_pages = 0;
		page_cleaner_stat.it.adaptive_avg_updates++;
	}

	MONITOR_SET(MONITOR_FLUSH_PCT_FOR_LSN, pct_for_lsn);

	double total_ratio;
	if (pct_lwm == 0.0 || max_pct == 0.0) {
		total_ratio = 1;
		page_cleaner_stat.it.adaptive_ratio_fixed++;
	} else {
		total_ratio = std::max(double(pct_for_lsn) / 100,
				       (dirty_pct / max_pct));
	}

	MONITOR_SET(MONITOR_FLUSH_PCT_FOR_DIRTY, ulint(total_ratio * 100));
	page_cleaner_stat.pct_for_lsn = pct_for_lsn;
	page_cleaner_stat.pct_total = size_t(total_ratio * 100);

	/* Estimate pages to be flushed for the lsn progress */
	lsn_t	target_lsn = oldest_lsn
		+ lsn_avg_rate * buf_flush_lsn_scan_factor;
	ulint	pages_for_lsn = 0;
	auto&	it = page_cleaner_stat.it;
	const bool migrated = page_cleaner_cpu()
		!= page_cleaner_stat.woken_cpu;
	const ulonglong scan_start = my_interval_timer();
	const bool contended
		= mysql_mutex_trylock(&buf_pool.flush_list_mutex);
	if (contended) {
		mysql_mutex_lock(&buf_pool.flush_list_mutex);
	}
	const ulonglong scan_locked = my_interval_timer();

	/* Instrumentation: the smallest and largest modification LSN that
	the scan visits, and the visited entries that have one (the values 1
	and 2 do not denote an LSN) */
	lsn_t	scan_min = LSN_MAX, scan_max = 0;
	size_t	scan_dirty = 0;
	for (buf_page_t* b = UT_LIST_GET_LAST(buf_pool.flush_list);
	     b != NULL;
	     b = UT_LIST_GET_PREV(list, b)) {
		const lsn_t om = b->oldest_modification();
		if (om > target_lsn) {
			break;
		}
		if (om > 2) {
			scan_min = std::min(scan_min, om);
			scan_max = std::max(scan_max, om);
			scan_dirty++;
		}
		if (++pages_for_lsn >= srv_max_io_capacity) {
			break;
		}
	}
	const ulonglong scan_hold = my_interval_timer() - scan_locked;
	/* Whether another thread wrote the cache line of the mutex since
	buf_flush_page_cleaner() released it. Only mtr_t::commit_log() is
	counted. */
	const bool moved = buf_pool.flush_list_commits
		!= page_cleaner_stat.released_commits;
	mysql_mutex_unlock(&buf_pool.flush_list_mutex);
	/* Control sample: the same acquisition with a warm cache line */
	const ulonglong warm_start = my_interval_timer();
	if (!mysql_mutex_trylock(&buf_pool.flush_list_mutex)) {
		const ulonglong warm_locked = my_interval_timer();
		mysql_mutex_unlock(&buf_pool.flush_list_mutex);
		it.recommendation_warm++;
		it.recommendation_warm_wait_ns += warm_locked - warm_start;
	}
	if (moved) {
		it.recommendation_moved++;
		it.recommendation_moved_wait_ns += scan_locked - scan_start;
	}
	if (migrated) {
		it.recommendation_migrated++;
		it.recommendation_migrated_wait_ns += scan_locked - scan_start;
	}
	it.recommendation_woken_ns += scan_start - page_cleaner_stat.woken;
	it.recommendation_scans++;
	it.recommendation_scanned += pages_for_lsn;
	it.recommendation_scan_dirty += scan_dirty;
	if (scan_dirty) {
		it.recommendation_scan_lsn += scan_max - scan_min;
	}
	it.recommendation_contended += contended;
	it.recommendation_wait_ns += scan_locked - scan_start;
	it.recommendation_hold_ns += scan_hold;
	if (scan_hold > it.recommendation_max_hold_ns) {
		it.recommendation_max_hold_ns = scan_hold;
	}

	pages_for_lsn /= buf_flush_lsn_scan_factor;
	if (pages_for_lsn < 1) {
		pages_for_lsn = 1;
	}

	n_pages = (ulint(double(srv_io_capacity) * total_ratio)
		   + avg_page_rate + pages_for_lsn) / 3;

	if (n_pages > srv_max_io_capacity) {
		n_pages = srv_max_io_capacity;
	}

	MONITOR_SET(MONITOR_FLUSH_N_TO_FLUSH_REQUESTED, n_pages);

	MONITOR_SET(MONITOR_FLUSH_N_TO_FLUSH_BY_AGE, pages_for_lsn);

	MONITOR_SET(MONITOR_FLUSH_AVG_PAGE_RATE, avg_page_rate);
	MONITOR_SET(MONITOR_FLUSH_LSN_AVG_RATE, lsn_avg_rate);
	page_cleaner_stat.avg_page_rate = avg_page_rate;
	page_cleaner_stat.pages_for_lsn = pages_for_lsn;

	goto func_exit;
}

TPOOL_SUPPRESS_TSAN
bool buf_pool_t::running_out() const noexcept
{
  return !recv_recovery_is_on() &&
    UT_LIST_GET_LEN(free) + UT_LIST_GET_LEN(LRU) < n_blocks / 4;
}

TPOOL_SUPPRESS_TSAN
bool buf_pool_t::need_LRU_eviction() const noexcept
{
  /* try_LRU_scan==false means that buf_LRU_get_free_block() is waiting
  for buf_flush_page_cleaner() to evict some blocks */
  return UNIV_UNLIKELY(!try_LRU_scan ||
                       (UT_LIST_GET_LEN(LRU) > BUF_LRU_MIN_LEN &&
                        UT_LIST_GET_LEN(free) < LRU_scan_depth / 2));
}

/** Name the file system of a path, for the page cleaner setup line.
@param buf   output buffer
@param size  size of buf
@param path  file or directory */
static void page_cleaner_fs(char *buf, size_t size, const char *path)
  noexcept
{
#ifdef __linux__
  struct statfs st;
  if (statfs(path, &st))
  {
    snprintf(buf, size, "?");
    return;
  }
  const unsigned long type= static_cast<unsigned long>(st.f_type);
  const char *name;
  switch (type) {
  case 0x01021994: name= "tmpfs"; break;
  case 0xEF53: name= "ext4"; break;
  case 0x58465342: name= "xfs"; break;
  case 0x9123683E: name= "btrfs"; break;
  case 0x2FC12FC1: name= "zfs"; break;
  default: name= "other";
  }
  snprintf(buf, size, "%s(0x%lx)", name, type);
#else
  snprintf(buf, size, "?");
#endif
}

/** Check if a file is on the file system of /dev/shm. On Linux, InnoDB
maps a redo log there as persistent memory, also with
innodb_log_file_mmap=OFF.
@param path  file
@return 1 or 0, or -1 if unknown */
static int page_cleaner_on_shm(const char *path) noexcept
{
#ifdef __linux__
  struct stat st, shm;
  if (!stat(path, &st) && !stat("/dev/shm", &shm))
    return st.st_dev == shm.st_dev;
#endif
  return -1;
}

/** Name the pthread mutex type, for the page cleaner setup line.
@param mutex  mutex
@return the type of the mutex */
static const char *page_cleaner_mutex_kind(const mysql_mutex_t &mutex)
  noexcept
{
#ifdef __GLIBC__
# ifdef SAFE_MUTEX
  const pthread_mutex_t &m= mutex.m_mutex.mutex;
# else
  const pthread_mutex_t &m= mutex.m_mutex;
# endif
  switch (m.__data.__kind & 3) {
  case PTHREAD_MUTEX_ADAPTIVE_NP: return "adaptive";
  case PTHREAD_MUTEX_TIMED_NP: return "normal";
  default: return "other";
  }
#else
  return "?";
#endif
}

/** Redo log and data file setup that the page cleaner lines depend on */
struct page_cleaner_setup
{
  lsn_t file_size;
  int log_mode, system_rotational;
  unsigned buf_size, write_size;
  int log_mmap;
};

/** Write the setup that the page cleaner lines depend on (the redo log
access mode and file system, the data file mode, and the mutex types),
if it changed since the previous call. The page cleaner starts before
the redo log and the system tablespace are ready, so the setup can
change after the first iteration.
@param force  whether to write it also if it did not change */
TPOOL_SUPPRESS_TSAN
static void page_cleaner_dump_setup(bool force) noexcept
{
  static page_cleaner_setup prev;
  page_cleaner_setup c;
  memset(static_cast<void*>(&c), 0, sizeof c);
  c.file_size= log_sys.file_size;
  c.log_mode= !log_sys.is_mmap() ? 0 : log_sys.is_opened() ? 1 : 2;
  c.system_rotational= fil_system.sys_space
    ? int{fil_system.sys_space->is_rotational()} : -1;
  c.buf_size= log_sys.buf_size;
  c.write_size= log_sys.write_size;
  c.log_mmap= log_sys.log_mmap;
  if (!force && !memcmp(static_cast<const void*>(&c),
                        static_cast<const void*>(&prev), sizeof c))
    return;
  prev= c;

  char log_fs[32], data_fs[32];
  const std::string log_path= get_log_file_path();
  page_cleaner_fs(log_fs, sizeof log_fs, log_path.c_str());
  page_cleaner_fs(data_fs, sizeof data_fs, ".");
  static const char *const log_modes[]= {"file", "mmap", "pmem"};
  sql_print_information(
    "InnoDB: page cleaner setup: log{mode=%s fs=%s shm=%d path=%s"
    " file_size=" LSN_PF " buf_size=%u write_size=%u mmap_var=%d}"
    " data{fs=%s system_rotational=%d native_aio=%d"
    " read_io_threads=%u write_io_threads=%u}"
    " page_size=%lu flush_log_at_timeout=%u"
    " mutex{flush_list=%s buf_pool=%s}"
    " pfs{flush_list=%d buf_pool=%d}",
    log_modes[c.log_mode], log_fs, page_cleaner_on_shm(log_path.c_str()),
    log_path.c_str(), c.file_size,
    c.buf_size, c.write_size, c.log_mmap, data_fs, c.system_rotational,
    int{srv_use_native_aio}, srv_n_read_io_threads, srv_n_write_io_threads,
    srv_page_size, srv_flush_log_at_timeout,
    page_cleaner_mutex_kind(buf_pool.flush_list_mutex),
    page_cleaner_mutex_kind(buf_pool.mutex),
    buf_pool.flush_list_mutex.m_psi != nullptr,
    buf_pool.mutex.m_psi != nullptr);
}

/** Flushing settings that can change while the server runs */
struct page_cleaner_config
{
  double max_dirty_pct, max_dirty_pct_lwm, adaptive_flushing_lwm;
  lsn_t log_capacity, max_modified_age_async, max_checkpoint_age;
  size_t n_blocks;
  ulong io_capacity, max_io_capacity, flushing_avg_loops, flush_neighbors;
  ulong LRU_scan_depth, flush_log_at_trx_commit;
  int adaptive_flushing, flush_sync, doublewrite;
  int log_buffered, log_write_through, data_buffered, data_write_through;
  uint undo_tablespaces;
  int undo_log_truncate;
};

/** Write the flushing settings if they changed since the previous call.
@param force  whether to write them also if they did not change */
TPOOL_SUPPRESS_TSAN
static void page_cleaner_dump_config(bool force) noexcept
{
  static page_cleaner_config prev;
  page_cleaner_config c;
  memset(static_cast<void*>(&c), 0, sizeof c);
  c.max_dirty_pct= srv_max_buf_pool_modified_pct;
  c.max_dirty_pct_lwm= srv_max_dirty_pages_pct_lwm;
  c.adaptive_flushing_lwm= srv_adaptive_flushing_lwm;
  c.log_capacity= log_sys.log_capacity;
  c.max_modified_age_async= log_sys.max_modified_age_async;
  c.max_checkpoint_age= log_sys.max_checkpoint_age;
  c.n_blocks= buf_pool.curr_size();
  c.io_capacity= srv_io_capacity;
  c.max_io_capacity= srv_max_io_capacity;
  c.flushing_avg_loops= srv_flushing_avg_loops;
  c.flush_neighbors= buf_pool.flush_neighbors;
  c.LRU_scan_depth= buf_pool.LRU_scan_depth;
  c.flush_log_at_trx_commit= srv_flush_log_at_trx_commit;
  c.adaptive_flushing= srv_adaptive_flushing;
  c.flush_sync= srv_flush_sync;
  c.doublewrite= buf_dblwr.in_use();
#if defined __linux__ || defined _WIN32
  c.log_buffered= log_sys.log_buffered;
#else
  c.log_buffered= -1;
#endif
  c.log_write_through= log_sys.log_write_through;
  c.data_buffered= fil_system.is_buffered();
  c.data_write_through= fil_system.is_write_through();
  c.undo_tablespaces= srv_undo_tablespaces;
  c.undo_log_truncate= srv_undo_log_truncate;

  if (!force && !memcmp(static_cast<const void*>(&c),
                        static_cast<const void*>(&prev), sizeof c))
    return;
  prev= c;
  sql_print_information(
    "InnoDB: page cleaner config: io_capacity=%lu io_capacity_max=%lu"
    " max_dirty_pages_pct=%.3f max_dirty_pages_pct_lwm=%.3f"
    " adaptive_flushing=%d adaptive_flushing_lwm=%.3f"
    " flushing_avg_loops=%lu flush_sync=%d flush_neighbors=%lu"
    " lru_scan_depth=%lu flush_log_at_trx_commit=%lu doublewrite=%d"
    " buffer_pool_pages=%zu log{capacity=" LSN_PF " max_modified_age_async="
    LSN_PF " max_checkpoint_age=" LSN_PF " buffered=%d write_through=%d}"
    " data{buffered=%d write_through=%d}"
    " undo{tablespaces=%u log_truncate=%d}",
    c.io_capacity, c.max_io_capacity, c.max_dirty_pct, c.max_dirty_pct_lwm,
    c.adaptive_flushing, c.adaptive_flushing_lwm, c.flushing_avg_loops,
    c.flush_sync, c.flush_neighbors, c.LRU_scan_depth,
    c.flush_log_at_trx_commit, c.doublewrite, c.n_blocks, c.log_capacity,
    c.max_modified_age_async, c.max_checkpoint_age, c.log_buffered,
    c.log_write_through, c.data_buffered, c.data_write_through,
    c.undo_tablespaces, c.undo_log_truncate);
}

/** The age of a flushing target.
@param target   buf_flush_async_lsn or buf_flush_sync_lsn
@param lsn      current LSN
@param max_age  log_sys.max_modified_age_async
@return the age of target in percent of max_age, or 0 if target is not set */
static double page_cleaner_target(lsn_t target, lsn_t lsn, lsn_t max_age)
  noexcept
{
  return target && max_age
    ? 100.0 * double(int64_t(lsn - target)) / double(max_age) : 0.0;
}

/** Write the counters of the previous buf_flush_page_cleaner() iteration
to the error log, and start a new iteration. The list lengths and LSN
values are dirty reads. */
TPOOL_SUPPRESS_TSAN
static void buf_flush_page_cleaner_report() noexcept
{
  auto &s= page_cleaner_stat;
  const ulonglong now= my_interval_timer();
  const lsn_t lsn= log_sys.get_lsn_approx();
  const lsn_t checkpoint= log_sys.last_checkpoint_lsn;
  const size_t n_read= buf_pool.stat.n_pages_read;
  const size_t n_written= buf_pool.stat.n_pages_written;
  const ulong undo_truncations= export_vars.innodb_undo_truncations;
  ulonglong utime_us= 0, stime_us= 0, nvcsw= 0, nivcsw= 0;
#ifndef _WIN32
  struct rusage ru;
  if (!getrusage(RUSAGE_SELF, &ru))
  {
    utime_us= ulonglong(ru.ru_utime.tv_sec) * 1000000 + ru.ru_utime.tv_usec;
    stime_us= ulonglong(ru.ru_stime.tv_sec) * 1000000 + ru.ru_stime.tv_usec;
    nvcsw= ulonglong(ru.ru_nvcsw);
    nivcsw= ulonglong(ru.ru_nivcsw);
  }
#endif
  ulonglong thread_utime_us= 0, thread_stime_us= 0;
  ulonglong thread_nvcsw= 0, thread_nivcsw= 0;
#ifdef RUSAGE_THREAD
  if (!getrusage(RUSAGE_THREAD, &ru))
  {
    thread_utime_us=
      ulonglong(ru.ru_utime.tv_sec) * 1000000 + ru.ru_utime.tv_usec;
    thread_stime_us=
      ulonglong(ru.ru_stime.tv_sec) * 1000000 + ru.ru_stime.tv_usec;
    thread_nvcsw= ulonglong(ru.ru_nvcsw);
    thread_nivcsw= ulonglong(ru.ru_nivcsw);
  }
#endif
  const size_t activity_count= srv_get_activity_count();
  const trx_id_t max_trx_id= trx_sys.get_max_trx_id();
  const size_t master_active_loops= srv_main_active_loops;
  const size_t master_idle_loops= srv_main_idle_loops;
  const size_t free_slow= page_cleaner_free_slow;
  const ulonglong free_slow_ns= page_cleaner_free_slow_ns;
  const size_t free_waits= page_cleaner_free_waits;
  const ulonglong free_wait_ns= page_cleaner_free_wait_ns;
  const ulonglong free_max_wait_ns= page_cleaner_free_max_wait_ns;
  page_cleaner_free_max_wait_ns= 0;
  const size_t free_sleeps= buf_pool.stat.LRU_waits;
  const size_t free_broadcasts= page_cleaner_free_broadcasts;
  const size_t free_space_broadcasts= page_cleaner_free_space_broadcasts;
  const size_t free_lru_broadcasts= page_cleaner_free_lru_broadcasts;
  const size_t free_self_wakes= page_cleaner_free_self_wakes;
  const size_t free_self_woken= page_cleaner_free_self_woken;
  const size_t free_timeouts= page_cleaner_free_timeouts;
  const size_t free_waiters_max= page_cleaner_free_waiters_max;
  page_cleaner_free_waiters_max= page_cleaner_free_waiters;
  const size_t dblwr_batches= page_cleaner_dblwr_batches;
  const size_t dblwr_pages= page_cleaner_dblwr_pages;
  const ulonglong dblwr_batch_ns= page_cleaner_dblwr_batch_ns;
  const ulonglong dblwr_fsync_ns= page_cleaner_dblwr_fsync_ns;
  const size_t dblwr_waits= page_cleaner_dblwr_waits;
  const ulonglong dblwr_wait_ns= page_cleaner_dblwr_wait_ns;
  const size_t wal_calls= page_cleaner_wal_calls;
  const ulonglong wal_ns= page_cleaner_wal_ns;
  const ulonglong wal_max_ns= page_cleaner_wal_max_ns;
  page_cleaner_wal_max_ns= 0;
  const size_t furious_requests= page_cleaner_furious_requests;
  const size_t LRU_wakeups= page_cleaner_LRU_wakeups;
  size_t wakes[PAGE_CLEANER_WAKES];
  for (size_t i= 0; i < PAGE_CLEANER_WAKES; i++)
    wakes[i]= page_cleaner_wakes[i];
  const size_t flush_waits_raised= page_cleaner_flush_waits_raised;
  const size_t flush_waits_waited= page_cleaner_flush_waits_waited;
  const size_t flush_waits_immediate= page_cleaner_flush_waits_immediate;
  const size_t log_writes= log_sys.write_to_log;
  const lsn_t write_lsn= log_sys.write_lsn;
  const lsn_t flushed_lsn= log_sys.get_flushed_lsn();
  const size_t margin_spins= page_cleaner_margin_spins;
  const ulonglong margin_latch_hold_ns= page_cleaner_margin_latch_hold_ns;
  const ulonglong margin_mutex_hold_ns= page_cleaner_margin_mutex_hold_ns;
  const size_t margin_threads_max= page_cleaner_margin_threads_max;
  page_cleaner_margin_threads_max= 0;
  const uint32_t flush_list_commits= buf_pool.flush_list_commits;
  const uint32_t flush_list_commits_contended=
    buf_pool.flush_list_commits_contended;
  const ulonglong mtr_wait_ns= page_cleaner_mtr_wait_ns;
  const ulonglong mtr_max_wait_ns= page_cleaner_mtr_max_wait_ns;
  page_cleaner_mtr_max_wait_ns= 0;
  size_t mtr_contended_hist[4];
  for (size_t i= 0; i < 4; i++)
    mtr_contended_hist[i]= page_cleaner_mtr_contended_hist[i];
  const size_t mtr_hold_samples= page_cleaner_mtr_hold_samples;
  const ulonglong mtr_hold_ns= page_cleaner_mtr_hold_ns;
  const ulonglong mtr_max_hold_ns= page_cleaner_mtr_max_hold_ns;
  page_cleaner_mtr_max_hold_ns= 0;
  const size_t flush_wait_sleeps= page_cleaner_flush_wait_sleeps;
  const size_t flush_wait_polls= page_cleaner_flush_wait_polls;
  const size_t margin_calls= page_cleaner_margin_calls;
  const ulonglong margin_stall_ns= page_cleaner_margin_stall_ns;
  const size_t margin_wait_rounds= page_cleaner_margin_wait_rounds;
  const ulonglong margin_latch_wait_ns= page_cleaner_margin_latch_wait_ns;
  const ulonglong margin_mutex_wait_ns= page_cleaner_margin_mutex_wait_ns;
  const size_t margin_mutex_contended= page_cleaner_margin_mutex_contended;
  const ulonglong flush_wait_latch_wait_ns=
    page_cleaner_flush_wait_latch_wait_ns;
  const ulonglong flush_wait_mutex_wait_ns=
    page_cleaner_flush_wait_mutex_wait_ns;
  const ulonglong flush_wait_hold_ns= page_cleaner_flush_wait_hold_ns;
  size_t mtr_log_hist[4];
  for (size_t i= 0; i < 4; i++)
    mtr_log_hist[i]= page_cleaner_mtr_log_latch.hist[i];
  const ulonglong mtr_log_wait_ns= page_cleaner_mtr_log_latch.wait_ns;
  const ulonglong mtr_log_max_wait_ns= page_cleaner_mtr_log_latch.max_wait_ns;
  page_cleaner_mtr_log_latch.max_wait_ns= 0;
  const size_t mtr_log_upgrades= page_cleaner_mtr_log_latch.upgrades;
  const ulonglong mtr_log_upgrade_wait_ns=
    page_cleaner_mtr_log_latch.upgrade_wait_ns;
  const ulonglong mtr_log_upgrade_max_wait_ns=
    page_cleaner_mtr_log_latch.upgrade_max_wait_ns;
  page_cleaner_mtr_log_latch.upgrade_max_wait_ns= 0;
  const ulonglong mtr_log_upgrade_hold_ns=
    page_cleaner_mtr_log_latch.upgrade_hold_ns;
  const ulonglong mtr_log_upgrade_max_hold_ns=
    page_cleaner_mtr_log_latch.upgrade_max_hold_ns;
  page_cleaner_mtr_log_latch.upgrade_max_hold_ns= 0;
  const ulonglong log_full_hold_ns= page_cleaner_mtr_log_latch.full_hold_ns;
  const ulonglong log_full_max_hold_ns=
    page_cleaner_mtr_log_latch.full_max_hold_ns;
  page_cleaner_mtr_log_latch.full_max_hold_ns= 0;
  size_t log_full_calls[PAGE_CLEANER_LOG_FULL_ROLES];
  ulonglong log_full_ns[PAGE_CLEANER_LOG_FULL_ROLES];
  for (size_t i= 0; i < PAGE_CLEANER_LOG_FULL_ROLES; i++)
  {
    log_full_calls[i]= page_cleaner_mtr_log_latch.full_calls[i];
    log_full_ns[i]= page_cleaner_mtr_log_latch.full_ns[i];
  }
  const ulonglong log_full_ex_wait_ns=
    page_cleaner_mtr_log_latch.full_ex_wait_ns;
  size_t log_writes_by[PAGE_CLEANER_LOG_SOURCES];
  size_t log_syncs_by[PAGE_CLEANER_LOG_SOURCES];
  for (size_t i= 0; i < PAGE_CLEANER_LOG_SOURCES; i++)
  {
    log_writes_by[i]= page_cleaner_log_writes[i];
    log_syncs_by[i]= page_cleaner_log_syncs[i];
  }
  size_t holder_calls[PAGE_CLEANER_HOLDERS];
  size_t holder_contended[PAGE_CLEANER_HOLDERS];
  ulonglong holder_wait_ns[PAGE_CLEANER_HOLDERS];
  ulonglong holder_hold_ns[PAGE_CLEANER_HOLDERS];
  for (size_t i= 0; i < PAGE_CLEANER_HOLDERS; i++)
  {
    holder_calls[i]= page_cleaner_holder_calls[i];
    holder_contended[i]= page_cleaner_holder_contended[i];
    holder_wait_ns[i]= page_cleaner_holder_wait_ns[i];
    holder_hold_ns[i]= page_cleaner_holder_hold_ns[i];
  }

  if (!s.start)
  {
    s.origin= now;
    page_cleaner_dump_setup(true);
    page_cleaner_dump_config(true);
  }
  else
  {
    page_cleaner_dump_setup(false);
    page_cleaner_dump_config(false);
    const size_t n_dirty= UT_LIST_GET_LEN(buf_pool.flush_list);
    const size_t n_free= UT_LIST_GET_LEN(buf_pool.free);
    const size_t n_LRU= UT_LIST_GET_LEN(buf_pool.LRU);
    const lsn_t async_age= log_sys.max_modified_age_async;
    const lsn_t max_age= log_sys.max_checkpoint_age;
    const lsn_t age= lsn - checkpoint;
    constexpr ulonglong us= 1000;
    const char *path= s.it.furious ? "furious"
      : s.it.lru_urgent ? "lru"
      : s.it.async ? "async"
      : s.it.idle ? "idle"
      : s.it.adaptive ? "adaptive" : "none";
    const char *wait= s.it.waits_signalled ? "signal"
      : s.it.waits_timeout ? "timeout"
      : s.it.waits_idle ? "idle"
      : s.it.waits_skipped ? "skip" : "none";
    char adaptive[192];
    char holders[PAGE_CLEANER_HOLDERS][128];
    for (size_t i= 0; i < PAGE_CLEANER_HOLDERS; i++)
      snprintf(holders[i], sizeof *holders,
               "{calls=%zu contended=%zu wait_us=%llu hold_us=%llu}",
               holder_calls[i] - s.holder_calls[i],
               holder_contended[i] - s.holder_contended[i],
               (holder_wait_ns[i] - s.holder_wait_ns[i]) / us,
               (holder_hold_ns[i] - s.holder_hold_ns[i]) / us);
    const lsn_t async_target= buf_flush_async_lsn.load();
    const lsn_t sync_target= buf_flush_sync_lsn;
    if (s.it.adaptive || s.it.adaptive_deferred)
      snprintf(adaptive, sizeof adaptive,
               " adaptive{req=%zu pct_lsn=%zu pct_total=%zu avg_rate=%zu"
               " by_age=%zu lsn_rate=" LSN_PF " ratio_fixed=%zu"
               " avg_updates=%zu ended=%zu deferred=%zu}",
               s.it.adaptive_requested, s.pct_for_lsn, s.pct_total,
               s.avg_page_rate, s.pages_for_lsn, lsn_avg_rate,
               s.it.adaptive_ratio_fixed, s.it.adaptive_avg_updates,
               s.it.adaptive_ended, s.it.adaptive_deferred);
    else
      adaptive[0]= '\0';

    /* vprint_msg_to_log() formats into 1024 bytes, so the iteration is
    written as 6 lines with the same n. Each field is key=value, and
    key{...} groups fields. */
    const ulonglong t= (s.start - s.origin) / 1000000;
    /* The age that af_needed_for_redo() compares with
    innodb_adaptive_flushing_lwm, in percent of log_sys.log_capacity */
    const lsn_t capacity= log_sys.log_capacity;
    const double af_age= capacity && s.it.oldest_lsn &&
      s.it.oldest_lsn < s.it.oldest_lsn_at
      ? 100.0 * double(s.it.oldest_lsn_at - s.it.oldest_lsn) /
      double(capacity) : 0.0;
    const ulonglong report_start= my_interval_timer();
    sql_print_information(
      "InnoDB: page cleaner: n=%zu t=%llu us=%llu path=%s wait=%s wait_us=%llu"
      " flush_list{scanned=%zu clean=%zu latched=%zu written=%zu}"
      " lru{flushed=%zu evicted=%zu batches=%zu end_waiting=%zu"
      " end_waiters=%zu end_short=%zu end_free_min=%zu}%s"
      " io_us{aio=%llu fsync=%llu ckpt=%llu} ckpt=%zu ckpt_redo=" LSN_PF
      " pages{read=%zu written=%zu} undo_truncations=%lu activity=%zu"
      " trx_ids=%llu redo=" LSN_PF
      " log{writes=%zu written=" LSN_PF " flushed=" LSN_PF "}"
      " lsn=" LSN_PF " ckpt_lsn=" LSN_PF
      " age_async_pct=%.1f age_max_pct=%.1f"
      " target{async_lsn=" LSN_PF " async_pct=%.1f sync_lsn=" LSN_PF
      " sync_pct=%.1f}"
      " dirty=%zu dirty_pct=%.2f free=%zu LRU=%zu report_us=%llu",
      s.n, t, (now - s.start) / us, path, wait, s.it.wait_ns / us,
      s.it.flush_list_scanned, s.it.flush_list_clean,
      s.it.flush_list_latched, s.it.flush_list_written,
      s.it.lru_flushed, s.it.lru_evicted, s.it.lru_batches,
      s.it.lru_end_waiting, s.it.lru_end_waiters, s.it.lru_end_short,
      s.it.lru_end_free_min, adaptive,
      s.it.aio_wait_ns / us, s.it.furious_fsync_ns / us,
      s.it.checkpoint_ns / us, s.it.checkpoints, s.it.checkpoint_redo,
      n_read - s.n_pages_read, n_written - s.n_pages_written,
      undo_truncations - s.undo_truncations,
      activity_count - s.activity_count,
      ulonglong(max_trx_id - s.max_trx_id),
      lsn - s.lsn, log_writes - s.log_writes, write_lsn - s.write_lsn,
      flushed_lsn - s.flushed_lsn, lsn, checkpoint,
      async_age ? 100.0 * double(age) / double(async_age) : 0.0,
      max_age ? 100.0 * double(age) / double(max_age) : 0.0,
      async_target, page_cleaner_target(async_target, lsn, async_age),
      sync_target, page_cleaner_target(sync_target, lsn, async_age),
      n_dirty,
      n_LRU + n_free
      ? 100.0 * double(n_dirty) / double(n_LRU + n_free) : 0.0,
      n_free, n_LRU, s.report_ns / us);
    sql_print_information(
      "InnoDB: page cleaner cpu: n=%zu t=%llu"
      " rusage{utime_us=%llu stime_us=%llu nvcsw=%llu nivcsw=%llu}"
      " thread_rusage{utime_us=%llu stime_us=%llu nvcsw=%llu nivcsw=%llu}"
      " master{active_loops=%zu idle_loops=%zu}"
      " async{budget=%zu x=%.3f written=%zu ended=%zu deferred=%zu}",
      s.n, t,
      utime_us - s.utime_us, stime_us - s.stime_us,
      nvcsw - s.nvcsw, nivcsw - s.nivcsw,
      thread_utime_us - s.thread_utime_us,
      thread_stime_us - s.thread_stime_us,
      thread_nvcsw - s.thread_nvcsw, thread_nivcsw - s.thread_nivcsw,
      master_active_loops - s.master_active_loops,
      master_idle_loops - s.master_idle_loops,
      s.async_budget, s.async_x, s.it.async_written, s.it.async_ended,
      s.it.async_deferred);
    sql_print_information(
      "InnoDB: page cleaner locks: n=%zu t=%llu"
      " flush_list_mutex{locks=%zu wait_us=%llu max_wait_us=%llu"
      " entry_wait_us=%llu hold_us=%llu max_hold_us=%llu contended=%zu"
      " contended_hist{lt2us=%zu lt20us=%zu lt200us=%zu ge200us=%zu}"
      " mtr_locks=%u mtr_contended=%u"
      " mtr_contended_hist{lt2us=%zu lt20us=%zu lt200us=%zu ge200us=%zu}"
      " mtr_wait_us=%llu mtr_max_wait_us=%llu mtr_hold_samples=%zu"
      " mtr_hold_us=%llu mtr_max_hold_us=%llu}"
      " holders{ahead%s lru%s sync%s other%s}",
      s.n, t,
      s.it.flush_list_locks, s.it.flush_list_wait_ns / us,
      s.it.flush_list_max_wait_ns / us, s.it.flush_list_entry_wait_ns / us,
      s.it.flush_list_hold_ns / us, s.it.flush_list_max_hold_ns / us,
      s.it.flush_list_contended, s.it.flush_list_contended_hist[0],
      s.it.flush_list_contended_hist[1], s.it.flush_list_contended_hist[2],
      s.it.flush_list_contended_hist[3],
      uint32_t(flush_list_commits - s.flush_list_commits),
      uint32_t(flush_list_commits_contended -
               s.flush_list_commits_contended),
      mtr_contended_hist[0] - s.mtr_contended_hist[0],
      mtr_contended_hist[1] - s.mtr_contended_hist[1],
      mtr_contended_hist[2] - s.mtr_contended_hist[2],
      mtr_contended_hist[3] - s.mtr_contended_hist[3],
      (mtr_wait_ns - s.mtr_wait_ns) / us, mtr_max_wait_ns / us,
      mtr_hold_samples - s.mtr_hold_samples,
      (mtr_hold_ns - s.mtr_hold_ns) / us, mtr_max_hold_ns / us,
      holders[PAGE_CLEANER_HOLDER_AHEAD], holders[PAGE_CLEANER_HOLDER_LRU],
      holders[PAGE_CLEANER_HOLDER_SYNC], holders[PAGE_CLEANER_HOLDER_OTHER]);
    sql_print_information(
      "InnoDB: page cleaner log: n=%zu t=%llu"
      " log_latch{locks=%zu wait_us=%llu max_wait_us=%llu hold_us=%llu"
      " max_hold_us=%llu"
      " mtr_contended_hist{lt2us=%zu lt20us=%zu lt200us=%zu ge200us=%zu}"
      " mtr_wait_us=%llu mtr_max_wait_us=%llu mtr_upgrades=%zu"
      " mtr_upgrade_wait_us=%llu mtr_upgrade_max_wait_us=%llu"
      " mtr_upgrade_hold_us=%llu mtr_upgrade_max_hold_us=%llu}"
      " log_full{first{calls=%zu us=%llu} ex_wait_us=%llu hold_us=%llu"
      " max_hold_us=%llu late{calls=%zu us=%llu} ex{calls=%zu us=%llu}}"
      " log_source{other{writes=%zu syncs=%zu} wal{writes=%zu syncs=%zu}"
      " master{writes=%zu syncs=%zu} ckpt{writes=%zu syncs=%zu}}",
      s.n, t,
      s.it.log_latch_locks, s.it.log_latch_wait_ns / us,
      s.it.log_latch_max_wait_ns / us, s.it.log_latch_hold_ns / us,
      s.it.log_latch_max_hold_ns / us,
      mtr_log_hist[0] - s.mtr_log_hist[0],
      mtr_log_hist[1] - s.mtr_log_hist[1],
      mtr_log_hist[2] - s.mtr_log_hist[2],
      mtr_log_hist[3] - s.mtr_log_hist[3],
      (mtr_log_wait_ns - s.mtr_log_wait_ns) / us, mtr_log_max_wait_ns / us,
      mtr_log_upgrades - s.mtr_log_upgrades,
      (mtr_log_upgrade_wait_ns - s.mtr_log_upgrade_wait_ns) / us,
      mtr_log_upgrade_max_wait_ns / us,
      (mtr_log_upgrade_hold_ns - s.mtr_log_upgrade_hold_ns) / us,
      mtr_log_upgrade_max_hold_ns / us,
      log_full_calls[PAGE_CLEANER_LOG_FULL_FIRST] -
      s.log_full_calls[PAGE_CLEANER_LOG_FULL_FIRST],
      (log_full_ns[PAGE_CLEANER_LOG_FULL_FIRST] -
       s.log_full_ns[PAGE_CLEANER_LOG_FULL_FIRST]) / us,
      (log_full_ex_wait_ns - s.log_full_ex_wait_ns) / us,
      (log_full_hold_ns - s.log_full_hold_ns) / us,
      log_full_max_hold_ns / us,
      log_full_calls[PAGE_CLEANER_LOG_FULL_LATE] -
      s.log_full_calls[PAGE_CLEANER_LOG_FULL_LATE],
      (log_full_ns[PAGE_CLEANER_LOG_FULL_LATE] -
       s.log_full_ns[PAGE_CLEANER_LOG_FULL_LATE]) / us,
      log_full_calls[PAGE_CLEANER_LOG_FULL_EX] -
      s.log_full_calls[PAGE_CLEANER_LOG_FULL_EX],
      (log_full_ns[PAGE_CLEANER_LOG_FULL_EX] -
       s.log_full_ns[PAGE_CLEANER_LOG_FULL_EX]) / us,
      log_writes_by[PAGE_CLEANER_LOG_OTHER] -
      s.log_writes_by[PAGE_CLEANER_LOG_OTHER],
      log_syncs_by[PAGE_CLEANER_LOG_OTHER] -
      s.log_syncs_by[PAGE_CLEANER_LOG_OTHER],
      log_writes_by[PAGE_CLEANER_LOG_WAL] -
      s.log_writes_by[PAGE_CLEANER_LOG_WAL],
      log_syncs_by[PAGE_CLEANER_LOG_WAL] -
      s.log_syncs_by[PAGE_CLEANER_LOG_WAL],
      log_writes_by[PAGE_CLEANER_LOG_MASTER] -
      s.log_writes_by[PAGE_CLEANER_LOG_MASTER],
      log_syncs_by[PAGE_CLEANER_LOG_MASTER] -
      s.log_syncs_by[PAGE_CLEANER_LOG_MASTER],
      log_writes_by[PAGE_CLEANER_LOG_CKPT] -
      s.log_writes_by[PAGE_CLEANER_LOG_CKPT],
      log_syncs_by[PAGE_CLEANER_LOG_CKPT] -
      s.log_syncs_by[PAGE_CLEANER_LOG_CKPT]);
    sql_print_information(
      "InnoDB: page cleaner waits: n=%zu t=%llu"
      " requests{furious=%zu lru_wake=%zu"
      " flush_wait{raised=%zu waited=%zu immediate=%zu sleeps=%zu"
      " polls=%zu latch_wait_us=%llu mutex_wait_us=%llu hold_us=%llu"
      " sleepers_max=%zu}}"
      " margin{calls=%zu threads_max=%zu stall_us=%llu spins=%zu"
      " wait_rounds=%zu latch_wait_us=%llu latch_hold_us=%llu"
      " mutex_wait_us=%llu mutex_contended=%zu mutex_hold_us=%llu}"
      " free{slow=%zu slow_us=%llu waits=%zu wait_us=%llu max_wait_us=%llu"
      " sleeps=%zu broadcasts=%zu space_broadcasts=%zu lru_broadcasts=%zu"
      " self_wakes=%zu self_woken=%zu timeouts=%zu waiters_max=%zu}"
      " pool_mutex{locks=%zu contended=%zu wait_us=%llu max_wait_us=%llu}"
      " dblwr{batches=%zu pages=%zu batch_us=%llu fsync_us=%llu waits=%zu"
      " wait_us=%llu} wal{calls=%zu us=%llu max_us=%llu}",
      s.n, t,
      furious_requests - s.furious_requests, LRU_wakeups - s.LRU_wakeups,
      flush_waits_raised - s.flush_waits_raised,
      flush_waits_waited - s.flush_waits_waited,
      flush_waits_immediate - s.flush_waits_immediate,
      flush_wait_sleeps - s.flush_wait_sleeps,
      flush_wait_polls - s.flush_wait_polls,
      (flush_wait_latch_wait_ns - s.flush_wait_latch_wait_ns) / us,
      (flush_wait_mutex_wait_ns - s.flush_wait_mutex_wait_ns) / us,
      (flush_wait_hold_ns - s.flush_wait_hold_ns) / us,
      s.it.flush_sleepers_max,
      margin_calls - s.margin_calls, margin_threads_max,
      (margin_stall_ns - s.margin_stall_ns) / us,
      margin_spins - s.margin_spins,
      margin_wait_rounds - s.margin_wait_rounds,
      (margin_latch_wait_ns - s.margin_latch_wait_ns) / us,
      (margin_latch_hold_ns - s.margin_latch_hold_ns) / us,
      (margin_mutex_wait_ns - s.margin_mutex_wait_ns) / us,
      margin_mutex_contended - s.margin_mutex_contended,
      (margin_mutex_hold_ns - s.margin_mutex_hold_ns) / us,
      free_slow - s.free_slow, (free_slow_ns - s.free_slow_ns) / us,
      free_waits - s.free_waits, (free_wait_ns - s.free_wait_ns) / us,
      free_max_wait_ns / us, free_sleeps - s.free_sleeps,
      free_broadcasts - s.free_broadcasts,
      free_space_broadcasts - s.free_space_broadcasts,
      free_lru_broadcasts - s.free_lru_broadcasts,
      free_self_wakes - s.free_self_wakes,
      free_self_woken - s.free_self_woken, free_timeouts - s.free_timeouts,
      free_waiters_max, s.it.pool_locks, s.it.pool_contended,
      s.it.pool_wait_ns / us, s.it.pool_max_wait_ns / us,
      dblwr_batches - s.dblwr_batches, dblwr_pages - s.dblwr_pages,
      (dblwr_batch_ns - s.dblwr_batch_ns) / us,
      (dblwr_fsync_ns - s.dblwr_fsync_ns) / us,
      dblwr_waits - s.dblwr_waits, (dblwr_wait_ns - s.dblwr_wait_ns) / us,
      wal_calls - s.wal_calls, (wal_ns - s.wal_ns) / us, wal_max_ns / us);
    sql_print_information(
      "InnoDB: page cleaner adaptive: n=%zu t=%llu"
      " wakes{lru=%zu dirty_lwm=%zu activity=%zu max_dirty=%zu ahead=%zu"
      " ignored=%zu} idle{empty=%zu redo=%zu}"
      " af{checks=%zu needed=%zu oldest_lsn=" LSN_PF " age_pct=%.2f}"
      " recommendation{calls=%zu scans=%zu scanned=%zu scan_dirty=%zu"
      " scan_lsn=" LSN_PF " contended=%zu"
      " wait_ns=%llu hold_ns=%llu max_hold_ns=%llu moved=%zu"
      " moved_wait_ns=%llu warm=%zu warm_wait_ns=%llu migrated=%zu"
      " migrated_wait_ns=%llu woken_ns=%llu}",
      s.n, t,
      wakes[PAGE_CLEANER_WAKE_LRU] - s.wakes[PAGE_CLEANER_WAKE_LRU],
      wakes[PAGE_CLEANER_WAKE_DIRTY_LWM] -
      s.wakes[PAGE_CLEANER_WAKE_DIRTY_LWM],
      wakes[PAGE_CLEANER_WAKE_ACTIVITY] - s.wakes[PAGE_CLEANER_WAKE_ACTIVITY],
      wakes[PAGE_CLEANER_WAKE_MAX_DIRTY] -
      s.wakes[PAGE_CLEANER_WAKE_MAX_DIRTY],
      wakes[PAGE_CLEANER_WAKE_AHEAD] - s.wakes[PAGE_CLEANER_WAKE_AHEAD],
      wakes[PAGE_CLEANER_WAKE_IGNORED] - s.wakes[PAGE_CLEANER_WAKE_IGNORED],
      s.it.idle_empty, s.it.idle_redo, s.it.af_checks, s.it.af_needed,
      s.it.oldest_lsn, af_age,
      s.it.recommendation_calls, s.it.recommendation_scans,
      s.it.recommendation_scanned, s.it.recommendation_scan_dirty,
      s.it.recommendation_scan_lsn, s.it.recommendation_contended,
      s.it.recommendation_wait_ns, s.it.recommendation_hold_ns,
      s.it.recommendation_max_hold_ns, s.it.recommendation_moved,
      s.it.recommendation_moved_wait_ns, s.it.recommendation_warm,
      s.it.recommendation_warm_wait_ns, s.it.recommendation_migrated,
      s.it.recommendation_migrated_wait_ns, s.it.recommendation_woken_ns);
    s.report_ns= my_interval_timer() - report_start;
  }

  s.it= {};
  s.start= now;
  s.n++;
  s.lsn= lsn;
  s.n_pages_read= n_read;
  s.n_pages_written= n_written;
  s.undo_truncations= undo_truncations;
  s.utime_us= utime_us;
  s.stime_us= stime_us;
  s.nvcsw= nvcsw;
  s.nivcsw= nivcsw;
  s.thread_utime_us= thread_utime_us;
  s.thread_stime_us= thread_stime_us;
  s.thread_nvcsw= thread_nvcsw;
  s.thread_nivcsw= thread_nivcsw;
  s.activity_count= activity_count;
  s.max_trx_id= max_trx_id;
  s.master_active_loops= master_active_loops;
  s.master_idle_loops= master_idle_loops;
  s.free_slow= free_slow;
  s.free_slow_ns= free_slow_ns;
  s.free_waits= free_waits;
  s.free_wait_ns= free_wait_ns;
  s.free_sleeps= free_sleeps;
  s.free_broadcasts= free_broadcasts;
  s.free_space_broadcasts= free_space_broadcasts;
  s.free_lru_broadcasts= free_lru_broadcasts;
  s.free_self_wakes= free_self_wakes;
  s.free_self_woken= free_self_woken;
  s.free_timeouts= free_timeouts;
  s.dblwr_batches= dblwr_batches;
  s.dblwr_pages= dblwr_pages;
  s.dblwr_batch_ns= dblwr_batch_ns;
  s.dblwr_fsync_ns= dblwr_fsync_ns;
  s.dblwr_waits= dblwr_waits;
  s.dblwr_wait_ns= dblwr_wait_ns;
  s.wal_calls= wal_calls;
  s.wal_ns= wal_ns;
  s.furious_requests= furious_requests;
  s.LRU_wakeups= LRU_wakeups;
  memcpy(s.wakes, wakes, sizeof wakes);
  s.flush_waits_raised= flush_waits_raised;
  s.flush_waits_waited= flush_waits_waited;
  s.flush_waits_immediate= flush_waits_immediate;
  s.log_writes= log_writes;
  s.write_lsn= write_lsn;
  s.flushed_lsn= flushed_lsn;
  s.margin_spins= margin_spins;
  s.margin_latch_hold_ns= margin_latch_hold_ns;
  s.margin_mutex_hold_ns= margin_mutex_hold_ns;
  s.flush_list_commits= flush_list_commits;
  s.flush_list_commits_contended= flush_list_commits_contended;
  s.mtr_wait_ns= mtr_wait_ns;
  for (size_t i= 0; i < 4; i++)
    s.mtr_contended_hist[i]= mtr_contended_hist[i];
  s.mtr_hold_samples= mtr_hold_samples;
  s.mtr_hold_ns= mtr_hold_ns;
  s.flush_wait_sleeps= flush_wait_sleeps;
  s.flush_wait_polls= flush_wait_polls;
  s.margin_calls= margin_calls;
  s.margin_stall_ns= margin_stall_ns;
  s.margin_wait_rounds= margin_wait_rounds;
  s.margin_latch_wait_ns= margin_latch_wait_ns;
  s.margin_mutex_wait_ns= margin_mutex_wait_ns;
  s.margin_mutex_contended= margin_mutex_contended;
  s.flush_wait_latch_wait_ns= flush_wait_latch_wait_ns;
  s.flush_wait_mutex_wait_ns= flush_wait_mutex_wait_ns;
  s.flush_wait_hold_ns= flush_wait_hold_ns;
  for (size_t i= 0; i < 4; i++)
    s.mtr_log_hist[i]= mtr_log_hist[i];
  s.mtr_log_wait_ns= mtr_log_wait_ns;
  s.mtr_log_upgrades= mtr_log_upgrades;
  s.mtr_log_upgrade_wait_ns= mtr_log_upgrade_wait_ns;
  s.mtr_log_upgrade_hold_ns= mtr_log_upgrade_hold_ns;
  s.log_full_hold_ns= log_full_hold_ns;
  for (size_t i= 0; i < PAGE_CLEANER_LOG_FULL_ROLES; i++)
  {
    s.log_full_calls[i]= log_full_calls[i];
    s.log_full_ns[i]= log_full_ns[i];
  }
  s.log_full_ex_wait_ns= log_full_ex_wait_ns;
  for (size_t i= 0; i < PAGE_CLEANER_LOG_SOURCES; i++)
  {
    s.log_writes_by[i]= log_writes_by[i];
    s.log_syncs_by[i]= log_syncs_by[i];
  }
  for (size_t i= 0; i < PAGE_CLEANER_HOLDERS; i++)
  {
    s.holder_calls[i]= holder_calls[i];
    s.holder_contended[i]= holder_contended[i];
    s.holder_wait_ns[i]= holder_wait_ns[i];
    s.holder_hold_ns[i]= holder_hold_ns[i];
  }
}

/** Flushing budget of buf_flush_page_cleaner(): pages per second for
the adaptive passes, or for the passes towards buf_flush_async_lsn */
struct page_cleaner_budget
{
  /** start of the current second, from my_interval_timer() */
  ulonglong start;
  /** pages that the passes may still write in this second */
  ulint pages;
  /** whether pages is the async budget */
  bool async;

  /** @return whether a new budget must be determined
  @param now    my_interval_timer()
  @param is_async whether the async budget is needed */
  bool expired(ulonglong now, bool is_async) const noexcept
  { return now - start >= 1000000000 || async != is_async; }
};

/** Determine the budget of the passes towards buf_flush_async_lsn.
At the async limit (log_sys.max_modified_age_async) the budget is
innodb_io_capacity_max pages per second. Towards log_sys.max_checkpoint_age
it grows as 1/(1-x)^2, where x is the position of the checkpoint age
between the two limits, so that the async flushing becomes unlimited
before buf_flush_ahead() requests furious flushing, without a switch.
With innodb_flush_sync=OFF the budget stays at innodb_io_capacity_max.
@return pages per second */
static ulint page_cleaner_async_pages() noexcept
{
  double x= 0.0;
  if (srv_flush_sync)
  {
    const lsn_t lsn= log_sys.get_lsn_approx();
    const lsn_t checkpoint= log_sys.last_checkpoint_lsn;
    const lsn_t async_age= log_sys.max_modified_age_async;
    const lsn_t max_age= log_sys.max_checkpoint_age;
    if (max_age > async_age && lsn > checkpoint + async_age)
      /* At most 0.99: 10000 times innodb_io_capacity_max is more than
      the page cleaner can write, and the budget stays finite. */
      x= std::min(double(lsn - checkpoint - async_age) /
                  double(max_age - async_age), 0.99);
  }
  page_cleaner_stat.async_x= x;
  const ulint pages=
    ulint(double(srv_max_io_capacity) / ((1.0 - x) * (1.0 - x)));
  page_cleaner_stat.async_budget= pages;
  return pages;
}

/** Determine the size of an adaptive flushing pass.
page_cleaner_flush_pages_recommendation() returns pages per second, but
wake-ups for LRU eviction can end the 1-second wait of
buf_flush_page_cleaner() early. Invoke it at most once per second, and
let the passes of that second share its result.
@param budget        adaptive flushing budget
@param last_pages    pages written since the previous recommendation;
                     reset when a new second starts
@param oldest_lsn    buf_pool.get_oldest_modification(0)
@param pct_lwm       innodb_max_dirty_pages_pct_lwm, or 0 to ignore it
@param dirty_blocks  UT_LIST_GET_LEN(buf_pool.flush_list)
@param dirty_pct     100*flush_list.count / (LRU.count + free.count)
@return the pages that remain for this second */
static ulint page_cleaner_adaptive_pages(page_cleaner_budget &budget,
                                         ulint &last_pages,
                                         lsn_t oldest_lsn, double pct_lwm,
                                         ulint dirty_blocks,
                                         double dirty_pct) noexcept
{
  const ulonglong now= my_interval_timer();
  if (budget.expired(now, false))
  {
    budget.start= now;
    budget.async= false;
    budget.pages= page_cleaner_flush_pages_recommendation(last_pages,
                                                          oldest_lsn,
                                                          pct_lwm,
                                                          dirty_blocks,
                                                          dirty_pct);
    last_pages= 0;
  }
  else if (!budget.pages)
    page_cleaner_stat.it.adaptive_deferred++;
  return budget.pages;
}

/** Write a slice of the buf_pool.flush_list towards an async target,
within the async budget of the current second. The slice ends early on
need_LRU_eviction(), so that the LRU eviction keeps its priority.
The caller must hold buf_pool.n_flush_inc() and no buf_pool.mutex, and
must invoke buf_dblwr.flush_buffered_writes() afterwards.
@param budget  flushing budget
@param lsn     buf_flush_async_lsn, or buf_flush_sync_lsn with
               innodb_flush_sync=OFF */
static ATTRIBUTE_NOINLINE
void page_cleaner_async_flush(page_cleaner_budget &budget, lsn_t lsn)
  noexcept
{
  const ulonglong now= my_interval_timer();
  if (budget.expired(now, true))
  {
    budget.start= now;
    budget.async= true;
    budget.pages= page_cleaner_async_pages();
  }
  if (!budget.pages)
  {
    page_cleaner_stat.it.async_deferred++;
    return;
  }
  page_cleaner_pool_lock();
  const ulint n=
    buf_flush_list_holding_mutex(std::min<ulint>(budget.pages,
                                                 srv_max_io_capacity),
                                 lsn, true);
  mysql_mutex_unlock(&buf_pool.mutex);
  /* If nothing was written (another thread is running a flush_list
  batch, or all pages are latched), give up the rest of the second, so
  that buf_flush_page_cleaner() waits instead of retrying at once. */
  budget.pages= n ? budget.pages - std::min(n, budget.pages) : 0;
  MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_BACKGROUND_TOTAL_PAGE,
                               MONITOR_FLUSH_BACKGROUND_COUNT,
                               MONITOR_FLUSH_BACKGROUND_PAGES, n);
  page_cleaner_stat.it.async++;
  page_cleaner_stat.it.async_written+= n;
}

#if defined __aarch64__&&defined __GNUC__&&__GNUC__==4&&!defined __clang__
/* Avoid GCC 4.8.5 internal compiler error "could not split insn". */
__attribute__((optimize(0)))
#endif
/** page_cleaner thread tasked with flushing dirty pages from the buffer
pools. As of now we'll have only one coordinator. */
static void buf_flush_page_cleaner() noexcept
{
  my_thread_init();
#ifdef UNIV_PFS_THREAD
  pfs_register_thread(page_cleaner_thread_key);
#endif /* UNIV_PFS_THREAD */
  my_thread_set_name("page_cleaner");
  ut_ad(!srv_read_only_mode);
  ut_ad(buf_page_cleaner_is_active);

  ulint last_pages= 0;
  page_cleaner_budget budget{0, 0, false};
  timespec abstime;
  set_timespec(abstime, 1);

  lsn_t lsn_limit;
  ulint last_activity_count= srv_get_activity_count();

  for (;;)
  {
    buf_flush_page_cleaner_report();
    DBUG_EXECUTE_IF("ib_page_cleaner_sleep",
    {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      /* Cover the logging code in debug mode. */
      buf_pool.print_flush_info();
      buf_dblwr.lock();
      buf_dblwr.print_info();
      buf_dblwr.unlock();
    });
    lsn_limit= buf_flush_sync_lsn;

    if (UNIV_UNLIKELY(lsn_limit != 0) && UNIV_LIKELY(srv_flush_sync))
    {
    furious_flush:
      buf_flush_sync_for_checkpoint(lsn_limit);
      last_pages= 0;
      set_timespec(abstime, 1);
      continue;
    }

    mysql_mutex_lock(&buf_pool.flush_list_mutex);
    if (!buf_pool.need_LRU_eviction())
    {
      if (UNIV_UNLIKELY(srv_shutdown_state >= SRV_SHUTDOWN_LAST_PHASE))
        break;

      const ulonglong wait_start= my_interval_timer();
      /* lsn_limit!=0 here only with innodb_flush_sync=OFF */
      const lsn_t async_lsn= std::max<lsn_t>(lsn_limit, buf_flush_async_lsn);
      const lsn_t oldest= async_lsn
        ? buf_pool.get_oldest_modification(0) : 0;
      const bool async= oldest && oldest < async_lsn;
      if (UNIV_UNLIKELY(async) &&
          (budget.pages || budget.expired(wait_start, true)))
        /* The async budget of this second has pages left. Nothing
        signals a page cleaner that is not idle for an async target. */
        page_cleaner_stat.it.waits_skipped++;
      else if (buf_pool.page_cleaner_idle() &&
               (!UT_LIST_GET_LEN(buf_pool.flush_list) ||
                srv_max_dirty_pages_pct_lwm == 0.0))
      {
        buf_pool.LRU_warned_clear();
        /* We are idle; wait for buf_pool.page_cleaner_wakeup() */
        my_cond_wait(&buf_pool.do_flush_list,
                     &buf_pool.flush_list_mutex.m_mutex);
        page_cleaner_stat.it.waits_idle++;
      }
      else
      {
        if (UNIV_UNLIKELY(async))
          /* Wait until the async budget is renewed, or for a signal. */
          set_timespec_nsec(abstime,
                            budget.start + 1000000000 - wait_start);
        if (my_cond_timedwait(&buf_pool.do_flush_list,
                              &buf_pool.flush_list_mutex.m_mutex,
                              &abstime))
          page_cleaner_stat.it.waits_timeout++;
        else
          page_cleaner_stat.it.waits_signalled++;
      }
      page_cleaner_stat.it.wait_ns+= my_interval_timer() - wait_start;
    }
    else
      page_cleaner_stat.it.waits_skipped++;
    page_cleaner_stat.woken_cpu= page_cleaner_cpu();
    page_cleaner_stat.woken= my_interval_timer();
    set_timespec(abstime, 1);

    lsn_limit= buf_flush_sync_lsn;
    lsn_t oldest_lsn= buf_pool.get_oldest_modification(0);
    page_cleaner_stat.it.oldest_lsn= oldest_lsn;
    page_cleaner_stat.it.oldest_lsn_at= log_sys.get_lsn_approx();

    if (!oldest_lsn)
    {
    fully_unemployed:
      page_cleaner_stat.it.idle_empty++;
      if (srv_shutdown_state < SRV_SHUTDOWN_CLEANUP)
        buf_flush_sync_lsn= 0;
    set_idle:
      buf_pool.page_cleaner_set_idle(true);
    set_almost_idle:
      pthread_cond_broadcast(&buf_pool.done_flush_LRU);
      pthread_cond_broadcast(&buf_pool.done_flush_list);
      mysql_mutex_unlock(&buf_pool.flush_list_mutex);
      buf_dblwr.flush_buffered_writes();

      do
      {
        if (recv_recovery_is_on())
          continue;
#ifdef WITH_WSREP
        extern Atomic_relaxed<bool> wsrep_sst_disable_writes;
        if (UNIV_UNLIKELY(wsrep_sst_disable_writes))
          continue; /* See sst_disable_innodb_writes() */
#endif
        IF_DBUG(if (log_sys.last_checkpoint_lsn &&
                    srv_shutdown_state < SRV_SHUTDOWN_CLEANUP &&
                    (_db_keyword_(nullptr, "ib_log_checkpoint_avoid", 1) ||
                     _db_keyword_(nullptr, "ib_log_checkpoint_avoid_hard", 1)))
                  continue,);
        if (log_sys.check_for_checkpoint() ||
            (!srv_startup_is_before_trx_rollback_phase &&
             srv_operation <= SRV_OPERATION_EXPORT_RESTORED))
        {
          const ulonglong start= my_interval_timer();
          log_checkpoint();
          page_cleaner_stat.it.checkpoints++;
          page_cleaner_stat.it.checkpoint_ns+= my_interval_timer() - start;
        }
      }
      while (false);

      if (UNIV_UNLIKELY(srv_shutdown_state >= SRV_SHUTDOWN_LAST_PHASE))
      {
        mysql_mutex_lock(&buf_pool.flush_list_mutex);
        break;
      }

      if (!buf_pool.need_LRU_eviction())
        continue;
      mysql_mutex_lock(&buf_pool.flush_list_mutex);
      oldest_lsn= buf_pool.get_oldest_modification(0);
    }

    lsn_t soft_lsn_limit= buf_flush_async_lsn;

    if (UNIV_UNLIKELY(lsn_limit != 0))
    {
      if (srv_flush_sync)
        goto do_furious_flush;
      if (oldest_lsn >= lsn_limit)
      {
        if (srv_shutdown_state < SRV_SHUTDOWN_CLEANUP)
          buf_flush_sync_lsn= 0;
        pthread_cond_broadcast(&buf_pool.done_flush_list);
      }
      else if (lsn_limit > soft_lsn_limit)
        soft_lsn_limit= lsn_limit;
    }

    double pct_lwm= 0.0;
    ulint n_flushed= 0, n;

    if (UNIV_UNLIKELY(soft_lsn_limit != 0) && oldest_lsn >= soft_lsn_limit)
    {
      buf_flush_async_lsn.try_clear(soft_lsn_limit);
      soft_lsn_limit= 0;
    }

    if (buf_pool.need_LRU_eviction())
    {
      /* The LRU eviction has priority over the async flushing, as the
      checkpoint has in furious flushing: threads in
      buf_LRU_get_free_block() cannot proceed without a free block.
      The async slice follows in the same iteration. */
      page_cleaner_stat.it.lru_urgent++;
      buf_pool.page_cleaner_set_idle(false);
      buf_pool.n_flush_inc();
      mysql_mutex_unlock(&buf_pool.flush_list_mutex);
      /* We must urgently perform some LRU eviction. Page writes are
      only triggered by this thread, whether it is for checkpoint or
      LRU eviction. First, wait for any pending writes to complete. */
      {
        const ulonglong start= my_interval_timer();
        os_aio_wait_until_no_pending_writes(false);
        page_cleaner_stat.it.aio_wait_ns+= my_interval_timer() - start;
      }
      n= srv_max_io_capacity;
      page_cleaner_pool_lock();
    LRU_flush:
      n= buf_flush_LRU(n);
      mysql_mutex_unlock(&buf_pool.mutex);
      last_pages+= n;
      if (UNIV_UNLIKELY(soft_lsn_limit != 0))
        page_cleaner_async_flush(budget, soft_lsn_limit);
    check_oldest_and_set_idle:
      mysql_mutex_lock(&buf_pool.flush_list_mutex);
      buf_pool.n_flush_dec();
      oldest_lsn= buf_pool.get_oldest_modification(0);
      if (!oldest_lsn)
        goto fully_unemployed;
      buf_flush_async_lsn.try_clear_if_at_most(oldest_lsn);
      buf_pool.page_cleaner_set_idle(false);
      goto set_almost_idle;
    }
    else if (!soft_lsn_limit &&
             UNIV_UNLIKELY(srv_shutdown_state >= SRV_SHUTDOWN_LAST_PHASE))
      break;

    const ulint dirty_blocks= UT_LIST_GET_LEN(buf_pool.flush_list);
    /* We perform dirty reads of the LRU+free list lengths here.
    Division by zero is not possible, because buf_pool.flush_list is
    guaranteed to be nonempty, and it is a subset of buf_pool.LRU. */
    const double dirty_pct= double(dirty_blocks) * 100.0 /
      double(UT_LIST_GET_LEN(buf_pool.LRU) + UT_LIST_GET_LEN(buf_pool.free));
    pct_lwm= srv_max_dirty_pages_pct_lwm;
    if (pct_lwm != 0.0)
    {
      const ulint activity_count= srv_get_activity_count();
      if (activity_count != last_activity_count)
      {
        last_activity_count= activity_count;
        goto maybe_unemployed;
      }
      else if (buf_pool.page_cleaner_idle() && !os_aio_pending_reads())
      {
        /* reaching here means 3 things:
           - last_activity_count == activity_count: suggesting server is idle
           (no trx_t::commit() activity)
           - page cleaner is idle (dirty_pct < srv_max_dirty_pages_pct_lwm)
           - there are no pending reads but there are dirty pages to flush */
        buf_pool.update_last_activity_count(activity_count);
        buf_pool.n_flush_inc();
        mysql_mutex_unlock(&buf_pool.flush_list_mutex);
        goto idle_flush;
      }
      else
      {
      maybe_unemployed:
        if (dirty_pct < pct_lwm)
        {
          pct_lwm= 0.0;
          goto possibly_unemployed;
        }
      }
    }
    else if (dirty_pct < srv_max_buf_pool_modified_pct)
    possibly_unemployed:
      /* Snapshot-based; no coordination with concurrent lock-free
      buf_flush_ahead() bumpers. A bumper that observed
      page_cleaner_idle()==false earlier in this iteration took its
      early return; flipping idle=true here leaves its target
      unacknowledged until another wake path fires. Same premise as the
      bumper's early return: under sustained redo-log pressure,
      subsequent buf_flush_ahead() calls observe
      page_cleaner_idle()==true and take the wake path. */
      if (!soft_lsn_limit && !af_needed_for_redo(oldest_lsn))
      {
        page_cleaner_stat.it.idle_redo++;
        goto set_idle;
      }

    buf_pool.page_cleaner_set_idle(false);
    buf_pool.n_flush_inc();
    page_cleaner_stat.released_commits= buf_pool.flush_list_commits;
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);

    if (UNIV_UNLIKELY(soft_lsn_limit != 0))
    {
      page_cleaner_async_flush(budget, soft_lsn_limit);
      goto check_oldest_and_set_idle;
    }

    if (!srv_adaptive_flushing)
    {
    idle_flush:
      /* An async target waits for the next iteration. */
      soft_lsn_limit= 0;
      page_cleaner_pool_lock();
      n_flushed= buf_flush_list_holding_mutex(srv_io_capacity);
      MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_BACKGROUND_TOTAL_PAGE,
                                   MONITOR_FLUSH_BACKGROUND_COUNT,
                                   MONITOR_FLUSH_BACKGROUND_PAGES,
                                   n_flushed);
      page_cleaner_stat.it.idle++;
    }
    else if ((n= page_cleaner_adaptive_pages(budget, last_pages, oldest_lsn,
                                             pct_lwm, dirty_blocks,
                                             dirty_pct)) != 0)
    {
      const ulint tm= ut_time_ms();
      page_cleaner_pool_lock();
      n_flushed= buf_flush_list_holding_mutex(n, LSN_MAX, true);
      budget.pages-= std::min(n_flushed, budget.pages);
      last_pages+= n_flushed;
      page_cleaner.flush_time+= ut_time_ms() - tm;
      MONITOR_INC_VALUE_CUMULATIVE(MONITOR_FLUSH_ADAPTIVE_TOTAL_PAGE,
                                   MONITOR_FLUSH_ADAPTIVE_COUNT,
                                   MONITOR_FLUSH_ADAPTIVE_PAGES,
                                   n_flushed);
      page_cleaner_stat.it.adaptive++;
      page_cleaner_stat.it.adaptive_requested+= n;
    }
    else if (buf_flush_async_lsn <= oldest_lsn &&
             !buf_pool.need_LRU_eviction())
      goto check_oldest_and_set_idle;
    else
    {
      /* Page writes are only triggered by this thread, whether it is
      for checkpoint or LRU eviction flushing. Wait for any pending
      writes of an earlier batch to complete before starting an LRU
      scan to improve the chances that some blocks are clean. */
      const ulonglong start= my_interval_timer();
      os_aio_wait_until_no_pending_writes(false);
      page_cleaner_stat.it.aio_wait_ns+= my_interval_timer() - start;
      page_cleaner_pool_lock();
    }

    n= srv_max_io_capacity;
    n= n >= n_flushed ? n - n_flushed : 0;
    /* It is critical to generate free pages to keep the system alive. Make
    sure we are not hindered by dirty pages in LRU tail. */
    n= std::max<ulint>(n, std::min<ulint>(srv_max_io_capacity,
                                          buf_pool.LRU_scan_depth));
    goto LRU_flush;
  }

  ut_ad(!buf_pool.n_flush());
  lsn_limit= buf_flush_sync_lsn;
  if (UNIV_UNLIKELY(lsn_limit != 0))
  {
  do_furious_flush:
    mysql_mutex_unlock(&buf_pool.flush_list_mutex);
    goto furious_flush;
  }
  ut_ad(log_sys.get_lsn_approx() == log_sys.last_checkpoint_lsn +
        SIZE_OF_FILE_CHECKPOINT + 8 * log_sys.is_encrypted() ||
        srv_fast_shutdown == 2 || srv_read_only_mode || !srv_was_started);
  buf_page_cleaner_is_active= false;
  pthread_cond_broadcast(&buf_pool.done_flush_list);
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);

  my_thread_end();

#ifdef UNIV_PFS_THREAD
  pfs_delete_thread();
#endif
}

ATTRIBUTE_COLD void buf_pool_t::LRU_warn() noexcept
{
  mysql_mutex_assert_owner(&mutex);
  try_LRU_scan= false;
  if (!LRU_warned)
  {
    LRU_warned= true;
    sql_print_warning("InnoDB: Could not free any blocks in the buffer pool!"
                      " Consider increasing innodb_buffer_pool_size.");
    print_flush_info();
  }
}

/** Initialize page_cleaner. */
ATTRIBUTE_COLD void buf_flush_page_cleaner_init() noexcept
{
  ut_ad(!buf_page_cleaner_is_active);
  ut_ad(srv_operation <= SRV_OPERATION_EXPORT_RESTORED ||
        srv_operation == SRV_OPERATION_RESTORE ||
        srv_operation == SRV_OPERATION_RESTORE_EXPORT);
  buf_flush_async_lsn.init();
  buf_flush_sync_lsn= 0;
  buf_page_cleaner_is_active= true;
  std::thread(buf_flush_page_cleaner).detach();
}

/** Make a checkpoint. */
ATTRIBUTE_COLD void log_make_checkpoint() noexcept
{
  buf_flush_sync_batch(0, true);
}

/** Wait for the persistent data to be written out.
NOTE: The calling thread is not allowed to hold any buffer page latches!
@param lsn        minimum checkpoint to wait for
@param checkpoint whether an empty checkpoint needs to be written */
ATTRIBUTE_COLD void buf_flush_sync_batch(lsn_t lsn, bool checkpoint) noexcept
{
  thd_wait_begin(nullptr, THD_WAIT_DISKIO);
  tpool::tpool_wait_begin();
  log_sys.latch.wr_lock();
  lsn= std::max(lsn, log_sys.get_lsn());
  const ulonglong locked=
    page_cleaner_holder_lock(PAGE_CLEANER_HOLDER_SYNC);
  const ulonglong released= buf_flush_wait(lsn, checkpoint);
  log_sys.latch.wr_unlock();
  page_cleaner_holder_unlock(PAGE_CLEANER_HOLDER_SYNC, locked, released);
  tpool::tpool_wait_end();
  thd_wait_end(nullptr);
}

ATTRIBUTE_COLD void buf_pool_t::print_flush_info() const noexcept
{
  /* We do dirty read of UT_LIST count variable. */
  size_t lru_size= UT_LIST_GET_LEN(LRU);
  size_t dirty_size= UT_LIST_GET_LEN(flush_list);
  size_t free_size= UT_LIST_GET_LEN(free);
  size_t dirty_pct= lru_size ? dirty_size * 100 / (lru_size + free_size) : 0;
  sql_print_information("InnoDB: Buffer Pool pages\n"
    "-------------------\n"
    "LRU Pages  : %zu\n"
    "Free Pages : %zu\n"
    "Dirty Pages: %zu : %zu%%\n"
    "-------------------",
    lru_size, free_size, dirty_size, dirty_pct);

  lsn_t lsn= log_get_lsn();
  lsn_t clsn= log_sys.last_checkpoint_lsn;
  sql_print_information("InnoDB: LSN flush parameters\n"
    "-------------------\n"
    "System LSN     : %" PRIu64 "\n"
    "Checkpoint  LSN: %" PRIu64 "\n"
    "Flush ASync LSN: %" PRIu64 "\n"
    "Flush Sync  LSN: %" PRIu64 "\n"
    "-------------------",
    lsn, clsn, buf_flush_async_lsn.load(), buf_flush_sync_lsn.load());

  lsn_t age= lsn - clsn;
  lsn_t age_pct= log_sys.max_checkpoint_age
      ? age * 100 / log_sys.max_checkpoint_age : 0;
  sql_print_information("InnoDB: LSN age parameters\n"
    "-------------------\n"
    "Current Age   : %" PRIu64 " : %" PRIu64 "%%\n"
    "Max Age(Async): %" PRIu64 "\n"
    "Max Age(Sync) : %" PRIu64 "\n"
    "Capacity      : %" PRIu64 "\n"
    "-------------------",
    age, age_pct, log_sys.max_modified_age_async, log_sys.max_checkpoint_age,
    log_sys.log_capacity);

  sql_print_information("InnoDB: Pending IO count\n"
    "-------------------\n"
    "Pending Read : %zu\n"
    "Pending Write: %zu\n"
    "-------------------",
    os_aio_pending_reads_approx(), os_aio_pending_writes_approx());
}

#ifdef UNIV_DEBUG
/** Functor to validate the flush list. */
struct	Check {
	void operator()(const buf_page_t* elem) const noexcept
	{
		ut_ad(elem->oldest_modification());
		ut_ad(!fsp_is_system_temporary(elem->id().space()));
	}
};

/** Validate the flush list. */
static void buf_flush_validate_low() noexcept
{
	buf_page_t*		bpage;

	mysql_mutex_assert_owner(&buf_pool.flush_list_mutex);

	ut_list_validate(buf_pool.flush_list, Check());

	bpage = UT_LIST_GET_FIRST(buf_pool.flush_list);

	while (bpage != NULL) {
		const lsn_t	om = bpage->oldest_modification();
		/* A page in buf_pool.flush_list can be in
		BUF_BLOCK_REMOVE_HASH state. This happens when a page
		is in the middle of being relocated. In that case the
		original descriptor can have this state and still be
		in the flush list waiting to acquire the
		buf_pool.flush_list_mutex to complete the relocation. */
		ut_d(const auto s= bpage->state());
		ut_ad(s >= buf_page_t::REMOVE_HASH);
		ut_ad(om == 1 || om > 2);

		bpage = UT_LIST_GET_NEXT(list, bpage);
		ut_ad(om == 1 || !bpage || recv_recovery_is_on()
		      || om >= bpage->oldest_modification());
	}
}

/** Validate the flush list. */
void buf_flush_validate() noexcept
{
  mysql_mutex_lock(&buf_pool.flush_list_mutex);
  buf_flush_validate_low();
  mysql_mutex_unlock(&buf_pool.flush_list_mutex);
}
#endif /* UNIV_DEBUG */

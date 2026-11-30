/*****************************************************************************

Copyright (c) 1995, 2016, Oracle and/or its affiliates. All Rights Reserved.
Copyright (c) 2014, 2022, MariaDB Corporation.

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
@file include/buf0flu.h
The database buffer pool flush algorithm

Created 11/5/1995 Heikki Tuuri
*******************************************************/

#pragma once

#include "ut0byte.h"
#include "log0log.h"
#include "buf0buf.h"

/** Number of pages flushed via LRU. Protected by buf_pool.mutex.
Also included in buf_pool.stat.n_pages_written. */
extern ulint buf_lru_flush_page_count;
/** Number of pages freed without flushing. Protected by buf_pool.mutex. */
extern ulint buf_lru_freed_page_count;

/** Flag indicating if the page_cleaner is in active state. */
extern Atomic_relaxed<bool> buf_page_cleaner_is_active;

/** Remove all dirty pages belonging to a given tablespace when we are
deleting the data file of that tablespace.
The pages still remain a part of LRU and are evicted from
the list as they age towards the tail of the LRU.
@param id    tablespace identifier */
void buf_flush_remove_pages(uint32_t id) noexcept;

/** Relocate a buffer control block in buf_pool.flush_list.
@param bpage   control block being moved
@param dpage   destination block; the page contents has already been copied */
ATTRIBUTE_COLD
void buf_flush_relocate_on_flush_list(buf_page_t *bpage, buf_page_t *dpage)
  noexcept;
/** Complete write of a file page from buf_pool.
@param request write request
@param error   whether the write may have failed */
void buf_page_write_complete(const IORequest &request, bool error) noexcept;

/** Assign the full crc32 checksum for non-compressed page.
@param[in,out]	page	page to be updated */
void buf_flush_assign_full_crc32_checksum(byte* page) noexcept;

/** Initialize a page for writing to the tablespace.
@param[in]	block			buffer block; NULL if bypassing the buffer pool
@param[in,out]	page			page frame
@param[in,out]	page_zip_		compressed page, or NULL if uncompressed
@param[in]	use_full_checksum	whether tablespace uses full checksum */
void
buf_flush_init_for_writing(
	const buf_block_t*	block,
	byte*			page,
	void*			page_zip_,
	bool			use_full_checksum) noexcept;

/** Try to flush dirty pages that belong to a given tablespace.
@param space       tablespace
@param n_flushed   number of pages written
@return whether the flush for some pages might not have been initiated */
bool buf_flush_list_space(fil_space_t *space, ulint *n_flushed= nullptr)
  noexcept
  MY_ATTRIBUTE((warn_unused_result));

/** Wait until all persistent pages are flushed up to a limit.
@param sync_lsn   minimum checkpoint
@param checkpoint whether an empty checkpoint needs to be written
@return my_interval_timer() at the first release of log_sys.latch
@retval 0 if the call returned without waiting */
ATTRIBUTE_COLD ulonglong buf_flush_wait(lsn_t sync_lsn, bool checkpoint)
  noexcept;

/** Instrumentation: mtr_t::commit_log() times 1 hold of
buf_pool.flush_list_mutex in this many */
constexpr uint32_t page_cleaner_mtr_hold_sample= 64;
/** Instrumentation: mtr_t::commit_log() acquired buf_pool.flush_list_mutex
after a failed mysql_mutex_trylock().
@param start  my_interval_timer() before mysql_mutex_lock() */
void page_cleaner_mtr_wait(ulonglong start) noexcept;
/** Instrumentation: a timed mtr_t::commit_log() hold of
buf_pool.flush_list_mutex ends.
@param locked  my_interval_timer() after the acquisition */
void page_cleaner_mtr_hold(ulonglong locked) noexcept;
/** Instrumentation: mtr_t::finish_write() acquired shared log_sys.latch
after a failed rd_lock_try().
@param start  my_interval_timer() before rd_lock() */
void page_cleaner_mtr_log_wait(ulonglong start) noexcept;

/** Instrumentation: mtr_t::finish_write() acquired exclusive log_sys.latch
to write FILE_MODIFY for the first change of a tablespace after a
checkpoint.
@param start  my_interval_timer() before wr_lock() */
void page_cleaner_mtr_log_upgrade(ulonglong start) noexcept;
/** Instrumentation: mtr_t::commit_log_release() releases the exclusive
log_sys.latch of page_cleaner_mtr_log_upgrade(). */
void page_cleaner_mtr_log_upgrade_release() noexcept;
/** Instrumentation: the thread that writes the full log buffer in
log_t::append_prepare_wait() acquired exclusive log_sys.latch. */
void page_cleaner_log_full_latched() noexcept;
/** Instrumentation: that thread releases exclusive log_sys.latch. */
void page_cleaner_log_full_release() noexcept;

/** Instrumentation: roles in log_t::append_prepare_wait() */
enum page_cleaner_log_full_role
{
  /** the thread that acquires exclusive log_sys.latch and writes the
  log buffer */
  PAGE_CLEANER_LOG_FULL_FIRST,
  /** a thread that waits until another thread has written the buffer */
  PAGE_CLEANER_LOG_FULL_LATE,
  /** a caller that already holds exclusive log_sys.latch */
  PAGE_CLEANER_LOG_FULL_EX,
  /** number of roles */
  PAGE_CLEANER_LOG_FULL_ROLES
};
/** Instrumentation: log_t::append_prepare_wait() ends.
@param role     the role of the caller
@param start    my_interval_timer() at the start of the call
@param ex_wait  time to acquire exclusive log_sys.latch, in nanoseconds */
void page_cleaner_log_full_wait(page_cleaner_log_full_role role,
                                ulonglong start, ulonglong ex_wait) noexcept;

/** Instrumentation: sources of redo log writes */
enum page_cleaner_log_source
{
  /** a source that is not listed below, such as a commit or a full log
  buffer */
  PAGE_CLEANER_LOG_OTHER,
  /** write-ahead logging before a page write */
  PAGE_CLEANER_LOG_WAL,
  /** the master thread, once per innodb_flush_log_at_timeout */
  PAGE_CLEANER_LOG_MASTER,
  /** a checkpoint */
  PAGE_CLEANER_LOG_CKPT,
  /** number of sources */
  PAGE_CLEANER_LOG_SOURCES
};
/** Instrumentation: set the source of the redo log writes and syncs
that the current thread does.
@param source  the source; PAGE_CLEANER_LOG_OTHER to reset it */
void page_cleaner_log_source_set(page_cleaner_log_source source) noexcept;
/** Instrumentation: log_t::write_buf() writes the log buffer.
Called under exclusive log_sys.latch. */
void page_cleaner_log_written() noexcept;
/** Instrumentation: log_t::flush() made the log durable. */
void page_cleaner_log_flushed() noexcept;

/** Instrumentation: holders of buf_pool.flush_list_mutex other than the
page cleaner, mtr_t::commit_log() and log_t::checkpoint_margin() */
enum page_cleaner_holder
{
  /** buf_flush_ahead() */
  PAGE_CLEANER_HOLDER_AHEAD,
  /** buf_LRU_get_free_block() */
  PAGE_CLEANER_HOLDER_LRU,
  /** buf_flush_sync_batch() */
  PAGE_CLEANER_HOLDER_SYNC,
  /** mtr_t paths for unlogged changes, tablespace shrink and file
  operations */
  PAGE_CLEANER_HOLDER_OTHER,
  /** number of holder types */
  PAGE_CLEANER_HOLDERS
};
/** Instrumentation: acquire buf_pool.flush_list_mutex, and account the
wait.
@param holder  the caller
@return my_interval_timer() after the acquisition */
ulonglong page_cleaner_holder_lock(page_cleaner_holder holder) noexcept;
/** Instrumentation: account the hold, and release
buf_pool.flush_list_mutex.
@param holder    the caller
@param locked    page_cleaner_holder_lock()
@param released  buf_flush_wait() of the caller, or 0 */
void page_cleaner_holder_unlock(page_cleaner_holder holder, ulonglong locked,
                                ulonglong released= 0) noexcept;

/** Instrumentation: a thread enters log_t::checkpoint_margin().
@return my_interval_timer() */
ulonglong page_cleaner_margin_enter() noexcept;
/** Instrumentation: a thread leaves log_t::checkpoint_margin().
@param start  page_cleaner_margin_enter() */
void page_cleaner_margin_exit(ulonglong start) noexcept;
/** Instrumentation: the last log_t::checkpoint_margin() round, which
found no wait necessary.
@param start    my_interval_timer() before log_sys.latch.wr_lock()
@param latched  my_interval_timer() after log_sys.latch.wr_lock() */
void page_cleaner_margin_latch(ulonglong start, ulonglong latched) noexcept;
/** Instrumentation: a log_t::checkpoint_margin() round called
buf_flush_wait().
@param start        my_interval_timer() before log_sys.latch.wr_lock()
@param latched      my_interval_timer() after log_sys.latch.wr_lock()
@param mutex_start  my_interval_timer() before buf_pool.flush_list_mutex
@param locked       my_interval_timer() after buf_pool.flush_list_mutex
@param contended    whether mysql_mutex_trylock() failed
@param released     buf_flush_wait() */
void page_cleaner_margin_round(ulonglong start, ulonglong latched,
                               ulonglong mutex_start, ulonglong locked,
                               bool contended, ulonglong released) noexcept;
/** Instrumentation: buf_LRU_get_free_block() found buf_pool.free empty,
and got a block. Called under buf_pool.mutex.
@param start   my_interval_timer() when buf_pool.free was found empty
@param waited  my_interval_timer() before the wait for buf_pool.done_free,
               or 0 if the call did not wait */
void page_cleaner_free_block(ulonglong start, ulonglong waited) noexcept;
/** Instrumentation: buf_LRU_get_free_block() starts to wait for
buf_pool.done_free. Called under buf_pool.mutex. */
void page_cleaner_free_wait_start() noexcept;
/** Instrumentation: a wait for buf_pool.done_free timed out.
Called under buf_pool.mutex. */
void page_cleaner_free_timeout() noexcept;
/** Instrumentation: callers that broadcast buf_pool.done_free */
enum page_cleaner_free_site
{
  /** buf_LRU_block_free_non_file_page(): a block was added to
  buf_pool.free */
  PAGE_CLEANER_FREE_BLOCK,
  /** the end of buf_flush_list_space() */
  PAGE_CLEANER_FREE_SPACE,
  /** the end of buf_flush_LRU() */
  PAGE_CLEANER_FREE_LRU
};
/** Instrumentation: the caller will broadcast buf_pool.done_free.
Called under buf_pool.mutex.
@param site  the caller */
void page_cleaner_free_broadcast(page_cleaner_free_site site) noexcept;
/** Instrumentation: buf_LRU_get_free_block() of the current thread starts
or ends buf_LRU_scan_and_free_block(), which frees a block that the thread
takes in the same hold of buf_pool.mutex.
@param self  true at the start, false at the end */
void page_cleaner_free_self(bool self) noexcept;
/** Instrumentation: buf_dblwr_t::flush_buffered_writes() waited for the
previous batch. Called under buf_dblwr.mutex.
@param start  my_interval_timer() before the wait */
void page_cleaner_dblwr_wait(ulonglong start) noexcept;
/** Instrumentation: buf_dblwr_t::flush_buffered_writes() submits a batch.
Called under buf_dblwr.mutex.
@param pages  number of pages in the batch */
void page_cleaner_dblwr_batch(size_t pages) noexcept;
/** Instrumentation: buf_dblwr_t::write_completed() ends a batch.
Called under buf_dblwr.mutex.
@param fsync_start  my_interval_timer() before fil_flush_file_spaces() */
void page_cleaner_dblwr_done(ulonglong fsync_start) noexcept;
/** Initiate more eager page flushing if the log checkpoint age is too old.
@param lsn      buf_pool.get_oldest_modification(LSN_MAX) target
@param furious  true=furious flushing, false=limit to innodb_io_capacity */
ATTRIBUTE_COLD void buf_flush_ahead(lsn_t lsn, bool furious) noexcept;

/** Initialize page_cleaner. */
ATTRIBUTE_COLD void buf_flush_page_cleaner_init() noexcept;

#ifdef UNIV_DEBUG
/** Validate the flush list. */
void buf_flush_validate() noexcept;
#endif /* UNIV_DEBUG */

/** Wait for the persistent data to be written out.
NOTE: The calling thread is not allowed to hold any buffer page latches!
@param lsn        minimum checkpoint to wait for
@param checkpoint whether an empty checkpoint needs to be written */
ATTRIBUTE_COLD void buf_flush_sync_batch(lsn_t lsn, bool checkpoint) noexcept;

// SPDX-License-Identifier: Apache-2.0
// Concurrency-capped priority inference queue with deduplication and scroll-away cancellation.

export const TASK_PRIORITY = {
  IN_VIEWPORT: 100,
  VIDEO_POSTER: 90,
  NEAR_VIEWPORT: 50,
  BACKGROUND: 10
};

export class PriorityInferenceQueue {
  constructor(options = {}) {
    this.maxConcurrency = Math.max(1, Math.min(4, Number(options.maxConcurrency) || 2));
    this.maxQueueSize = Math.max(1, Number(options.maxQueueSize) || 24);
    this.pending = []; // Array of queued job records
    this.activeCount = 0;
    this.activeByTaskId = new Map(); // taskId -> job
    this.byDedupeKey = new Map();    // dedupeKey -> job
    this.seq = 0;
  }

  /**
   * Enqueue an async inference job. Returns a promise resolving to the job result or `{ decision: "canceled", canceled: true }`.
   */
  enqueue({ taskId, tabId = -1, dedupeKey = "", priority = TASK_PRIORITY.IN_VIEWPORT, run }) {
    const key = dedupeKey || taskId;
    const existing = this.byDedupeKey.get(key);
    if (existing && !existing.canceled) {
      if (priority > existing.priority) {
        existing.priority = priority;
      }
      if (taskId && !existing.taskIds.includes(taskId)) {
        existing.taskIds.push(taskId);
        if (existing.started) {
          this.activeByTaskId.set(taskId, existing);
        }
      }
      return existing.promise;
    }

    if (this.pending.length >= this.maxQueueSize) {
      let evictIdx = 0;
      for (let i = 1; i < this.pending.length; i++) {
        const cur = this.pending[i];
        const worst = this.pending[evictIdx];
        if (cur.priority < worst.priority || (cur.priority === worst.priority && cur.seq < worst.seq)) {
          evictIdx = i;
        }
      }
      const evicted = this.pending.splice(evictIdx, 1)[0];
      evicted.canceled = true;
      evicted.abortController?.abort?.();
      if (this.byDedupeKey.get(evicted.dedupeKey) === evicted) {
        this.byDedupeKey.delete(evicted.dedupeKey);
      }
      evicted.resolve({ decision: "canceled", canceled: true });
    }

    let resolveFn;
    let rejectFn;
    const promise = new Promise((resolve, reject) => {
      resolveFn = resolve;
      rejectFn = reject;
    });

    const job = {
      id: taskId || `job-${++this.seq}`,
      taskIds: taskId ? [taskId] : [],
      tabId,
      dedupeKey: key,
      priority,
      seq: ++this.seq,
      run,
      abortController: typeof AbortController === "function" ? new AbortController() : null,
      canceled: false,
      started: false,
      promise,
      resolve: resolveFn,
      reject: rejectFn
    };

    this.byDedupeKey.set(key, job);
    this.pending.push(job);
    this._drain();
    return promise;
  }

  /**
   * Cancel a pending (or mark an active) task by taskId.
   */
  cancel(taskId) {
    if (!taskId) return false;

    const pIdx = this.pending.findIndex((j) => j.id === taskId || j.taskIds.includes(taskId));
    if (pIdx !== -1) {
      const job = this.pending[pIdx];
      // Only cancel if no other taskId still needs this deduped job
      job.taskIds = job.taskIds.filter((id) => id !== taskId);
      if (job.taskIds.length === 0) {
        this.pending.splice(pIdx, 1);
        job.canceled = true;
        this.byDedupeKey.delete(job.dedupeKey);
        job.resolve({ decision: "canceled", canceled: true });
      }
      return true;
    }

    const active = this.activeByTaskId.get(taskId);
    if (active) {
      active.taskIds = active.taskIds.filter((id) => id !== taskId);
      this.activeByTaskId.delete(taskId);
      if (active.taskIds.length === 0 || active.id === taskId) {
        active.canceled = true;
        active.abortController?.abort?.();
        if (this.byDedupeKey.get(active.dedupeKey) === active) {
          this.byDedupeKey.delete(active.dedupeKey);
        }
      }
      return true;
    }
    return false;
  }

  /**
   * Cancel all queued tasks belonging to a closed or navigated tab.
   */
  cancelByTab(tabId) {
    let removed = 0;
    const keep = [];
    for (const job of this.pending) {
      if (job.tabId === tabId) {
        job.canceled = true;
        job.abortController?.abort?.();
        if (this.byDedupeKey.get(job.dedupeKey) === job) {
          this.byDedupeKey.delete(job.dedupeKey);
        }
        job.resolve({ decision: "canceled", canceled: true });
        removed += 1;
      } else {
        keep.push(job);
      }
    }
    this.pending = keep;
    for (const job of this.activeByTaskId.values()) {
      if (job.tabId === tabId) {
        job.canceled = true;
        job.abortController?.abort?.();
        if (this.byDedupeKey.get(job.dedupeKey) === job) {
          this.byDedupeKey.delete(job.dedupeKey);
        }
      }
    }
    return removed;
  }

  _pickNext() {
    if (this.pending.length === 0) return null;
    let bestIdx = 0;
    for (let i = 1; i < this.pending.length; i++) {
      const cur = this.pending[i];
      const best = this.pending[bestIdx];
      // LIFO tie-break: newly scrolled-into-view images run before older off-screen backlog
      if (cur.priority > best.priority || (cur.priority === best.priority && cur.seq > best.seq)) {
        bestIdx = i;
      }
    }
    return this.pending.splice(bestIdx, 1)[0];
  }

  _drain() {
    while (this.activeCount < this.maxConcurrency && this.pending.length > 0) {
      const job = this._pickNext();
      if (!job || job.canceled) continue;
      job.started = true;
      this.activeCount += 1;
      this.activeByTaskId.set(job.id, job);
      for (const tid of job.taskIds) this.activeByTaskId.set(tid, job);

      Promise.resolve()
        .then(() => job.run(() => job.canceled, job.abortController?.signal || null))
        .then(
          (result) => {
            if (job.canceled) {
              job.resolve({ decision: "canceled", canceled: true });
            } else {
              job.resolve(result);
            }
          },
          (err) => {
            if (job.canceled) {
              job.resolve({ decision: "canceled", canceled: true });
            } else {
              job.reject(err);
            }
          }
        )
        .finally(() => {
          this.activeCount = Math.max(0, this.activeCount - 1);
          if (this.byDedupeKey.get(job.dedupeKey) === job) {
            this.byDedupeKey.delete(job.dedupeKey);
          }
          if (this.activeByTaskId.get(job.id) === job) {
            this.activeByTaskId.delete(job.id);
          }
          for (const tid of job.taskIds) {
            if (this.activeByTaskId.get(tid) === job) {
              this.activeByTaskId.delete(tid);
            }
          }
          this._drain();
        });
    }
  }

  stats() {
    return {
      active: this.activeCount,
      queued: this.pending.length,
      maxConcurrency: this.maxConcurrency
    };
  }
}

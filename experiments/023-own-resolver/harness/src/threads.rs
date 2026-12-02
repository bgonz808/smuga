//! Threads that are kept and used again, in a set of a size that is
//! fixed beforehand.
//!
//! Three sets of them are made (2026-12-02): one that answers the
//! questions that come by UDP (serve.rs), one that asks resolvers, and
//! one that asks ahead for what the checking of signatures will need
//! (ask.rs). Before that the last two started a thread for every
//! question to every resolver, and a hundred new names at once made
//! 817 threads and 81 MB (README).

use std::sync::Arc;
use std::time::Duration;

/// One stage of letting threads go: how long a thread waits with
/// nothing to do before it asks whether it may go, and how long it is
/// between one lot going and the next.
///
/// The owner, 2026-12-02: "lower memory and reuse can coexist via
/// elasticity. bursts need not contract immediately, but reasonably."
/// Measured that day, after a hundred new names at once: with every
/// idle thread kept thirty seconds, 204 threads and 28.8 MB were still
/// held six seconds on; with every one let go at two seconds, 23 and
/// 13.6 MB, all at once. Now half of what is over goes at each stage,
/// so that a second burst close behind the first finds most of the
/// threads still there, and a quarter of a minute later they are gone.
pub(crate) const IDLE_THREAD: Duration = Duration::from_secs(2);

/// How long the few threads that are kept through a quiet time stay
/// when nothing at all is asked.
pub(crate) const KEPT_QUIET: Duration = Duration::from_secs(60);

/// A stage, unless RESOLVELAB_IDLE_MS says another (for measuring what
/// keeping threads costs in memory against what it saves in starts).
pub(crate) fn idle_time() -> Duration {
    std::env::var("RESOLVELAB_IDLE_MS").ok().and_then(|ms| ms.parse().ok()).map_or(IDLE_THREAD, Duration::from_millis)
}

/// Threads kept and used again, as many as there is work for and no
/// more than `most`.
///
/// A thread used to be started for every question and ended with its
/// answer. Measured 2026-12-01 (`scripts/audit.py`): that was most of
/// what an answer from memory cost, five page faults for a new stack
/// and about 0.2 ms of the system's time each, and Windows kept the
/// ended threads' handles until a thousand had gathered.
///
/// Here a thread that has done its work waits for more. One more is
/// started only when there is more waiting to be done than threads
/// with nothing to do, and never beyond `most`.
///
/// **Growing is at once; shrinking is by stages.** After `step` with
/// nothing to do a thread asks whether it may go. Of the idle threads
/// beyond `kept`, half may go in each stage; the rest wait for the
/// next. The `kept` stay through a quiet time, and go only when
/// nothing whatever has been given for `kept_for`. So one question at
/// a time is served by one thread that is always there; forty at once
/// by forty; and after the burst the forty become twenty, ten, five,
/// and then the few.
pub(crate) struct Threads {
    shared: Arc<Shared>,
    most: usize,
    letting_go: LettingGo,
}

/// How threads with nothing to do are let go (see `Threads`).
#[derive(Clone, Copy)]
struct LettingGo {
    step: Duration,
    kept: usize,
    kept_for: Duration,
}

#[derive(Default)]
struct Shared {
    waiting: std::sync::Mutex<Waiting>,
    /// Something to do, or closing: for the threads that wait.
    wake: std::sync::Condvar,
    /// A thread has ended: for `close`, which waits for the last.
    /// (Apart from `wake`: when the two were one, each thread that
    /// ended woke the others, which began their idle time afresh, and
    /// forty idle threads would have taken forty times as long to go.)
    gone: std::sync::Condvar,
}

#[derive(Default)]
struct Waiting {
    jobs: std::collections::VecDeque<Box<dyn FnOnce() + Send>>,
    /// Threads waiting for something to do.
    idle: usize,
    /// Threads there are.
    threads: usize,
    /// No more is coming: a thread with nothing to do ends.
    closing: bool,
    /// Threads ever started.
    started: u64,
    /// When something was last given to be done.
    last_given: Option<std::time::Instant>,
    /// When the present stage of letting go began, and how many more
    /// may go in it.
    stage: Option<std::time::Instant>,
    may_go: usize,
}

impl Threads {
    /// Threads that all go, by halves, when there is nothing to do:
    /// none kept through a quiet time.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(most: usize, idle_for: Duration) -> Self {
        Self::elastic(most, idle_for, 0, idle_for)
    }

    /// `step`, `kept`, `kept_for`: see `Threads`.
    pub(crate) fn elastic(most: usize, step: Duration, kept: usize, kept_for: Duration) -> Self {
        Self { shared: Default::default(), most: most.max(1), letting_go: LettingGo { step, kept: kept.min(most.max(1)), kept_for } }
    }

    /// Have this done by a thread: one that is waiting, or a new one
    /// if there is more to do than threads waiting and there may be
    /// one more, or else the first to finish what it has.
    pub(crate) fn give(&self, job: impl FnOnce() + Send + 'static) {
        self.give_if_room(usize::MAX, job);
    }

    /// The same, unless so many things are already waiting to be done:
    /// then this one is not taken, and the answer is no. For what need
    /// not be done at all if it cannot be done soon (asking ahead), so
    /// that the line of things waiting has an end.
    pub(crate) fn give_if_room(&self, most_waiting: usize, job: impl FnOnce() + Send + 'static) -> bool {
        let mut waiting = self.shared.waiting.lock().unwrap();
        if waiting.jobs.len() >= most_waiting {
            return false;
        }
        waiting.jobs.push_back(Box::new(job));
        waiting.last_given = Some(std::time::Instant::now());
        if waiting.jobs.len() > waiting.idle && waiting.threads < self.most {
            waiting.threads += 1;
            waiting.started += 1;
            drop(waiting);
            let (shared, letting_go) = (self.shared.clone(), self.letting_go);
            std::thread::spawn(move || Self::work(&shared, letting_go));
        } else {
            self.shared.wake.notify_one();
        }
        true
    }

    fn work(shared: &Shared, letting_go: LettingGo) {
        let mut waiting = shared.waiting.lock().unwrap();
        loop {
            if let Some(job) = waiting.jobs.pop_front() {
                drop(waiting);
                job();
                waiting = shared.waiting.lock().unwrap();
                continue;
            }
            if waiting.closing {
                break;
            }
            // Wait for something to do, for one stage and no longer:
            // being woken for nothing does not begin it again.
            let until = std::time::Instant::now() + letting_go.step;
            waiting.idle += 1;
            let mut left = letting_go.step;
            while waiting.jobs.is_empty() && !waiting.closing && !left.is_zero() {
                waiting = shared.wake.wait_timeout(waiting, left).unwrap().0;
                left = until.saturating_duration_since(std::time::Instant::now());
            }
            waiting.idle -= 1;
            if waiting.jobs.is_empty() && !waiting.closing && Self::may_go(&mut waiting, letting_go) {
                break;
            }
        }
        waiting.threads -= 1;
        shared.gone.notify_all();
    }

    /// A thread has had nothing to do for a stage: may it go? (It has
    /// taken itself off the count of the idle to ask.)
    fn may_go(waiting: &mut Waiting, letting_go: LettingGo) -> bool {
        let now = std::time::Instant::now();
        let idle = waiting.idle + 1;
        if idle <= letting_go.kept {
            // One of the few kept through a quiet time.
            return waiting.last_given.is_none_or(|at| now.duration_since(at) >= letting_go.kept_for);
        }
        // More idle than are kept: half of what is over, in each stage.
        if waiting.stage.is_none_or(|began| now.duration_since(began) >= letting_go.step) {
            waiting.stage = Some(now);
            waiting.may_go = (idle - letting_go.kept).div_ceil(2);
        }
        if waiting.may_go == 0 {
            return false;
        }
        waiting.may_go -= 1;
        true
    }

    /// No more is coming: what was given is finished, the threads end,
    /// and then this returns, with how many threads were ever started.
    pub(crate) fn close(&self) -> u64 {
        let mut waiting = self.shared.waiting.lock().unwrap();
        waiting.closing = true;
        self.shared.wake.notify_all();
        while waiting.threads > 0 {
            waiting = self.shared.gone.wait(waiting).unwrap();
        }
        waiting.started
    }

    #[cfg(test)]
    fn now(&self) -> (usize, u64) {
        let waiting = self.shared.waiting.lock().unwrap();
        (waiting.threads, waiting.started)
    }

    /// Wait until nothing is waiting to be done and no thread is doing
    /// anything: for a test that must see what was done.
    #[cfg(all(test, feature = "validate"))]
    pub(crate) fn quiet(&self) {
        loop {
            {
                let waiting = self.shared.waiting.lock().unwrap();
                if waiting.jobs.is_empty() && waiting.idle == waiting.threads {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Threads {
    /// Whoever kept these threads is gone: those that wait end now,
    /// and not when their idle time is up. (What was given is still
    /// done first.) Without this, a program that makes and drops many
    /// resolvers, as the tests do by the thousand, would leave each
    /// one's threads waiting out their time.
    fn drop(&mut self) {
        if let Ok(mut waiting) = self.shared.waiting.lock() {
            waiting.closing = true;
        }
        self.shared.wake.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// After a burst the threads go by halves and not all at once, a
    /// few are kept through the quiet that follows, and when nothing
    /// has been asked for long enough those go too.
    #[test]
    fn after_a_burst_threads_go_by_halves_and_a_few_stay_for_a_quiet_time() {
        let (step, kept, kept_for) = (Duration::from_millis(200), 2usize, Duration::from_secs(3));
        let threads = Threads::elastic(64, step, kept, kept_for);
        let (done, wait) = std::sync::mpsc::channel();
        // Stages are counted from before the first was given: no
        // thread can have begun to wait earlier than that. (Counted
        // from when the last had finished, this failed one run in
        // three: the first to finish had begun its wait a little
        // before, and went a little before a whole stage after.)
        let began = std::time::Instant::now();
        for _ in 0..40 {
            let done = done.clone();
            threads.give(move || {
                std::thread::sleep(Duration::from_millis(60));
                done.send(()).unwrap();
            });
        }
        for _ in 0..40 {
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        let ended = std::time::Instant::now();
        // Watched until only the few are left. At any moment at least
        // as many are still there as halving once a stage would leave:
        // (38 halved for every whole stage gone by) and the two.
        let mut seen_between = false;
        loop {
            let count = threads.now().0;
            let stages = (began.elapsed().as_millis() / step.as_millis()) as u32;
            assert!(count >= kept + (38usize >> stages.min(31)), "{count} threads {} ms after the burst began", began.elapsed().as_millis());
            seen_between |= count > kept && count < 40;
            if count <= kept {
                break;
            }
            assert!(ended.elapsed() < Duration::from_secs(20), "{count} threads still there");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(seen_between, "they went all at once");
        // The few stay while it is quiet, for their time.
        assert_eq!(threads.now(), (kept, 40));
        assert!(ended.elapsed() < kept_for, "took {:?} to come down to the few", ended.elapsed());
        // And are used for what comes next: no thread is started for it.
        let (done, wait) = std::sync::mpsc::channel();
        threads.give(move || done.send(()).unwrap());
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(threads.now(), (kept, 40));
        // Nothing more for long enough: they go too.
        let waited = std::time::Instant::now();
        while threads.now().0 > 0 && waited.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(threads.now().0, 0);
        assert!(waited.elapsed() >= kept_for - step - Duration::from_millis(100), "the few went after {:?}", waited.elapsed());
    }

    /// What may be left undone is not taken when the line is long
    /// enough already; what must be done always is.
    #[test]
    fn the_line_of_things_waiting_has_an_end_for_what_may_be_left_undone() {
        let threads = Threads::new(1, Duration::from_secs(5));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // The one thread is kept busy until told to go on (and has
        // begun: until then its work is itself in the line).
        let (began, has_begun) = std::sync::mpsc::channel::<()>();
        threads.give(move || {
            began.send(()).unwrap();
            let _ = wait.recv();
        });
        has_begun.recv().unwrap();
        let count = |done: &Arc<std::sync::atomic::AtomicUsize>| {
            let done = done.clone();
            move || {
                done.fetch_add(1, Ordering::SeqCst);
            }
        };
        // Two may wait. The third is not taken.
        let taken: Vec<bool> = (0..3).map(|_| threads.give_if_room(2, count(&done))).collect();
        assert_eq!(taken, vec![true, true, false]);
        // What must be done is taken whatever the line.
        threads.give(count(&done));
        go.send(()).unwrap();
        threads.close();
        assert_eq!(done.load(Ordering::SeqCst), 3);
    }

    /// The threads that answer: one serves questions that come one at
    /// a time; questions that come together each get a thread at once
    /// and none waits behind another; never more threads than allowed,
    /// and what is over waits its turn and is still done; idle threads
    /// go; closing waits for what is in hand.
    #[test]
    fn threads_are_kept_and_used_again_and_nobody_waits_behind_a_slow_question() {
        use std::sync::mpsc;
        let slow = Duration::from_millis(150);

        // One at a time: one thread for all of them.
        let threads = Threads::new(64, Duration::from_secs(5));
        for i in 0..200u32 {
            let (done, wait) = mpsc::channel();
            threads.give(move || done.send(i).unwrap());
            assert_eq!(wait.recv_timeout(Duration::from_secs(5)), Ok(i));
            // Let the thread get back to waiting before the next comes.
            while threads.shared.waiting.lock().unwrap().idle == 0 {
                std::thread::yield_now();
            }
        }
        assert_eq!(threads.now(), (1, 1));

        // Forty together, each of which takes 150 ms: all done in about
        // 150 ms (forty threads), not in six seconds (one after another).
        let (done, wait) = mpsc::channel();
        let began = std::time::Instant::now();
        for i in 0..40u32 {
            let done = done.clone();
            threads.give(move || {
                std::thread::sleep(slow);
                done.send(i).unwrap();
            });
        }
        let mut got: Vec<u32> = (0..40).map(|_| wait.recv_timeout(Duration::from_secs(10)).unwrap()).collect();
        got.sort();
        assert_eq!(got, (0..40).collect::<Vec<_>>());
        // (One after another they would take six seconds. A quarter of
        // that allows for a computer that is busy with something else:
        // at four times 150 ms this failed once while a build ran.)
        assert!(began.elapsed() < 10 * slow, "{:?}", began.elapsed());
        assert_eq!(threads.now().0, 40);
        assert_eq!(threads.close(), 40);

        // Never more than allowed; what is over is done when a thread is free.
        let threads = Threads::new(4, Duration::from_millis(100));
        let (done, wait) = mpsc::channel();
        let began = std::time::Instant::now();
        for i in 0..12u32 {
            let done = done.clone();
            threads.give(move || {
                std::thread::sleep(slow);
                done.send(i).unwrap();
            });
        }
        assert_eq!((0..12).map(|_| wait.recv_timeout(Duration::from_secs(10)).unwrap()).count(), 12);
        assert!(began.elapsed() >= 3 * slow - Duration::from_millis(20), "{:?}", began.elapsed());
        // Four were started and no more. (How many are still there is
        // not asked: on a busy computer one may already have had its
        // idle time and gone.)
        assert_eq!(threads.now().1, 4);
        assert!(threads.now().0 <= 4);

        // With nothing to do for their time, they go; and one comes
        // back when there is something again.
        let waited = std::time::Instant::now();
        while threads.now().0 > 0 && waited.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(threads.now(), (0, 4));
        let (done, wait) = mpsc::channel();
        threads.give(move || done.send(()).unwrap());
        assert_eq!(wait.recv_timeout(Duration::from_secs(5)), Ok(()));
        assert_eq!(threads.now().1, 5);

        // Closing waits for what is in hand.
        let finished = Arc::new(AtomicBool::new(false));
        let flag = finished.clone();
        threads.give(move || {
            std::thread::sleep(slow);
            flag.store(true, Ordering::SeqCst);
        });
        threads.close();
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(threads.now().0, 0);
    }
}

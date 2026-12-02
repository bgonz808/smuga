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

/// How long a thread with nothing to do is kept before it is let go.
pub(crate) const IDLE_THREAD: Duration = Duration::from_secs(30);

/// The threads that answer questions: kept and used again.
///
/// A thread used to be started for every question and ended with its
/// answer. Measured 2026-12-01 (`scripts/audit.py`): that was most of
/// what an answer from memory cost, five page faults for a new stack
/// and about 0.2 ms of the system's time each, and Windows kept the
/// ended threads' handles until a thousand had gathered.
///
/// Here a thread that has answered waits for the next question. One
/// more is started only when there are more questions waiting than
/// threads with nothing to do, and never beyond `most`; a thread idle
/// for `idle_for` ends. So a computer asking one thing at a time is
/// served by one thread, forty questions at once by forty (each may be
/// waiting on a resolver, and none must wait for another's), and after
/// the burst the forty go.
pub(crate) struct Threads {
    shared: Arc<Shared>,
    most: usize,
    idle_for: Duration,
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
}

impl Threads {
    pub(crate) fn new(most: usize, idle_for: Duration) -> Self {
        Self { shared: Default::default(), most: most.max(1), idle_for }
    }

    /// Have this done by a thread: one that is waiting, or a new one
    /// if there is more to do than threads waiting and there may be
    /// one more, or else the first to finish what it has.
    pub(crate) fn give(&self, job: impl FnOnce() + Send + 'static) {
        let mut waiting = self.shared.waiting.lock().unwrap();
        waiting.jobs.push_back(Box::new(job));
        if waiting.jobs.len() > waiting.idle && waiting.threads < self.most {
            waiting.threads += 1;
            waiting.started += 1;
            drop(waiting);
            let (shared, idle_for) = (self.shared.clone(), self.idle_for);
            std::thread::spawn(move || Self::work(&shared, idle_for));
        } else {
            self.shared.wake.notify_one();
        }
    }

    fn work(shared: &Shared, idle_for: Duration) {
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
            // Wait for something to do, for the time allowed and no
            // longer: being woken for nothing does not begin it again.
            let until = std::time::Instant::now() + idle_for;
            waiting.idle += 1;
            let mut left = idle_for;
            while waiting.jobs.is_empty() && !waiting.closing && !left.is_zero() {
                waiting = shared.wake.wait_timeout(waiting, left).unwrap().0;
                left = until.saturating_duration_since(std::time::Instant::now());
            }
            waiting.idle -= 1;
            if waiting.jobs.is_empty() && !waiting.closing {
                break;
            }
        }
        waiting.threads -= 1;
        shared.gone.notify_all();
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
    /// one's threads waiting out their half minute.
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

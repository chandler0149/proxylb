use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arc_swap::ArcSwap;
use parking_lot::Mutex;

use super::session::Session;

pub struct AnytlsManager {
    sessions: ArcSwap<Vec<Arc<Session>>>,
    write_lock: Mutex<()>,
    rr_counter: AtomicUsize,
    pool_size: usize,
    password: String,
}

impl AnytlsManager {
    pub fn new(password: String, pool_size: usize) -> Self {
        Self {
            sessions: ArcSwap::from_pointee(Vec::with_capacity(pool_size)),
            write_lock: Mutex::new(()),
            rr_counter: AtomicUsize::new(0),
            pool_size: std::cmp::max(1, pool_size),
            password,
        }
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub async fn add_session(&self, session: Arc<Session>) {
        let _guard = self.write_lock.lock();
        let current = self.sessions.load();
        let mut next: Vec<Arc<Session>> = current
            .iter()
            .filter(|s| s.is_alive())
            .cloned()
            .collect();
        if next.len() < self.pool_size {
            next.push(session);
        }
        self.sessions.store(Arc::new(next));
    }

    pub async fn get_session(&self) -> Option<Arc<Session>> {
        let snapshot = self.sessions.load();
        if snapshot.len() < self.pool_size {
            return None; // Force caller to establish a new TCP+TLS connection
        }

        let len = snapshot.len();
        let start = self.rr_counter.fetch_add(1, Ordering::Relaxed) % len;
        let candidate = &snapshot[start];
        if candidate.is_alive() {
            return Some(Arc::clone(candidate));
        }

        // Slow path: prune dead sessions and check again
        let _guard = self.write_lock.lock();
        let current = self.sessions.load();
        let next: Vec<Arc<Session>> = current
            .iter()
            .filter(|s| s.is_alive())
            .cloned()
            .collect();
        let should_return = next.len() >= self.pool_size;
        let picked = if should_return {
            let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % next.len();
            Some(Arc::clone(&next[idx]))
        } else {
            None
        };
        self.sessions.store(Arc::new(next));
        picked
    }
}

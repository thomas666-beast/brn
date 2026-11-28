//! A cap on simultaneous connections.
//!
//! BRN leaves listener policy to the application, but the security
//! contract requires a maximum number of simultaneous connections before
//! untrusted traffic is accepted. This small helper makes that limit easy
//! to enforce *before* any TLS work is spent on a new socket.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Counts active connections and refuses new ones above a maximum.
///
/// Cloning shares the same counter, so one limiter can be used by an
/// accept loop and its worker threads.
///
/// ```no_run
/// # use std::net::TcpListener;
/// # fn main() -> std::io::Result<()> {
/// let limiter = brn::ConnectionLimiter::new(256)?;
/// let listener = TcpListener::bind("127.0.0.1:7443")?;
///
/// loop {
///     let (socket, _) = listener.accept()?;
///
///     let Some(permit) = limiter.try_acquire() else {
///         drop(socket); // over capacity: shed load before TLS
///         continue;
///     };
///
///     std::thread::spawn(move || {
///         let _permit = permit; // released when the connection ends
///         drop(socket);
///     });
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ConnectionLimiter {
    active: Arc<AtomicUsize>,
    maximum: usize,
}

impl ConnectionLimiter {
    /// Creates a limiter permitting `maximum` simultaneous connections.
    pub fn new(maximum: usize) -> io::Result<Self> {
        if maximum == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection limit must be greater than zero",
            ));
        }

        Ok(Self {
            active: Arc::new(AtomicUsize::new(0)),
            maximum,
        })
    }

    /// Reserves one connection slot, or returns `None` at capacity.
    ///
    /// The slot is released when the returned permit is dropped.
    pub fn try_acquire(&self) -> Option<ConnectionPermit> {
        let maximum = self.maximum;

        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < maximum).then_some(active + 1)
            })
            .ok()
            .map(|_| ConnectionPermit {
                active: Arc::clone(&self.active),
            })
    }

    /// Connections currently holding a permit.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

/// One reserved connection slot. Dropping it releases the slot.
#[derive(Debug)]
pub struct ConnectionPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    #[test]
    fn rejects_a_zero_limit() {
        assert!(ConnectionLimiter::new(0).is_err());
    }

    #[test]
    fn enforces_and_releases_capacity() {
        let limiter = ConnectionLimiter::new(2).unwrap();

        let first = limiter.try_acquire().unwrap();
        let second = limiter.try_acquire().unwrap();

        assert_eq!(limiter.active(), 2);
        assert!(limiter.try_acquire().is_none());

        drop(first);

        assert_eq!(limiter.active(), 1);

        let third = limiter.try_acquire().unwrap();

        assert!(limiter.try_acquire().is_none());

        drop(second);
        drop(third);

        assert_eq!(limiter.active(), 0);
    }

    #[test]
    fn never_exceeds_the_maximum_under_contention() {
        let limiter = ConnectionLimiter::new(4).unwrap();

        let workers: Vec<_> = (0..16)
            .map(|_| {
                let limiter = limiter.clone();

                thread::spawn(move || {
                    let mut held = 0usize;

                    for _ in 0..1000 {
                        match limiter.try_acquire() {
                            Some(permit) => {
                                assert!(limiter.active() <= 4);
                                held += 1;
                                drop(permit);
                            }
                            None => assert!(limiter.active() <= 4),
                        }
                    }

                    held
                })
            })
            .collect();

        let granted: usize = workers.into_iter().map(|w| w.join().unwrap()).sum();

        assert!(granted > 0);
        assert_eq!(limiter.active(), 0);
    }
}

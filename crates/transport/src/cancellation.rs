use std::future::Future;
use tokio::sync::watch;

use crate::error::TransportError;

/// Cooperative cancellation controller allowing callers or Ctrl-C handlers to halt subsequent probes
/// and abort in-flight requests safely.
#[derive(Debug, Clone)]
pub struct CancellationSource {
    tx: watch::Sender<bool>,
}

impl CancellationSource {
    /// Creates an active non-cancelled source and its paired receiver token.
    pub fn new() -> (Self, CancellationToken) {
        let (tx, rx) = watch::channel(false);
        (Self { tx }, CancellationToken::new(rx))
    }

    /// Requests immediate cooperative cancellation.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Creates an additional receiver handle tied to this source.
    pub fn subscribe(&self) -> CancellationToken {
        CancellationToken::new(self.tx.subscribe())
    }
}

/// Read-only cooperative cancellation handle checked before and during every context or probe step.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    rx: watch::Receiver<bool>,
}

impl CancellationToken {
    /// Wraps a `tokio::sync::watch::Receiver<bool>` cancellation signal.
    pub fn new(rx: watch::Receiver<bool>) -> Self {
        Self { rx }
    }

    /// Creates a token that is never triggered (useful when a run has no external cancellation handle).
    pub fn never() -> Self {
        let (_tx, rx) = watch::channel(false);
        Self { rx }
    }

    /// Returns `true` if cancellation has already been signaled.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Executes an async operation while racing against cooperative cancellation.
    ///
    /// Note: cancelling drops the in-flight client future immediately (closing the local socket
    /// or stream), which prevents reading further data or starting later probes; it cannot un-send
    /// bytes already delivered to the target over TCP.
    pub async fn run_cancellable<T, F>(&self, fut: F) -> Result<T, TransportError>
    where
        F: Future<Output = T>,
    {
        if self.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let mut cancel_rx = self.rx.clone();
        tokio::pin!(fut);
        loop {
            tokio::select! {
                biased;
                changed = cancel_rx.changed() => {
                    match changed {
                        Ok(()) if *cancel_rx.borrow() => return Err(TransportError::Cancelled),
                        Ok(()) => {}
                        Err(_) => {
                            if *cancel_rx.borrow() {
                                return Err(TransportError::Cancelled);
                            }
                            return Ok(fut.await);
                        }
                    }
                }
                output = &mut fut => return Ok(output),
            }
        }
    }
}

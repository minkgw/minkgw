//! The request to stop: `SIGTERM` or `SIGINT`.

use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

/// Tells when the process was asked to stop, from [`StopSignal::install`] on.
///
/// As process 1 of a container, the dataplane gets no default action for these
/// signals: the kernel ignores them until there is a handler. One watcher serves
/// the startup and the drain, so no signal is lost in between.
#[derive(Clone, Debug)]
pub struct StopSignal(CancellationToken);

impl StopSignal {
    /// Install the handlers. They are in place when this returns.
    pub fn install() -> Result<Self, String> {
        let error = |e: std::io::Error| format!("failed to handle SIGTERM and SIGINT: {e}");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .map_err(error)?;
        let (mut term, mut int) = {
            let _runtime = runtime.enter();
            let term = signal(SignalKind::terminate()).map_err(error)?;
            (term, signal(SignalKind::interrupt()).map_err(error)?)
        };
        let requested = CancellationToken::new();
        let stop = Self(requested.clone());
        std::thread::spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            });
            requested.cancel();
        });
        Ok(stop)
    }

    /// A process that has been asked to stop already.
    #[cfg(test)]
    pub(crate) fn pending() -> Self {
        let requested = CancellationToken::new();
        requested.cancel();
        Self(requested)
    }

    pub fn is_requested(&self) -> bool {
        self.0.is_cancelled()
    }

    /// Wait for the request.
    pub async fn requested(self) {
        self.0.cancelled().await;
    }
}

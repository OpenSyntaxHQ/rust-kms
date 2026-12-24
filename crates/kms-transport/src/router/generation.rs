use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{ApiError, UnsealedServices};

const GENERATION_SLOTS: u32 = u16::MAX as u32;
const REQUEST_SLOTS: u32 = 64;

#[derive(Clone)]
pub(super) struct Access {
    // Drop the services before signalling that this holder has finished.
    services: Arc<UnsealedServices>,
    _permit: Arc<OwnedSemaphorePermit>,
}

impl Deref for Access {
    type Target = UnsealedServices;

    fn deref(&self) -> &Self::Target {
        &self.services
    }
}

pub(super) struct Generation {
    services: Arc<UnsealedServices>,
    active: Arc<Semaphore>,
}

impl Generation {
    pub(super) fn new(services: UnsealedServices) -> Self {
        Self {
            services: Arc::new(services),
            active: Arc::new(Semaphore::new(GENERATION_SLOTS as usize)),
        }
    }

    pub(super) fn access(&self) -> Result<Access, ApiError> {
        let permit = self
            .active
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::too_many_requests("generation admission limit reached"))?;
        Ok(Access {
            services: self.services.clone(),
            _permit: Arc::new(permit),
        })
    }

    // The caller must first remove this generation from the admission gate.
    pub(super) async fn drain(self) -> Arc<UnsealedServices> {
        let _idle = self.active.acquire_many(GENERATION_SLOTS).await;
        self.services
    }
}

pub(super) enum Phase {
    Sealed,
    Unsealing,
    Unsealed(Generation),
    Sealing,
}

pub(super) struct Status {
    pub(super) phase: Phase,
    pub(super) stopping: bool,
}

pub(super) struct Gate {
    pub(super) status: Mutex<Status>,
    requests: Arc<Semaphore>,
}

impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate").finish_non_exhaustive()
    }
}

impl Gate {
    pub(super) fn new(phase: Phase) -> Self {
        Self {
            status: Mutex::new(Status {
                phase,
                stopping: false,
            }),
            requests: Arc::new(Semaphore::new(REQUEST_SLOTS as usize)),
        }
    }

    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Status>, ApiError> {
        self.status
            .lock()
            .map_err(|_| ApiError::internal("service admission lock poisoned"))
    }

    pub(super) fn request(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        let status = self.lock()?;
        if status.stopping {
            return Err(ApiError::service_unavailable("KMS is stopping"));
        }
        self.requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::too_many_requests("operation admission limit reached"))
    }

    pub(super) async fn drain_requests(&self) {
        let _idle = self.requests.acquire_many(REQUEST_SLOTS).await;
    }

    pub(super) fn access(&self) -> Result<Access, ApiError> {
        let status = self.lock()?;
        match &status.phase {
            Phase::Unsealed(generation) if !status.stopping => generation.access(),
            _ => Err(ApiError::service_unavailable(
                "KMS services are unavailable",
            )),
        }
    }
}

pub(super) struct UnsealTransition<'a>(pub(super) &'a Gate);

impl Drop for UnsealTransition<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.status.lock()
            && matches!(state.phase, Phase::Unsealing)
        {
            state.phase = Phase::Sealed;
        }
    }
}

use std::sync::Arc;

use flamingo_verifier_enclave_types as enclave_types;
use flamingo_verifier_enclave_types::HealthRequest;

use crate::state::EnclaveState;

/// Reports whether the enclave can run a request: it needs a loaded release manifest, room in
/// its replay set, an Engine whose workers start and, if it bills, a caught-up billing state
/// (WIP-107 §4.8).
#[allow(clippy::unused_async, reason = "uniform async route interface")]
pub async fn handler(
    state: Arc<EnclaveState>,
    _: HealthRequest,
) -> Result<(), enclave_types::Error> {
    if state.release().is_none()
        || state.replay().is_full()
        || !state.engine().is_ready()
        || !state.billing().is_ready()
    {
        return Err(enclave_types::Error::NotReady);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use flamingo_verifier_enclave_types::{
        self as enclave_types, BillingUpdateRequest, HealthRequest,
    };

    use super::handler;
    use crate::{
        billing::BillingConfig,
        test_support::{UnusedBiometricEngine, loaded_billing_state, loaded_state},
    };

    const CONFIG: BillingConfig = BillingConfig {
        max_registrations: 1,
    };

    fn update(backfill_done: bool) -> BillingUpdateRequest {
        BillingUpdateRequest {
            seq: 0,
            ops: Vec::new(),
            backfill_done,
        }
    }

    #[tokio::test]
    async fn a_billing_enclave_is_ready_once_its_state_has_caught_up() {
        let state = loaded_billing_state(UnusedBiometricEngine, CONFIG);
        assert_eq!(
            handler(Arc::clone(&state), HealthRequest).await,
            Err(enclave_types::Error::NotReady)
        );
        state.billing().apply(&update(false), state.now()).unwrap();
        assert_eq!(
            handler(Arc::clone(&state), HealthRequest).await,
            Err(enclave_types::Error::NotReady)
        );
        state.billing().apply(&update(true), state.now()).unwrap();
        assert_eq!(handler(state, HealthRequest).await, Ok(()));
    }

    #[tokio::test]
    async fn an_enclave_without_billing_needs_no_billing_state() {
        assert_eq!(
            handler(loaded_state(UnusedBiometricEngine), HealthRequest).await,
            Ok(())
        );
    }

    struct NotReadyEngine;

    #[async_trait::async_trait]
    impl crate::biometric_engine::BiometricEngine for NotReadyEngine {
        async fn evaluate(
            &self,
            _: Vec<u8>,
            _: tokio::time::Instant,
        ) -> Result<crate::biometric_engine::Outcome, crate::biometric_engine::BiometricError>
        {
            unreachable!("health never runs the Engine")
        }

        fn is_ready(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn an_enclave_whose_engine_is_not_ready_is_not_ready() {
        assert_eq!(
            handler(loaded_state(NotReadyEngine), HealthRequest).await,
            Err(enclave_types::Error::NotReady)
        );
    }
}

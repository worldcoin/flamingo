//! [`ChainSource`] over JSON-RPC.

use std::{fmt, future::IntoFuture, time::Duration};

use alloy::{
    eips::BlockNumberOrTag,
    network::Ethereum,
    primitives::Address,
    providers::{Provider, RootProvider},
    rpc::{
        client::RpcClient,
        types::{Block, Filter, Log},
    },
    sol_types::SolEvent,
    transports::layers::RetryBackoffLayer,
};
use url::Url;
use world_id_primitives::rp::RpId;
use world_id_registries::world_id_billing::WorldIdBilling::{BilledRpUpdated, RegisteredForPeriod};

use crate::source::{BillingEvent, BlockRef, ChainLog, ChainSource, EventSet, SourceError};

/// Bound on each JSON-RPC call, including the transport's own rate-limit retries.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Rate-limit retries the transport makes before a call fails.
const RATE_LIMIT_RETRIES: u32 = 3;
const RATE_LIMIT_BACKOFF_MS: u64 = 200;
/// The compute-unit budget the transport paces rate-limit retries against.
const COMPUTE_UNITS_PER_SECOND: u64 = 330;

/// A JSON-RPC endpoint. `Debug` shows only its host: provider URLs often carry API keys.
#[derive(Clone, PartialEq, Eq)]
pub struct RpcUrl(pub Url);

impl fmt::Debug for RpcUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0.host_str().unwrap_or("?"))
    }
}

/// Reads the Billing Contract over one JSON-RPC endpoint; failover belongs in front of it.
pub struct RpcSource {
    provider: RootProvider<Ethereum>,
    url: RpcUrl,
    contract: Address,
}

/// Written by hand: the provider's own `Debug` prints the full URL.
impl fmt::Debug for RpcSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RpcSource")
            .field("url", &self.url)
            .field("contract", &self.contract)
            .finish_non_exhaustive()
    }
}

impl RpcSource {
    /// Reads the Billing Contract at `contract` over the HTTP endpoint `url`.
    #[must_use]
    pub fn new(url: RpcUrl, contract: Address) -> Self {
        let client = RpcClient::builder()
            .layer(RetryBackoffLayer::new(
                RATE_LIMIT_RETRIES,
                RATE_LIMIT_BACKOFF_MS,
                COMPUTE_UNITS_PER_SECOND,
            ))
            .http(url.0.clone());
        Self {
            provider: RootProvider::new(client),
            url,
            contract,
        }
    }
}

impl ChainSource for RpcSource {
    async fn chain_id(&self) -> Result<u64, SourceError> {
        guard("eth_chainId", self.provider.get_chain_id()).await
    }

    async fn contract_deployed(&self) -> Result<bool, SourceError> {
        let code = guard("eth_getCode", self.provider.get_code_at(self.contract)).await?;
        Ok(!code.is_empty())
    }

    async fn latest(&self) -> Result<BlockRef, SourceError> {
        guard(
            "eth_getBlockByNumber",
            self.provider.get_block_by_number(BlockNumberOrTag::Latest),
        )
        .await?
        .map(|block| block_ref(&block))
        .ok_or_else(|| SourceError::Malformed {
            method: "eth_getBlockByNumber",
            reason: "no latest block".to_owned(),
        })
    }

    async fn block(&self, number: u64) -> Result<Option<BlockRef>, SourceError> {
        Ok(guard(
            "eth_getBlockByNumber",
            self.provider
                .get_block_by_number(BlockNumberOrTag::Number(number)),
        )
        .await?
        .map(|block| block_ref(&block)))
    }

    async fn logs(
        &self,
        from: u64,
        to: u64,
        events: EventSet,
    ) -> Result<Vec<ChainLog>, SourceError> {
        let signatures = match events {
            EventSet::BilledRps => vec![BilledRpUpdated::SIGNATURE_HASH],
            EventSet::All => vec![
                BilledRpUpdated::SIGNATURE_HASH,
                RegisteredForPeriod::SIGNATURE_HASH,
            ],
        };
        let filter = Filter::new()
            .address(self.contract)
            .from_block(from)
            .to_block(to)
            .event_signature(signatures);
        let logs = guard("eth_getLogs", self.provider.get_logs(&filter)).await?;
        let mut decoded = logs.iter().map(chain_log).collect::<Result<Vec<_>, _>>()?;
        decoded.sort_by_key(|log| (log.block_number, log.log_index));
        Ok(decoded)
    }
}

/// Awaits `call` within [`CALL_TIMEOUT`].
async fn guard<T, E>(
    method: &'static str,
    call: impl IntoFuture<Output = Result<T, E>>,
) -> Result<T, SourceError>
where
    E: std::error::Error + Send + Sync + 'static,
{
    match tokio::time::timeout(CALL_TIMEOUT, call.into_future()).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(SourceError::Rpc {
            method,
            source: Box::new(error),
        }),
        Err(_) => Err(SourceError::Timeout { method }),
    }
}

fn block_ref(block: &Block) -> BlockRef {
    BlockRef {
        number: block.header.inner.number,
        hash: block.header.hash,
        parent_hash: block.header.inner.parent_hash,
        timestamp: block.header.inner.timestamp,
    }
}

fn chain_log(log: &Log) -> Result<ChainLog, SourceError> {
    let malformed = |reason: &str| SourceError::Malformed {
        method: "eth_getLogs",
        reason: reason.to_owned(),
    };
    let (Some(block_number), Some(block_hash), Some(log_index)) =
        (log.block_number, log.block_hash, log.log_index)
    else {
        return Err(malformed("a log without its block or index"));
    };
    let event = match log.topic0() {
        Some(&RegisteredForPeriod::SIGNATURE_HASH) => {
            let event = RegisteredForPeriod::decode_log(&log.inner)
                .map_err(|_| malformed("an undecodable RegisteredForPeriod log"))?
                .data;
            BillingEvent::Registered {
                rp_id: RpId::new(event.rpId),
                period_start: event.periodStart,
                period_end: event.periodEnd,
                nullifier: event.billingNullifier,
            }
        }
        Some(&BilledRpUpdated::SIGNATURE_HASH) => {
            let event = BilledRpUpdated::decode_log(&log.inner)
                .map_err(|_| malformed("an undecodable BilledRpUpdated log"))?
                .data;
            BillingEvent::BilledRpUpdated {
                rp_id: RpId::new(event.rpId),
                billed: event.billed,
            }
        }
        _ => return Err(malformed("a log of another event")),
    };
    Ok(ChainLog {
        block_number,
        block_hash,
        log_index,
        event,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::b256;

    /// `keccak256` of the event signatures in the Billing Contract's ABI.
    #[test]
    fn event_topics_match_the_contract() {
        assert_eq!(
            RegisteredForPeriod::SIGNATURE_HASH,
            b256!("97c93c146940645faff4338f47cea66ccecbc5daff5e6c6b697e79fe6435b526")
        );
        assert_eq!(
            RegisteredForPeriod::SIGNATURE,
            "RegisteredForPeriod(uint64,uint64,uint256,uint64)"
        );
        assert_eq!(BilledRpUpdated::SIGNATURE, "BilledRpUpdated(uint64,bool)");
    }

    #[test]
    fn debug_shows_only_the_endpoint_host() {
        let url = RpcUrl(
            "https://worldchain.example.com/v2/secret-key"
                .parse()
                .unwrap(),
        );
        assert_eq!(format!("{url:?}"), "worldchain.example.com");
        let source = format!("{:?}", RpcSource::new(url, Address::ZERO));
        assert!(source.contains("worldchain.example.com"));
        assert!(!source.contains("secret-key"));
    }
}

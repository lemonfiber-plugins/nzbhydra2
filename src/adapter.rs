//! What this adapter says it is, and the kit that serves its contracts.

use std::sync::Arc;

use lemonfiber_adapter_kit::{Kit, Readiness};
use lemonfiber_contract::adapter::{About, Release, Statement};
use lemonfiber_contract::capabilities::{indexer, owner};
use lemonfiber_contract::Spoken;

use crate::nzbhydra2::{indexing, owning, Nzbhydra2};

/// Where NZBHydra2 answers, by its service id and the port it listens on.
pub const ADDRESS: &str = "http://nzbhydra2:5076";

/// The upstream this adapter fronts, as its project names itself.
pub const UPSTREAM: &str = "NZBHydra2";

include!(concat!(env!("OUT_DIR"), "/fronted.rs"));

/// The minor of `owner.claim` this adapter knows every operation and field up to.
const OWNER_CLAIM_MINOR: u32 = 2;

/// The minor of `indexer.search` this adapter knows every operation and field up to.
const INDEXER_SEARCH_MINOR: u32 = 5;

/// Each contract this adapter speaks, without the operations it refuses whatever is asked.
const SPEAKS: &[Spoken] = &[
    owner::claim::speaking(OWNER_CLAIM_MINOR).without(owning::WITHHELD),
    indexer::search::speaking(INDEXER_SEARCH_MINOR).without(indexing::WITHHELD),
];

/// What this adapter states of itself: what it speaks and offers, and the release it supports.
fn statement() -> Statement {
    Statement {
        speaks: SPEAKS,
        upstream: UPSTREAM,
        releases: vec![Release {
            version: RELEASE.to_owned(),
            digest: DIGEST.to_owned(),
        }],
    }
}

/// What this adapter says it is.
#[must_use]
pub fn about() -> About {
    statement().about()
}

/// The contracts, served from `nzbhydra2` under `key`, ready while NZBHydra2 answers.
#[must_use]
pub fn kit(key: String, nzbhydra2: Arc<Nzbhydra2>) -> Kit {
    let asked = Arc::clone(&nzbhydra2);
    let ready: Readiness = Arc::new(move || {
        let asked = Arc::clone(&asked);
        Box::pin(async move { asked.answers().await })
    });
    Kit::new(key, statement())
        .ready_when(ready)
        .serving(owner::claim::served(Arc::clone(&nzbhydra2)))
        .serving(indexer::search::served(nzbhydra2))
}

#[cfg(test)]
mod tests;

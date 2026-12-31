//! Who holds NZBHydra2, and claiming it: authentication turned on for the administrator
//! lemonfiber minted, every part guarded, and the service restarted so it takes effect.

use async_trait::async_trait;
use lemonfiber_contract::capabilities::owner::claim;
use lemonfiber_contract::Reasoned;
use lemonfiber_ports::http::Method;
use lemonfiber_ports::service::{Claim, Failure, Owner, Ownership, Unheld};
use serde::Deserialize;
use serde_json::Value;

use super::{held_users, Nzbhydra2, CONFIG};

const BASIC: &str = "BASIC";

const RESTRICTED: [&str; 5] = [
    "restrictAdmin",
    "restrictSearch",
    "restrictStats",
    "restrictDetailsDl",
    "restrictIndexerSelection",
];

const NO_AUTH_SECTION: &str = "NZBHydra2's configuration holds no authentication section";

const UNTAKEN: &str = "NZBHydra2 did not take its guarded configuration";

/// The reasons NZBHydra2 gives for a setting of the operator's it takes no configuration with.
const KNOWN: &[&str] = &[
    "The JVM memory must be set to at least 128",
    "Please either delete the value for \"Keep history for\" or set it to a positive value.",
    "Please either delete the value for \"Keep stats for\" or set it to a positive value.",
    "Please set the time to keep stats to a value not higher than the time to keep history.",
    "Duplicate indexer names found",
];

const OWN_ADMINISTRATOR: &str =
    "NZBHydra2 is claimed for the administrator lemonfiber minted, against no outside account";

/// Each operation of `owner.claim` this adapter refuses whatever is asked.
pub(crate) const WITHHELD: &[Reasoned] = &[
    Reasoned {
        operation: claim::claimed_by::OPERATION,
        why: OWN_ADMINISTRATOR,
    },
    Reasoned {
        operation: claim::opt_out::OPERATION,
        why: OWN_ADMINISTRATOR,
    },
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Saved {
    ok: bool,
    #[serde(default)]
    error_messages: Vec<String>,
}

impl Nzbhydra2 {
    async fn guard(&self, mut config: Value) -> Result<(), Failure> {
        let (username, password) = self.admin()?;
        let auth = config
            .get_mut("auth")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| self.endpoint.refused_itself(NO_AUTH_SECTION))?;
        auth.insert("authType".to_owned(), Value::from(BASIC));
        for restricted in RESTRICTED {
            auth.insert(restricted.to_owned(), Value::Bool(true));
        }
        auth.insert(
            "users".to_owned(),
            serde_json::json!([{
                "username": &username,
                "password": &password,
                "maySeeAdmin": true,
                "maySeeStats": true,
                "maySeeDetailsDl": true,
                "showIndexerSelection": true,
            }]),
        );
        let response = self
            .endpoint
            .send(&self.request(Method::Put, CONFIG, None, Some(config.to_string())))
            .await?;
        if !response.is_success() {
            return Err(self.unsaid(&response));
        }
        let saved: Saved = self.endpoint.decode(
            &response,
            "what NZBHydra2 made of its guarded configuration could not be read",
        )?;
        if saved.ok {
            self.signing.given(&[&username, &password]);
            return Ok(());
        }
        Err(self
            .endpoint
            .refused_for(UNTAKEN, &saved.error_messages.join("; "), KNOWN))
    }
}

#[async_trait]
impl Ownership for Nzbhydra2 {
    async fn owner(&self) -> Result<Owner, Failure> {
        if !self.access().await? {
            return Ok(Owner::Open);
        }
        let exposed = self.configuration().await?;
        if exposed.is_success() {
            let config: Value = self
                .endpoint
                .decode(&exposed, "NZBHydra2's configuration could not be read")?;
            let (username, _) = self.admin()?;
            return Ok(if held_users(&config) == [username.as_str()] {
                Owner::Settling
            } else {
                Owner::Theirs
            });
        }
        if !matches!(exposed.status, 401 | 403) {
            return Err(self.endpoint.refusal(&exposed));
        }
        match self.as_admin(Method::Get, CONFIG, None).await {
            Ok(ours) if matches!(ours.status, 401 | 403) => Ok(Owner::Theirs),
            Ok(ours) if ours.is_success() => Ok(Owner::Ours),
            Ok(ours) => Err(self.unsaid(&ours)),
            Err(failure) if failure.is_unauthorised() => Ok(Owner::Theirs),
            Err(failure) => Err(failure),
        }
    }

    async fn claim(&self) -> Result<Claim, Failure> {
        let held = match self.owner().await? {
            Owner::Open => {
                let unguarded = self.configuration().await?;
                let config: Value = self
                    .endpoint
                    .decode(&unguarded, "NZBHydra2's configuration could not be read")?;
                self.guard(config).await?;
                self.restart().await?;
                Owner::Settling
            }
            Owner::Settling => {
                self.restart().await?;
                Owner::Settling
            }
            held => held,
        };
        Ok(Claim::Held(held))
    }

    async fn claimed_by(&self) -> Result<Option<String>, Failure> {
        Err(Failure::withheld())
    }

    async fn opt_out(&self) -> Result<Vec<Unheld>, Failure> {
        Err(Failure::withheld())
    }
}

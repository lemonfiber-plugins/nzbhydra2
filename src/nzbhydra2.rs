//! NZBHydra2, the Usenet indexer aggregator, asked through its own API with the
//! administrator lemonfiber minted for this adapter.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use lemonfiber_adapter_kit::credential::AccountHolding;
use lemonfiber_adapter_kit::endpoint::Endpoint;
use lemonfiber_adapter_kit::signing::{CountedBy, Judged, Limits, Signing};
use lemonfiber_ports::http::{Http, Method, Request, Response, JSON};
use lemonfiber_ports::service::Failure;
use serde::Deserialize;
use serde_json::Value;

pub(crate) mod indexing;
pub(crate) mod owning;

/// What every failure is blamed on.
pub const SERVICE: &str = "nzbhydra2";

const ACCESS: &str = "/internalapi/userinfos";

const CONFIG: &str = "/internalapi/config";

const RESTART: &str = "/internalapi/control/restart";

const AUTHORIZATION: &str = "Authorization";

const CONTENT_TYPE: &str = "Content-Type";

/// What NZBHydra2 answers a wrong account with, and any account while it blocks the address.
const REFUSED: u16 = 401;

/// NZBHydra2 blocks an address for a day once it counted five wrong sign-ins for it, and then
/// answers the right account as a wrong one.
const LIMITS: Limits = Limits {
    shuts_out_at: 5,
    counted_by: CountedBy::WhoeverAsks,
    counts_for: Some(Duration::from_secs(25 * 60 * 60)),
    forgets_once_taken: false,
    at_once: 3,
    shut_for: Duration::ZERO,
    rates: &[],
};

const NO_CREDENTIAL: &str = "this adapter holds no administrator for NZBHydra2";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Access {
    auth_configured: bool,
}

/// A client for one NZBHydra2, presenting the administrator `account`
/// supplies wherever a call is made as that administrator.
pub struct Nzbhydra2 {
    endpoint: Endpoint,
    account: Arc<dyn AccountHolding>,
    signing: Signing,
}

impl Nzbhydra2 {
    /// The NZBHydra2 reached at `base` over `http`, asked as the administrator `account` supplies.
    #[must_use]
    pub fn new(
        http: Arc<dyn Http>,
        base: impl Into<String>,
        account: Arc<dyn AccountHolding>,
    ) -> Self {
        Self {
            endpoint: Endpoint::new(http, base, SERVICE),
            account,
            signing: Signing::new(LIMITS),
        }
    }

    /// Whether NZBHydra2 answers how it is guarded, which it answers to anybody.
    pub async fn answers(&self) -> bool {
        self.guarding()
            .await
            .is_ok_and(|response| response.is_success())
    }

    /// What NZBHydra2 answers of how it is guarded; where it does not answer, an account it
    /// refused may be presented to it again.
    async fn guarding(&self) -> Result<Response, Failure> {
        self.endpoint
            .send(&self.request(Method::Get, ACCESS, None, None))
            .await
            .inspect_err(|_| self.signing.away())
    }

    fn admin(&self) -> Result<(String, String), Failure> {
        self.account
            .account()
            .map(|account| (account.username, account.password))
            .map_err(|why| self.endpoint.refused(&format!("{NO_CREDENTIAL}: {why}")))
    }

    fn request(
        &self,
        method: Method,
        path: &str,
        presenting: Option<String>,
        body: Option<String>,
    ) -> Request {
        let mut headers = Vec::new();
        if let Some(presented) = presenting {
            headers.push((AUTHORIZATION.to_owned(), presented));
        }
        if body.is_some() {
            headers.push((CONTENT_TYPE.to_owned(), JSON.to_owned()));
        }
        Request {
            method,
            url: self.endpoint.url(path),
            headers,
            body,
            pinned: None,
            deadline: None,
        }
    }

    async fn access(&self) -> Result<bool, Failure> {
        let response = self.guarding().await?;
        let access: Access = self
            .endpoint
            .decode(&response, "how NZBHydra2 is guarded could not be read")?;
        Ok(access.auth_configured)
    }

    /// What NZBHydra2 answers of its configuration to a caller presenting nothing.
    async fn configuration(&self) -> Result<Response, Failure> {
        self.endpoint
            .send(&self.request(Method::Get, CONFIG, None, None))
            .await
    }

    /// What NZBHydra2 answers the administrator, not asked where it refused that account
    /// before.
    async fn as_admin(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<Response, Failure> {
        let (username, password) = self.admin()?;
        let request = self.request(method, path, Some(basic(&username, &password)), body);
        self.signing
            .presenting(
                &[&username, &password],
                self.endpoint.send(&request),
                judged,
            )
            .await
            .map_err(|held| self.endpoint.held(held))?
    }

    async fn read_as_admin<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        what: &str,
    ) -> Result<T, Failure> {
        let response = self.as_admin(method, path, body).await?;
        if !response.is_success() {
            return Err(self.unsaid(&response));
        }
        self.endpoint.decode(&response, what)
    }

    /// What `response` amounts to, by its status alone: it answers a request that carried
    /// the account, which what it says may repeat.
    fn unsaid(&self, response: &Response) -> Failure {
        self.endpoint.refusal(&Response {
            status: response.status,
            headers: Vec::new(),
            body: String::new(),
        })
    }

    async fn restart(&self) -> Result<(), Failure> {
        let response = self
            .endpoint
            .send(&self.request(Method::Get, RESTART, None, None))
            .await?;
        self.endpoint.expect_success(&response)
    }
}

/// The account as HTTP's basic authentication presents it.
fn basic(username: &str, password: &str) -> String {
    let pair = format!("{username}:{password}");
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )
}

/// What `answer` says of the account the request presented.
fn judged(answer: &Result<Response, Failure>) -> Judged {
    match answer {
        Err(_) => Judged::Away,
        Ok(response) if response.status == REFUSED => Judged::Refused,
        Ok(response) if response.is_success() => Judged::Taken,
        Ok(_) => Judged::Nothing,
    }
}

fn held_users(config: &Value) -> Vec<&str> {
    config
        .pointer("/auth/users")
        .and_then(Value::as_array)
        .map(|users| {
            users
                .iter()
                .filter_map(|user| user.get("username").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;

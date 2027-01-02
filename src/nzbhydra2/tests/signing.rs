use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use async_trait::async_trait;
use lemonfiber_adapter_kit::credential::{Account, AccountHolding};
use lemonfiber_fixtures::http::{Answer, Fake};
use lemonfiber_ports::http::{Http, Request, Response, Unreachable};
use lemonfiber_ports::service::{Failure, Indexers as _, Owner, Ownership as _};

use super::{
    a_password, authorization, nzbhydra2, presented, GUARDED, OPEN, UNGUARDED_CONFIG, USERNAME,
};
use crate::nzbhydra2::{Nzbhydra2, ACCESS};

/// The wrong sign-ins NZBHydra2 blocks an address at.
const BLOCKS_AT: usize = 5;

/// How often the adapter is asked while it holds a wrong account.
const ASKED: usize = 20;

/// An NZBHydra2 guarded for the tests' administrator, which blocks whoever asks as the real
/// one does.
#[derive(Default)]
struct Guarded {
    wrong: AtomicUsize,
    is_away: AtomicBool,
}

impl Guarded {
    fn wrong(&self) -> usize {
        self.wrong.load(Ordering::SeqCst)
    }
}

fn answering(status: u16, body: &str) -> Response {
    Response {
        status,
        headers: Vec::new(),
        body: body.to_owned(),
    }
}

#[async_trait]
impl Http for Guarded {
    async fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        if self.is_away.load(Ordering::SeqCst) {
            return Err(Unreachable::once(&request.url, "connection refused"));
        }
        if request.url.ends_with(ACCESS) {
            return Ok(answering(200, GUARDED));
        }
        let Some(account) = authorization(request) else {
            return Ok(answering(401, ""));
        };
        if self.wrong() >= BLOCKS_AT {
            return Ok(answering(401, ""));
        }
        if account == presented() {
            return Ok(answering(200, "{}"));
        }
        self.wrong.fetch_add(1, Ordering::SeqCst);
        Ok(answering(401, ""))
    }
}

/// An account that is written over, as the core writes over the one it handed out.
struct HandedOver(Mutex<Account>);

impl HandedOver {
    fn holding(password: &str) -> Arc<Self> {
        Arc::new(Self(Mutex::new(administrator(password))))
    }

    fn over(&self, password: &str) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = administrator(password);
    }
}

impl AccountHolding for HandedOver {
    fn account(&self) -> Result<Account, String> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone())
    }
}

fn administrator(password: &str) -> Account {
    Account {
        username: USERNAME.to_owned(),
        password: password.to_owned(),
    }
}

/// A password that is not the tests' administrator's.
fn a_wrong_password() -> String {
    a_password().chars().rev().collect()
}

fn adapter(guarded: &Arc<Guarded>, held: &Arc<HandedOver>) -> Nzbhydra2 {
    Nzbhydra2::new(guarded.clone(), "http://nzbhydra2:5076", held.clone())
}

#[tokio::test]
async fn an_account_nzbhydra2_refused_is_presented_once_however_often_it_is_asked_for() {
    let guarded = Arc::new(Guarded::default());
    let adapter = adapter(&guarded, &HandedOver::holding(&a_wrong_password()));
    for _ in 0..ASKED {
        assert_eq!(adapter.owner().await.ok(), Some(Owner::Theirs));
    }
    assert_eq!(guarded.wrong(), 1);
}

#[tokio::test]
async fn the_right_account_is_taken_after_twenty_asks_with_a_wrong_one() {
    let guarded = Arc::new(Guarded::default());
    let held = HandedOver::holding(&a_wrong_password());
    let adapter = adapter(&guarded, &held);
    for _ in 0..ASKED {
        assert_eq!(adapter.owner().await.ok(), Some(Owner::Theirs));
        guarded.is_away.store(true, Ordering::SeqCst);
        assert!(!adapter.answers().await);
        guarded.is_away.store(false, Ordering::SeqCst);
    }
    assert!((2..BLOCKS_AT).contains(&guarded.wrong()));
    held.over(&a_password());
    assert_eq!(adapter.owner().await.ok(), Some(Owner::Ours));
}

#[tokio::test]
async fn a_refusal_from_memory_says_it_is_one() {
    let guarded = Arc::new(Guarded::default());
    let adapter = adapter(&guarded, &HandedOver::holding(&a_wrong_password()));
    assert!(matches!(
        adapter.indexers(SystemTime::UNIX_EPOCH).await,
        Err(Failure::Unauthorised { .. })
    ));
    assert!(matches!(
        adapter.indexers(SystemTime::UNIX_EPOCH).await,
        Err(Failure::Remembered { .. })
    ));
}

#[tokio::test]
async fn an_account_nzbhydra2_was_just_given_is_presented_again() {
    let fake = Fake::in_turn(vec![
        Answer::reply(200, GUARDED),
        Answer::reply(401, ""),
        Answer::reply(401, ""),
        Answer::reply(200, OPEN),
        Answer::reply(200, UNGUARDED_CONFIG),
        Answer::reply(200, r#"{"ok":true}"#),
        Answer::reply(200, ""),
        Answer::reply(200, GUARDED),
        Answer::reply(401, ""),
        Answer::reply(200, "{}"),
    ]);
    let adapter = nzbhydra2(&fake);
    assert_eq!(adapter.owner().await.ok(), Some(Owner::Theirs));
    assert!(adapter.claim().await.is_ok());
    assert_eq!(adapter.owner().await.ok(), Some(Owner::Ours));
}

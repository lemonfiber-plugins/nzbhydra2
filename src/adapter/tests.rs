use std::sync::Arc;

use axum::http::StatusCode;
use lemonfiber_adapter_kit::credential::Account;
use lemonfiber_adapter_kit::testing::{answers_under_its_key_alone, asked, unborne, KEY};
use lemonfiber_adapter_kit::Kit;
use lemonfiber_contract::adapter::ready_path;
use lemonfiber_contract::wire::Kind;
use lemonfiber_contract::Refusal;
use lemonfiber_fixtures::http::{Answer, Fake};

use super::{about, kit, ADDRESS, DIGEST, RELEASE, SPEAKS, UPSTREAM};
use crate::nzbhydra2::Nzbhydra2;

fn in_front_of(fake: &Arc<Fake>) -> Kit {
    let nzbhydra2 = Nzbhydra2::new(
        fake.clone(),
        ADDRESS,
        Arc::new(Account {
            username: ('a'..='h').collect(),
            password: ('i'..='x').collect(),
        }),
    );
    kit(KEY.to_owned(), Arc::new(nzbhydra2))
}

async fn answered_by(fake: &Arc<Fake>, method: &str, path: &str) -> (StatusCode, Vec<u8>) {
    asked(in_front_of(fake).router(), method, path, Some(KEY), "{}").await
}

fn refusal_of(body: &[u8]) -> Option<Refusal> {
    serde_json::from_slice(body).ok()
}

#[test]
fn it_speaks_the_claim_and_the_indexer_contracts_and_names_the_release_its_recordings_were_taken_from(
) {
    let said = about();
    assert_eq!(said.speaks, ["owner.claim@1.2", "indexer.search@1.5"]);
    assert_eq!(said.upstream, UPSTREAM);
    assert_eq!(
        said.releases
            .iter()
            .map(|release| (release.version.as_str(), release.digest.as_str()))
            .collect::<Vec<_>>(),
        [(RELEASE, DIGEST)]
    );
}

#[tokio::test]
async fn it_answers_every_operation_it_says_it_offers_and_no_other() {
    assert_eq!(
        unborne(&in_front_of(&Fake::silent()), &[]).await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn it_answers_under_the_plugin_s_key_alone() {
    answers_under_its_key_alone(|| in_front_of(&Fake::silent()).router(), &about()).await;
}

#[tokio::test]
async fn an_unreachable_nzbhydra2_is_answered_as_not_answering() {
    let (status, body) =
        answered_by(&Fake::silent(), "POST", "/lemonfiber/owner.claim/v1/owner").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        refusal_of(&body).map(|refusal| refusal.kind),
        Some(Kind::Unavailable)
    );
}

#[tokio::test]
async fn what_nzbhydra2_has_no_equivalent_for_is_answered_unsupported() {
    let mut refused = Vec::new();
    for spoken in SPEAKS {
        for withheld in spoken.withheld {
            let fake = Fake::silent();
            let operation = withheld.operation.operation;
            let path = format!("/lemonfiber/{}/v1/{operation}", spoken.capability);
            let (_, body) = answered_by(&fake, "POST", &path).await;
            assert_eq!(
                refusal_of(&body).map(|refusal| (refusal.kind, refusal.detail)),
                Some((Kind::Unsupported, withheld.why.to_owned())),
                "{operation}"
            );
            assert!(fake.requests().is_empty(), "{operation}");
            refused.push(operation);
        }
    }
    assert_eq!(
        refused,
        [
            "claimed_by",
            "opt_out",
            "register_application",
            "applications",
            "test_application",
            "rekey_application",
            "aggregators",
            "add_aggregator",
            "proxies",
            "add_proxy",
            "feeds",
            "add_indexer",
            "remove_indexer",
        ]
    );
}

#[tokio::test]
async fn it_is_ready_while_nzbhydra2_says_how_it_is_guarded() {
    let up = Fake::always(Answer::reply(200, r#"{"authConfigured":false}"#));
    let (status, body) = answered_by(&up, "GET", &ready_path()).await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, b"true".as_slice())
    );
    assert!(up
        .requests()
        .iter()
        .all(|asked| asked.url == "http://nzbhydra2:5076/internalapi/userinfos"));
    for down in [Fake::silent(), Fake::always(Answer::reply(503, ""))] {
        let (status, body) = answered_by(&down, "GET", &ready_path()).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::OK, b"false".as_slice())
        );
    }
}

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

// The mock keeps one metadata map for all keyspaces, so the keys of the tests
// differ between the record kinds.

use chrono::Duration;
use openstack_keystone_distributed_storage::mock::MockStorage;
use serde_json::json;

use super::*;

fn idp(
    id: &str,
    domain: Option<&str>,
    issuer: Option<&str>,
    enabled: bool,
) -> IdentityProviderCreate {
    IdentityProviderCreate {
        id: Some(id.into()),
        name: format!("name-{id}"),
        domain_id: domain.map(Into::into),
        enabled,
        bound_issuer: issuer.map(Into::into),
        ..Default::default()
    }
}

fn auth_state(state: &str, expires_at: DateTime<Utc>) -> AuthState {
    AuthState {
        expires_at,
        idp_id: "idp".into(),
        nonce: "nonce".into(),
        pkce_verifier: "verifier".into(),
        redirect_uri: "https://example.com/cb".into(),
        scope: None,
        state: state.into(),
    }
}

fn is_conflict<T: std::fmt::Debug>(res: Result<T, FederationProviderError>) -> bool {
    matches!(res, Err(FederationProviderError::Conflict(_)))
}

#[tokio::test]
async fn identity_provider_roundtrip_keeps_every_field() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_idp_impl(
        &storage,
        IdentityProviderCreate {
            allowed_redirect_uris: Some(vec!["https://a".into(), "https://b".into()]),
            default_mapping_name: Some("map".into()),
            jwks_url: Some("https://jwks".into()),
            jwt_validation_pubkeys: Some(vec!["key".into()]),
            oidc_client_id: Some("client".into()),
            oidc_client_secret: Some(SecretString::from("s3cret")),
            oidc_discovery_url: Some("https://discovery".into()),
            oidc_response_mode: Some("form_post".into()),
            oidc_response_types: Some(vec!["code".into()]),
            oidc_scopes: Some(vec!["openid".into(), "email".into()]),
            provider_config: Some(json!({"a": {"b": [1, 2]}})),
            ..idp("idp1", Some("d1"), Some("https://issuer"), true)
        },
    )
    .await
    .unwrap();
    assert_eq!(created.id, "idp1");
    assert_eq!(
        created
            .oidc_client_secret
            .as_ref()
            .map(|s| s.expose_secret()),
        Some("s3cret")
    );

    let found = RaftBackend::get_idp(&storage, "idp1")
        .await
        .unwrap()
        .unwrap();
    let found = found.data.to_identity_provider().unwrap();
    assert_eq!(found.name, "name-idp1");
    assert_eq!(found.domain_id.as_deref(), Some("d1"));
    assert!(found.enabled);
    assert_eq!(found.bound_issuer.as_deref(), Some("https://issuer"));
    assert_eq!(found.default_mapping_name.as_deref(), Some("map"));
    assert_eq!(found.jwks_url.as_deref(), Some("https://jwks"));
    assert_eq!(found.jwt_validation_pubkeys, Some(vec!["key".into()]));
    assert_eq!(found.oidc_client_id.as_deref(), Some("client"));
    assert_eq!(
        found.oidc_client_secret.as_ref().map(|s| s.expose_secret()),
        Some("s3cret")
    );
    assert_eq!(
        found.oidc_discovery_url.as_deref(),
        Some("https://discovery")
    );
    assert_eq!(found.oidc_response_mode.as_deref(), Some("form_post"));
    assert_eq!(found.oidc_response_types, Some(vec!["code".into()]));
    assert_eq!(
        found.oidc_scopes,
        Some(vec!["openid".into(), "email".into()])
    );
    assert_eq!(
        found.allowed_redirect_uris,
        Some(vec!["https://a".into(), "https://b".into()])
    );
    assert_eq!(found.provider_config, Some(json!({"a": {"b": [1, 2]}})));
}

#[tokio::test]
async fn empty_lists_read_as_unset() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_idp_impl(
        &storage,
        IdentityProviderCreate {
            oidc_scopes: Some(Vec::new()),
            allowed_redirect_uris: Some(Vec::new()),
            ..idp("idp1", None, None, true)
        },
    )
    .await
    .unwrap();
    assert_eq!(created.oidc_scopes, None);
    assert_eq!(created.allowed_redirect_uris, None);
}

#[tokio::test]
async fn the_records_with_secrets_are_stored_in_the_secret_tier() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", None, None, true))
        .await
        .unwrap();
    RaftBackend::create_state_impl(&storage, auth_state("st1", Utc::now()))
        .await
        .unwrap();
    let idp = storage
        .get_by_key(b"idp1", Some(IDP_KEYSPACE))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(idp.metadata.tier, DataTier::Secret);
    let state = storage
        .get_by_key(b"st1", Some(AUTH_STATE_KEYSPACE))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.metadata.tier, DataTier::Secret);
}

#[tokio::test]
async fn duplicate_id_conflicts() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", None, None, true))
        .await
        .unwrap();
    assert!(is_conflict(
        RaftBackend::create_idp_impl(&storage, idp("idp1", None, None, true)).await
    ));
}

#[tokio::test]
async fn one_enabled_provider_per_issuer_and_scope() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", Some("d1"), Some("iss"), true))
        .await
        .unwrap();
    // The same issuer in the same domain.
    assert!(is_conflict(
        RaftBackend::create_idp_impl(&storage, idp("idp2", Some("d1"), Some("iss"), true)).await
    ));
    // Another domain, global, another issuer, a disabled one, none.
    for (id, domain, issuer, enabled) in [
        ("idp3", Some("d2"), Some("iss"), true),
        ("idp4", None, Some("iss"), true),
        ("idp5", Some("d1"), Some("other"), true),
        ("idp6", Some("d1"), Some("iss"), false),
        ("idp7", Some("d1"), None, true),
    ] {
        RaftBackend::create_idp_impl(&storage, idp(id, domain, issuer, enabled))
            .await
            .unwrap();
    }
    // A global issuer is not a domain whose ID looks like it.
    RaftBackend::create_idp_impl(&storage, idp("idp8", Some("g"), Some("iss"), true))
        .await
        .unwrap();
}

#[tokio::test]
async fn enabling_and_changing_the_issuer_is_guarded() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", None, Some("iss"), true))
        .await
        .unwrap();
    RaftBackend::create_idp_impl(&storage, idp("idp2", None, Some("iss"), false))
        .await
        .unwrap();
    // Enabling a second one on the issuer fails ...
    assert!(is_conflict(
        RaftBackend::update_idp_impl(
            &storage,
            "idp2",
            IdentityProviderUpdate {
                enabled: Some(true),
                ..Default::default()
            }
        )
        .await
    ));
    // ... until the first one is disabled.
    RaftBackend::update_idp_impl(
        &storage,
        "idp1",
        IdentityProviderUpdate {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let enabled = RaftBackend::update_idp_impl(
        &storage,
        "idp2",
        IdentityProviderUpdate {
            enabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(enabled.enabled);
    // Moving the issuer frees the old one and takes the new one.
    RaftBackend::update_idp_impl(
        &storage,
        "idp2",
        IdentityProviderUpdate {
            bound_issuer: Some(Some("moved".into())),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    RaftBackend::update_idp_impl(
        &storage,
        "idp1",
        IdentityProviderUpdate {
            enabled: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    RaftBackend::create_idp_impl(&storage, idp("idp3", None, Some("fresh"), true))
        .await
        .unwrap();
    assert!(is_conflict(
        RaftBackend::update_idp_impl(
            &storage,
            "idp3",
            IdentityProviderUpdate {
                bound_issuer: Some(Some("moved".into())),
                ..Default::default()
            }
        )
        .await
    ));
}

#[tokio::test]
async fn an_update_that_leaves_the_issuer_alone_is_not_blocked() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", None, Some("iss"), true))
        .await
        .unwrap();
    let updated = RaftBackend::update_idp_impl(
        &storage,
        "idp1",
        IdentityProviderUpdate {
            name: Some("renamed".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(updated.name, "renamed");
    assert_eq!(updated.bound_issuer.as_deref(), Some("iss"));
}

#[tokio::test]
async fn update_sets_clears_and_keeps_fields() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(
        &storage,
        IdentityProviderCreate {
            oidc_client_id: Some("client".into()),
            oidc_client_secret: Some(SecretString::from("old")),
            oidc_scopes: Some(vec!["openid".into()]),
            provider_config: Some(json!({"a": 1})),
            ..idp("idp1", None, None, true)
        },
    )
    .await
    .unwrap();
    let updated = RaftBackend::update_idp_impl(
        &storage,
        "idp1",
        IdentityProviderUpdate {
            oidc_client_secret: Some(Some(SecretString::from("new"))),
            oidc_scopes: Some(None),
            provider_config: Some(Some(json!({"b": 2}))),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        updated
            .oidc_client_secret
            .as_ref()
            .map(|s| s.expose_secret()),
        Some("new")
    );
    assert_eq!(updated.oidc_scopes, None);
    assert_eq!(updated.provider_config, Some(json!({"b": 2})));
    // Untouched.
    assert_eq!(updated.oidc_client_id.as_deref(), Some("client"));
    assert_eq!(updated.name, "name-idp1");

    let cleared = RaftBackend::update_idp_impl(
        &storage,
        "idp1",
        IdentityProviderUpdate {
            oidc_client_secret: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(cleared.oidc_client_secret.is_none());
    // The write kept the tier.
    let stored = storage
        .get_by_key(b"idp1", Some(IDP_KEYSPACE))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.metadata.tier, DataTier::Secret);
    assert_eq!(stored.metadata.revision, 2);
}

#[tokio::test]
async fn update_and_delete_of_a_missing_provider_are_not_found() {
    let storage = MockStorage::default();
    assert!(matches!(
        RaftBackend::update_idp_impl(&storage, "nope", Default::default()).await,
        Err(FederationProviderError::IdentityProviderNotFound(id)) if id == "nope"
    ));
    assert!(matches!(
        RaftBackend::delete_idp_impl(&storage, "nope").await,
        Err(FederationProviderError::IdentityProviderNotFound(id)) if id == "nope"
    ));
}

#[tokio::test]
async fn delete_frees_the_issuer() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", Some("d1"), Some("iss"), true))
        .await
        .unwrap();
    RaftBackend::delete_idp_impl(&storage, "idp1")
        .await
        .unwrap();
    assert!(
        RaftBackend::get_idp(&storage, "idp1")
            .await
            .unwrap()
            .is_none()
    );
    RaftBackend::create_idp_impl(&storage, idp("idp2", Some("d1"), Some("iss"), true))
        .await
        .unwrap();
    // Deleting a disabled provider leaves the entry of the enabled one.
    RaftBackend::create_idp_impl(&storage, idp("idp3", Some("d1"), Some("iss"), false))
        .await
        .unwrap();
    RaftBackend::delete_idp_impl(&storage, "idp3")
        .await
        .unwrap();
    assert!(is_conflict(
        RaftBackend::create_idp_impl(&storage, idp("idp4", Some("d1"), Some("iss"), true)).await
    ));
}

#[tokio::test]
async fn a_provider_never_releases_an_issuer_it_does_not_own() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", Some("d1"), Some("iss"), true))
        .await
        .unwrap();
    // Drift: the guard of the issuer points at another provider.
    let key = issuer_key(Some("d1"), "iss");
    let guard = storage
        .get_by_key(key.as_bytes(), Some(ISSUER_KEYSPACE))
        .await
        .unwrap()
        .unwrap();
    storage
        .transaction(vec![
            Mutation::set(
                key.clone(),
                "other".to_string(),
                guard.metadata.new_revision(),
                Some(ISSUER_KEYSPACE),
                Some(guard.metadata.revision),
            )
            .unwrap(),
        ])
        .await
        .unwrap();

    // Disabling and deleting idp1 leaves the guard of the other owner.
    RaftBackend::update_idp_impl(
        &storage,
        "idp1",
        IdentityProviderUpdate {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    RaftBackend::delete_idp_impl(&storage, "idp1")
        .await
        .unwrap();
    let guard = storage
        .get_by_key(key.as_bytes(), Some(ISSUER_KEYSPACE))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(guard.try_deserialize::<String>().unwrap().data, "other");
    assert!(is_conflict(
        RaftBackend::create_idp_impl(&storage, idp("idp2", Some("d1"), Some("iss"), true)).await
    ));
}

#[tokio::test]
async fn a_failed_delete_is_not_found_only_when_the_provider_is_gone() {
    let storage = MockStorage::default();
    RaftBackend::create_idp_impl(&storage, idp("idp1", Some("d1"), Some("iss"), true))
        .await
        .unwrap();
    let conflict = || FederationProviderError::Conflict("raced".into());

    // Still there: the caller must not be told it is gone.
    assert!(matches!(
        RaftBackend::after_failed_delete(&storage, "idp1", conflict())
            .await
            .unwrap(),
        FederationProviderError::Conflict(_)
    ));
    // Other failures pass through.
    assert!(matches!(
        RaftBackend::after_failed_delete(
            &storage,
            "idp1",
            FederationProviderError::Driver("x".into())
        )
        .await
        .unwrap(),
        FederationProviderError::Driver(_)
    ));
    RaftBackend::delete_idp_impl(&storage, "idp1")
        .await
        .unwrap();
    // Gone: NotFound.
    assert!(matches!(
        RaftBackend::after_failed_delete(&storage, "idp1", conflict())
            .await
            .unwrap(),
        FederationProviderError::IdentityProviderNotFound(id) if id == "idp1"
    ));
}

#[tokio::test]
async fn records_written_before_a_field_was_added_still_decode() {
    // The layout of an older release: no trailing `provider_config`.
    #[derive(Serialize)]
    struct OldIdpRecord {
        allowed_redirect_uris: Option<Vec<String>>,
        bound_issuer: Option<String>,
        default_mapping_name: Option<String>,
        domain_id: Option<String>,
        enabled: bool,
        id: String,
        jwks_url: Option<String>,
        jwt_validation_pubkeys: Option<Vec<String>>,
        name: String,
        oidc_client_id: Option<String>,
        oidc_client_secret: Option<String>,
        oidc_discovery_url: Option<String>,
        oidc_response_mode: Option<String>,
        oidc_response_types: Option<Vec<String>>,
        oidc_scopes: Option<Vec<String>>,
    }
    let old = OldIdpRecord {
        allowed_redirect_uris: None,
        bound_issuer: Some("iss".into()),
        default_mapping_name: None,
        domain_id: None,
        enabled: true,
        id: "old".into(),
        jwks_url: None,
        jwt_validation_pubkeys: None,
        name: "old".into(),
        oidc_client_id: None,
        oidc_client_secret: None,
        oidc_discovery_url: None,
        oidc_response_mode: None,
        oidc_response_types: None,
        oidc_scopes: None,
    };
    let bytes = rmp_serde::to_vec(&old).unwrap();
    let record: IdpRecord = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(record.id, "old");
    assert_eq!(record.bound_issuer.as_deref(), Some("iss"));
    assert!(record.provider_config.is_none());
}

#[tokio::test]
async fn list_filters_and_pages() {
    let storage = MockStorage::default();
    for (id, name, domain, issuer) in [
        ("idp1", "a", Some("d1"), Some("iss1")),
        ("idp2", "b", Some("d2"), Some("iss2")),
        ("idp3", "a", None, None),
        ("idp4", "c", Some("d1"), None),
    ] {
        RaftBackend::create_idp_impl(
            &storage,
            IdentityProviderCreate {
                name: name.into(),
                ..idp(id, domain, issuer, true)
            },
        )
        .await
        .unwrap();
    }
    let ids = |params: IdentityProviderListParameters| {
        let storage = &storage;
        async move {
            RaftBackend::list_idps_impl(storage, &params)
                .await
                .unwrap()
                .into_iter()
                .map(|i| i.id)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        ids(Default::default()).await,
        ["idp1", "idp2", "idp3", "idp4"]
    );
    assert_eq!(
        ids(IdentityProviderListParameters {
            name: Some("a".into()),
            ..Default::default()
        })
        .await,
        ["idp1", "idp3"]
    );
    assert_eq!(
        ids(IdentityProviderListParameters {
            bound_issuer: Some("iss2".into()),
            ..Default::default()
        })
        .await,
        ["idp2"]
    );
    assert_eq!(
        ids(IdentityProviderListParameters {
            domain_ids: Some(HashSet::from([Some("d1".into())])),
            ..Default::default()
        })
        .await,
        ["idp1", "idp4"]
    );
    // `None` in the set stands for the global providers.
    assert_eq!(
        ids(IdentityProviderListParameters {
            domain_ids: Some(HashSet::from([Some("d2".into()), None])),
            ..Default::default()
        })
        .await,
        ["idp2", "idp3"]
    );
    assert_eq!(
        ids(IdentityProviderListParameters {
            domain_ids: Some(HashSet::new()),
            ..Default::default()
        })
        .await,
        Vec::<String>::new()
    );
    let page = |marker: Option<&str>, reverse: bool| IdentityProviderListParameters {
        pagination: ListPagination {
            limit: Some(2),
            marker: marker.map(Into::into),
            page_reverse: reverse,
        },
        ..Default::default()
    };
    assert_eq!(ids(page(None, false)).await, ["idp1", "idp2", "idp3"]);
    assert_eq!(ids(page(Some("idp2"), false)).await, ["idp3", "idp4"]);
    assert_eq!(
        ids(page(Some("idp4"), true)).await,
        ["idp1", "idp2", "idp3"]
    );
}

#[tokio::test]
async fn auth_state_roundtrip() {
    let storage = MockStorage::default();
    let now = DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap();
    let created = RaftBackend::create_state_impl(
        &storage,
        AuthState {
            scope: Some(Scope::Project(
                openstack_keystone_core_types::scope::Project {
                    id: Some("p1".into()),
                    ..Default::default()
                },
            )),
            ..auth_state("st1", now)
        },
    )
    .await
    .unwrap();
    let found = RaftBackend::get_state_impl(&storage, "st1")
        .await
        .unwrap()
        .unwrap()
        .data
        .to_auth_state()
        .unwrap();
    assert_eq!(found, created);
    assert_eq!(found.expires_at, now);
    assert_eq!(found.nonce, "nonce");
    assert_eq!(found.pkce_verifier, "verifier");
    assert!(found.scope.is_some());
    assert!(is_conflict(
        RaftBackend::create_state_impl(&storage, auth_state("st1", now)).await
    ));
    assert!(
        RaftBackend::get_state_impl(&storage, "nope")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn an_auth_state_is_used_once() {
    let storage = MockStorage::default();
    RaftBackend::create_state_impl(&storage, auth_state("st1", Utc::now()))
        .await
        .unwrap();
    RaftBackend::delete_state_impl(&storage, "st1")
        .await
        .unwrap();
    assert!(matches!(
        RaftBackend::delete_state_impl(&storage, "st1").await,
        Err(FederationProviderError::AuthStateNotFound(s)) if s == "st1"
    ));
    // The expiry entry went with it.
    assert!(
        storage
            .prefix_index(EXPIRY_INDEX_PREFIX.as_bytes())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn cleanup_removes_only_the_expired_states() {
    let storage = MockStorage::default();
    let now = Utc::now();
    for (state, at) in [
        ("old1", now - Duration::minutes(10)),
        ("old2", now - Duration::seconds(1)),
        ("live1", now + Duration::minutes(10)),
    ] {
        RaftBackend::create_state_impl(&storage, auth_state(state, at))
            .await
            .unwrap();
    }
    RaftBackend::cleanup_impl(&storage, now).await.unwrap();
    for (state, present) in [("old1", false), ("old2", false), ("live1", true)] {
        assert_eq!(
            RaftBackend::get_state_impl(&storage, state)
                .await
                .unwrap()
                .is_some(),
            present,
            "{state}"
        );
    }
    let left = storage
        .prefix_index(EXPIRY_INDEX_PREFIX.as_bytes())
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
    assert!(left[0].ends_with(":live1"));
    // Nothing due: nothing happens.
    RaftBackend::cleanup_impl(&storage, now).await.unwrap();
    assert!(
        RaftBackend::get_state_impl(&storage, "live1")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn cleanup_commits_in_chunks() {
    let storage = MockStorage::default();
    let now = Utc::now();
    let expired = now - Duration::minutes(1);
    for i in 0..(CLEANUP_CHUNK + 5) {
        RaftBackend::create_state_impl(&storage, auth_state(&format!("st{i}"), expired))
            .await
            .unwrap();
    }
    RaftBackend::cleanup_impl(&storage, now).await.unwrap();
    assert!(
        storage
            .prefix(b"", Some(AUTH_STATE_KEYSPACE))
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn expiry_key_orders_by_time_and_roundtrips() {
    assert!(expiry_key(9, "a") < expiry_key(10, "a"));
    assert_eq!(parse_expiry_key(&expiry_key(42, "s:t")), Some((42, "s:t")));
    assert_eq!(parse_expiry_key("other"), None);
}

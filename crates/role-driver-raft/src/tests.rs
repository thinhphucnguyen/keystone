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

use openstack_keystone_distributed_storage::mock::MockStorage;
use serde_json::json;

use super::*;

fn create(id: &str, name: &str, domain: Option<&str>) -> RoleCreate {
    RoleCreate {
        id: Some(id.into()),
        name: name.into(),
        domain_id: domain.map(Into::into),
        ..Default::default()
    }
}

async fn seed(storage: &MockStorage, ids: &[&str]) {
    for id in ids {
        RaftBackend::create_impl(storage, create(id, &format!("name-{id}"), None))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn create_and_get() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_impl(
        &storage,
        RoleCreate {
            description: Some("d".into()),
            extra: HashMap::from([("k".into(), json!({"a": [1, 2]}))]),
            options: Some(RoleOptions {
                immutable: Some(true),
            }),
            ..create("r1", "admin", Some("d1"))
        },
    )
    .await
    .unwrap();
    assert_eq!(created.id, "r1");
    let found = RaftBackend::get_record(&storage, "r1")
        .await
        .unwrap()
        .unwrap()
        .data
        .to_role()
        .unwrap();
    assert_eq!(found, created);
    assert_eq!(found.domain_id.as_deref(), Some("d1"));
    assert_eq!(found.extra["k"], json!({"a": [1, 2]}));
    assert_eq!(found.options.immutable, Some(true));
}

#[tokio::test]
async fn create_generates_an_id() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_impl(
        &storage,
        RoleCreate {
            name: "n".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(created.id.len(), 32);
}

#[tokio::test]
async fn duplicate_name_in_the_domain_conflicts() {
    let storage = MockStorage::default();
    RaftBackend::create_impl(&storage, create("r1", "admin", Some("d1")))
        .await
        .unwrap();
    // The ID is free, the name is not.
    let err = RaftBackend::create_impl(&storage, create("r2", "admin", Some("d1")))
        .await
        .unwrap_err();
    assert!(matches!(err, RoleProviderError::Conflict(_)), "{err:?}");
    // The same name elsewhere is fine.
    RaftBackend::create_impl(&storage, create("r3", "admin", Some("d2")))
        .await
        .unwrap();
    RaftBackend::create_impl(&storage, create("r4", "admin", None))
        .await
        .unwrap();
}

#[tokio::test]
async fn duplicate_id_conflicts() {
    let storage = MockStorage::default();
    RaftBackend::create_impl(&storage, create("r1", "a", None))
        .await
        .unwrap();
    let err = RaftBackend::create_impl(&storage, create("r1", "b", None))
        .await
        .unwrap_err();
    assert!(matches!(err, RoleProviderError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn update_changes_the_fields() {
    let storage = MockStorage::default();
    RaftBackend::create_impl(&storage, create("r1", "old", None))
        .await
        .unwrap();
    let updated = RaftBackend::update_impl(
        &storage,
        "r1",
        RoleUpdate {
            name: Some("new".into()),
            description: Some(Some("desc".into())),
            extra: HashMap::from([("x".into(), json!(1))]),
            options: Some(RoleOptions {
                immutable: Some(true),
            }),
        },
    )
    .await
    .unwrap();
    assert_eq!(updated.name, "new");
    assert_eq!(updated.description.as_deref(), Some("desc"));
    assert_eq!(updated.extra["x"], json!(1));
    assert_eq!(updated.options.immutable, Some(true));

    // Absent fields stay, `Some(None)` clears the description.
    let updated = RaftBackend::update_impl(
        &storage,
        "r1",
        RoleUpdate {
            description: Some(None),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(updated.name, "new");
    assert_eq!(updated.description, None);
    assert_eq!(updated.options.immutable, Some(true));
}

#[tokio::test]
async fn rename_moves_the_name_entry() {
    let storage = MockStorage::default();
    RaftBackend::create_impl(&storage, create("r1", "old", None))
        .await
        .unwrap();
    RaftBackend::update_impl(
        &storage,
        "r1",
        RoleUpdate {
            name: Some("new".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // The old name is free again, the new one is taken.
    RaftBackend::create_impl(&storage, create("r2", "old", None))
        .await
        .unwrap();
    let err = RaftBackend::create_impl(&storage, create("r3", "new", None))
        .await
        .unwrap_err();
    assert!(matches!(err, RoleProviderError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn update_missing_is_not_found() {
    let storage = MockStorage::default();
    let err = RaftBackend::update_impl(&storage, "nope", RoleUpdate::default())
        .await
        .unwrap_err();
    assert!(matches!(err, RoleProviderError::RoleNotFound(id) if id == "nope"));
}

#[tokio::test]
async fn delete_removes_the_role_its_name_and_its_rules() {
    let storage = MockStorage::default();
    seed(&storage, &["r1", "r2", "r3"]).await;
    RaftBackend::create_rule_impl(&storage, "r1", "r2")
        .await
        .unwrap();
    RaftBackend::create_rule_impl(&storage, "r2", "r3")
        .await
        .unwrap();
    RaftBackend::create_rule_impl(&storage, "r1", "r3")
        .await
        .unwrap();

    RaftBackend::delete_impl(&storage, "r2").await.unwrap();

    assert!(
        RaftBackend::get_record(&storage, "r2")
            .await
            .unwrap()
            .is_none()
    );
    let rules = RaftBackend::rules(&storage, "").await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].prior_role.id, "r1");
    assert_eq!(rules[0].implied_role.id, "r3");
    // The name is free again.
    RaftBackend::create_impl(&storage, create("r9", "name-r2", None))
        .await
        .unwrap();
    // Deleting a missing role is not an error.
    RaftBackend::delete_impl(&storage, "r2").await.unwrap();
}

#[tokio::test]
async fn imply_rules_create_get_list_delete() {
    let storage = MockStorage::default();
    seed(&storage, &["r1", "r2", "r3"]).await;
    let rule = RaftBackend::create_rule_impl(&storage, "r1", "r2")
        .await
        .unwrap();
    assert_eq!(rule.prior_role.name.as_deref(), Some("name-r1"));
    assert_eq!(rule.implied_role.id, "r2");

    let err = RaftBackend::create_rule_impl(&storage, "r1", "r2")
        .await
        .unwrap_err();
    assert!(matches!(err, RoleProviderError::Conflict(_)), "{err:?}");
    let err = RaftBackend::create_rule_impl(&storage, "r1", "missing")
        .await
        .unwrap_err();
    assert!(matches!(err, RoleProviderError::RoleNotFound(id) if id == "missing"));

    RaftBackend::create_rule_impl(&storage, "r1", "r3")
        .await
        .unwrap();
    RaftBackend::create_rule_impl(&storage, "r2", "r3")
        .await
        .unwrap();

    assert!(
        RaftBackend::get_rule_impl(&storage, "r1", "r2")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        RaftBackend::get_rule_impl(&storage, "r2", "r1")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(RaftBackend::rules(&storage, "").await.unwrap().len(), 3);
    assert_eq!(
        RaftBackend::rules_by_priors_impl(&storage, &["r1"])
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        RaftBackend::rules_by_priors_impl(&storage, &["r1", "r2", "r1"])
            .await
            .unwrap()
            .len(),
        3
    );

    storage
        .transaction(vec![Mutation::remove(
            imply_key("r1", "r2"),
            Some(IMPLY_KEYSPACE),
            None,
        )])
        .await
        .unwrap();
    assert!(
        RaftBackend::get_rule_impl(&storage, "r1", "r2")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_prior_role_id_that_prefixes_another_does_not_match() {
    let storage = MockStorage::default();
    seed(&storage, &["r1", "r10", "x"]).await;
    RaftBackend::create_rule_impl(&storage, "r10", "x")
        .await
        .unwrap();
    assert!(
        RaftBackend::rules_by_priors_impl(&storage, &["r1"])
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn imply_key_roundtrip() {
    assert_eq!(
        split_imply_key(&imply_key("a:b", "c:d")),
        Some(("a:b".into(), "c:d".into()))
    );
    assert_eq!(split_imply_key("garbage"), None);
}

#[tokio::test]
async fn inference_follows_the_rules() {
    let storage = MockStorage::default();
    let backend = RaftBackend::default();
    seed(&storage, &["r1", "r2", "r3"]).await;
    assert!(backend.inference(&storage).await.unwrap().is_empty());

    RaftBackend::create_rule_impl(&storage, "r1", "r2")
        .await
        .unwrap();
    RaftBackend::create_rule_impl(&storage, "r2", "r3")
        .await
        .unwrap();
    let inference = backend.inference(&storage).await.unwrap();
    let implied: Vec<_> = inference.implied("r1").iter().map(|r| &r.id).collect();
    assert_eq!(implied, ["r2", "r3"]);

    // Served from memory while nothing changes.
    assert!(Arc::ptr_eq(
        &inference,
        &backend.inference(&storage).await.unwrap()
    ));

    RaftBackend::delete_impl(&storage, "r2").await.unwrap();
    assert!(backend.inference(&storage).await.unwrap().is_empty());
}

#[tokio::test]
async fn expand_adds_implied_roles_and_resolves_names() {
    let storage = MockStorage::default();
    let backend = RaftBackend::default();
    seed(&storage, &["r1", "r2", "r3"]).await;
    RaftBackend::create_rule_impl(&storage, "r1", "r2")
        .await
        .unwrap();
    RaftBackend::create_rule_impl(&storage, "r2", "r3")
        .await
        .unwrap();

    let mut roles = vec![RoleRef {
        id: "r1".into(),
        name: None,
        domain_id: None,
    }];
    backend.expand_impl(&storage, &mut roles).await.unwrap();
    let ids: Vec<_> = roles.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["r1", "r2", "r3"]);
    assert!(roles.iter().all(|r| r.name.is_some()));

    // No duplicates when the implied role is already there.
    let mut roles = vec![
        RoleRef {
            id: "r1".into(),
            name: Some("name-r1".into()),
            domain_id: None,
        },
        RoleRef {
            id: "r3".into(),
            name: Some("name-r3".into()),
            domain_id: None,
        },
    ];
    backend.expand_impl(&storage, &mut roles).await.unwrap();
    assert_eq!(roles.len(), 3);

    let mut roles = vec![RoleRef {
        id: "missing".into(),
        name: None,
        domain_id: None,
    }];
    let err = backend.expand_impl(&storage, &mut roles).await.unwrap_err();
    assert!(matches!(err, RoleProviderError::RoleNotFound(id) if id == "missing"));
}

#[tokio::test]
async fn list_filters_and_pages() {
    let storage = MockStorage::default();
    for (id, name, domain) in [
        ("r1", "a", None),
        ("r2", "b", Some("d1")),
        ("r3", "a", Some("d1")),
        ("r4", "c", Some("d2")),
    ] {
        RaftBackend::create_impl(&storage, create(id, name, domain))
            .await
            .unwrap();
    }
    let ids = |roles: Vec<Role>| roles.into_iter().map(|r| r.id).collect::<Vec<_>>();

    assert_eq!(
        ids(RaftBackend::list_impl(&storage, &Default::default())
            .await
            .unwrap()),
        ["r1", "r2", "r3", "r4"]
    );
    assert_eq!(
        ids(RaftBackend::list_impl(
            &storage,
            &RoleListParameters {
                domain_id: Some(None),
                ..Default::default()
            }
        )
        .await
        .unwrap()),
        ["r1"]
    );
    assert_eq!(
        ids(RaftBackend::list_impl(
            &storage,
            &RoleListParameters {
                domain_id: Some(Some("d1".into())),
                ..Default::default()
            }
        )
        .await
        .unwrap()),
        ["r2", "r3"]
    );
    assert_eq!(
        ids(RaftBackend::list_impl(
            &storage,
            &RoleListParameters {
                name: Some("a".into()),
                ..Default::default()
            }
        )
        .await
        .unwrap()),
        ["r1", "r3"]
    );
    assert_eq!(
        ids(RaftBackend::list_impl(
            &storage,
            &RoleListParameters {
                ids: Some(vec!["r4".into(), "r2".into(), "nope".into(), "r4".into()]),
                skip_options: true,
                ..Default::default()
            }
        )
        .await
        .unwrap()),
        ["r2", "r4"]
    );
    // `Some` with no IDs matches nothing.
    assert!(
        RaftBackend::list_impl(
            &storage,
            &RoleListParameters {
                ids: Some(Vec::new()),
                ..Default::default()
            }
        )
        .await
        .unwrap()
        .is_empty()
    );

    // One more than the limit, after the marker.
    let page = |marker: Option<&str>, reverse: bool| RoleListParameters {
        pagination: openstack_keystone_core_types::ListPagination {
            limit: Some(2),
            marker: marker.map(Into::into),
            page_reverse: reverse,
        },
        ..Default::default()
    };
    assert_eq!(
        ids(RaftBackend::list_impl(&storage, &page(None, false))
            .await
            .unwrap()),
        ["r1", "r2", "r3"]
    );
    assert_eq!(
        ids(RaftBackend::list_impl(&storage, &page(Some("r2"), false))
            .await
            .unwrap()),
        ["r3", "r4"]
    );
    assert_eq!(
        ids(RaftBackend::list_impl(&storage, &page(Some("r4"), true))
            .await
            .unwrap()),
        ["r1", "r2", "r3"]
    );
}

#[tokio::test]
async fn skip_options_drops_the_options() {
    let storage = MockStorage::default();
    RaftBackend::create_impl(
        &storage,
        RoleCreate {
            options: Some(RoleOptions {
                immutable: Some(true),
            }),
            ..create("r1", "a", None)
        },
    )
    .await
    .unwrap();
    let with = RaftBackend::list_impl(&storage, &Default::default())
        .await
        .unwrap();
    assert_eq!(with[0].options.immutable, Some(true));
    let without = RaftBackend::list_impl(
        &storage,
        &RoleListParameters {
            skip_options: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(without[0].options, RoleOptions::default());
}

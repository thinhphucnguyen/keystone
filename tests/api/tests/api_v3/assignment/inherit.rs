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

//! `OS-INHERIT` role grants (`.../inherited_to_projects`).

use std::sync::Arc;

use eyre::{OptionExt, Result};
use http::StatusCode;
use tracing_test::traced_test;
use uuid::Uuid;

use openstack_keystone_api_types::v3::group::GroupCreateBuilder;
use openstack_keystone_api_types::v3::project::ProjectCreateBuilder;
use openstack_keystone_api_types::v3::user::UserCreateBuilder;
use openstack_sdk::{AsyncOpenStack, config::CloudConfig};
use test_api::asserts::assert_status;
use test_api::assignment::grant::{check_project_grant, revoke_project_grant};
use test_api::assignment::inherited::*;
use test_api::assignment::{RoleAssignmentListRequest, list_role_assignments};
use test_api::guard::*;
use test_api::identity::group::create_group;
use test_api::identity::user::create_user;
use test_api::resource::domain::create_test_domain;
use test_api::resource::project::create_project;
use test_api::role::list_roles;

async fn member_role(client: &Arc<AsyncOpenStack>) -> Result<String> {
    list_roles(client)
        .await?
        .into_iter()
        .find(|role| role.name == "member")
        .map(|role| role.id)
        .ok_or_eyre("the bootstrap member role must exist")
}

/// Inherited grant of a user on a domain: assign, check, list, reach the
/// projects of the domain, revoke.
/// Whether the user holds the role on the project through the effective
/// assignments (which expand inheritance, unlike the plain grant check).
async fn is_effective(
    client: &Arc<AsyncOpenStack>,
    project_id: &str,
    user_id: &str,
    role_id: &str,
) -> Result<bool> {
    Ok(list_role_assignments(
        client,
        RoleAssignmentListRequest {
            user_id: Some(user_id.to_string()),
            project_id: Some(project_id.to_string()),
            effective: Some(true),
            ..Default::default()
        },
    )
    .await?
    .iter()
    .any(|x| x.role.id == role_id))
}

#[tokio::test]
#[traced_test]
async fn test_domain_user_inherited_lifecycle() -> Result<()> {
    let client = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let role_id = member_role(&client).await?;
    let domain = create_test_domain(&client).await?;
    let user = create_user(
        &client,
        UserCreateBuilder::default()
            .name(Uuid::new_v4().simple().to_string())
            .domain_id(domain.id.clone())
            .enabled(true)
            .build()?,
    )
    .await?;
    let project = create_project(
        &client,
        ProjectCreateBuilder::default()
            .domain_id(domain.id.clone())
            .parent_id(domain.id.clone())
            .name(Uuid::new_v4().simple().to_string())
            .is_domain(false)
            .enabled(true)
            .build()?,
    )
    .await?;

    assert_status(
        check_inherited_grant(
            &client,
            Target::Domain,
            &domain.id,
            Actor::User,
            &user.id,
            &role_id,
        )
        .await,
        StatusCode::NOT_FOUND,
        "no inherited grant yet",
    );
    add_inherited_grant(
        &client,
        Target::Domain,
        &domain.id,
        Actor::User,
        &user.id,
        &role_id,
    )
    .await?;
    check_inherited_grant(
        &client,
        Target::Domain,
        &domain.id,
        Actor::User,
        &user.id,
        &role_id,
    )
    .await?;
    let roles = list_inherited_roles(&client, &domain.id, Actor::User, &user.id).await?;
    assert_eq!(
        roles.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
        vec![role_id.as_str()]
    );
    assert!(
        is_effective(&client, &project.id, &user.id, &role_id).await?,
        "the project must inherit the role from the domain"
    );

    revoke_inherited_grant(
        &client,
        Target::Domain,
        &domain.id,
        Actor::User,
        &user.id,
        &role_id,
    )
    .await?;
    assert_status(
        check_inherited_grant(
            &client,
            Target::Domain,
            &domain.id,
            Actor::User,
            &user.id,
            &role_id,
        )
        .await,
        StatusCode::NOT_FOUND,
        "the revoked inherited grant must return 404",
    );
    assert!(
        list_inherited_roles(&client, &domain.id, Actor::User, &user.id)
            .await?
            .is_empty()
    );
    assert!(
        !is_effective(&client, &project.id, &user.id, &role_id).await?,
        "the project no longer inherits the role"
    );

    project.delete().await?;
    user.delete().await?;
    domain.delete().await?;
    Ok(())
}

/// Inherited grant of a group on a domain.
#[tokio::test]
#[traced_test]
async fn test_domain_group_inherited_lifecycle() -> Result<()> {
    let client = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let role_id = member_role(&client).await?;
    let domain = create_test_domain(&client).await?;
    let group = create_group(
        &client,
        GroupCreateBuilder::default()
            .name(Uuid::new_v4().simple().to_string())
            .domain_id(domain.id.clone())
            .build()?,
    )
    .await?;

    add_inherited_grant(
        &client,
        Target::Domain,
        &domain.id,
        Actor::Group,
        &group.id,
        &role_id,
    )
    .await?;
    check_inherited_grant(
        &client,
        Target::Domain,
        &domain.id,
        Actor::Group,
        &group.id,
        &role_id,
    )
    .await?;
    let roles = list_inherited_roles(&client, &domain.id, Actor::Group, &group.id).await?;
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, role_id);
    revoke_inherited_grant(
        &client,
        Target::Domain,
        &domain.id,
        Actor::Group,
        &group.id,
        &role_id,
    )
    .await?;
    assert_status(
        check_inherited_grant(
            &client,
            Target::Domain,
            &domain.id,
            Actor::Group,
            &group.id,
            &role_id,
        )
        .await,
        StatusCode::NOT_FOUND,
        "the revoked inherited grant must return 404",
    );

    group.delete().await?;
    domain.delete().await?;
    Ok(())
}

/// Inherited grant on a project is visible on its subtree but not as a plain
/// grant on the project itself.
#[tokio::test]
#[traced_test]
async fn test_project_user_inherited_tree() -> Result<()> {
    let client = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let role_id = member_role(&client).await?;
    let domain = create_test_domain(&client).await?;
    let user = create_user(
        &client,
        UserCreateBuilder::default()
            .name(Uuid::new_v4().simple().to_string())
            .domain_id(domain.id.clone())
            .enabled(true)
            .build()?,
    )
    .await?;
    let parent = create_project(
        &client,
        ProjectCreateBuilder::default()
            .domain_id(domain.id.clone())
            .parent_id(domain.id.clone())
            .name(Uuid::new_v4().simple().to_string())
            .is_domain(false)
            .enabled(true)
            .build()?,
    )
    .await?;
    let child = create_project(
        &client,
        ProjectCreateBuilder::default()
            .domain_id(domain.id.clone())
            .parent_id(parent.id.clone())
            .name(Uuid::new_v4().simple().to_string())
            .is_domain(false)
            .enabled(true)
            .build()?,
    )
    .await?;

    add_inherited_grant(
        &client,
        Target::Project,
        &parent.id,
        Actor::User,
        &user.id,
        &role_id,
    )
    .await?;
    check_inherited_grant(
        &client,
        Target::Project,
        &parent.id,
        Actor::User,
        &user.id,
        &role_id,
    )
    .await?;
    assert_status(
        check_project_grant(&client, &parent.id, &user.id, &role_id).await,
        StatusCode::NOT_FOUND,
        "an inherited grant is not a plain grant on the project itself",
    );
    // The plain check matches the exact grant row only (as Python Keystone
    // does): the subproject holds no grant of its own...
    assert_status(
        check_project_grant(&client, &child.id, &user.id, &role_id).await,
        StatusCode::NOT_FOUND,
        "the plain check does not expand inheritance",
    );
    // ...but the role reaches it through the effective assignments.
    assert!(
        is_effective(&client, &child.id, &user.id, &role_id).await?,
        "the inherited role must be effective on the subproject"
    );
    assert_status(
        check_inherited_grant(
            &client,
            Target::Project,
            &child.id,
            Actor::User,
            &user.id,
            &role_id,
        )
        .await,
        StatusCode::NOT_FOUND,
        "the subproject only inherits, it has no inherited grant of its own",
    );
    // The plain revoke does not remove the inherited grant.
    assert_status(
        revoke_project_grant(&client, &parent.id, &user.id, &role_id).await,
        StatusCode::NOT_FOUND,
        "the plain revoke must not match the inherited grant",
    );

    revoke_inherited_grant(
        &client,
        Target::Project,
        &parent.id,
        Actor::User,
        &user.id,
        &role_id,
    )
    .await?;
    assert!(
        !is_effective(&client, &child.id, &user.id, &role_id).await?,
        "the subproject must lose the role after the revocation"
    );

    child.delete().await?;
    parent.delete().await?;
    user.delete().await?;
    domain.delete().await?;
    Ok(())
}

/// Inherited grant of a group on a project.
#[tokio::test]
#[traced_test]
async fn test_project_group_inherited_lifecycle() -> Result<()> {
    let client = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let role_id = member_role(&client).await?;
    let domain = create_test_domain(&client).await?;
    let group = create_group(
        &client,
        GroupCreateBuilder::default()
            .name(Uuid::new_v4().simple().to_string())
            .domain_id(domain.id.clone())
            .build()?,
    )
    .await?;
    let project = create_project(
        &client,
        ProjectCreateBuilder::default()
            .domain_id(domain.id.clone())
            .parent_id(domain.id.clone())
            .name(Uuid::new_v4().simple().to_string())
            .is_domain(false)
            .enabled(true)
            .build()?,
    )
    .await?;

    add_inherited_grant(
        &client,
        Target::Project,
        &project.id,
        Actor::Group,
        &group.id,
        &role_id,
    )
    .await?;
    check_inherited_grant(
        &client,
        Target::Project,
        &project.id,
        Actor::Group,
        &group.id,
        &role_id,
    )
    .await?;
    revoke_inherited_grant(
        &client,
        Target::Project,
        &project.id,
        Actor::Group,
        &group.id,
        &role_id,
    )
    .await?;
    assert_status(
        check_inherited_grant(
            &client,
            Target::Project,
            &project.id,
            Actor::Group,
            &group.id,
            &role_id,
        )
        .await,
        StatusCode::NOT_FOUND,
        "the revoked inherited grant must return 404",
    );

    project.delete().await?;
    group.delete().await?;
    domain.delete().await?;
    Ok(())
}

/// Unknown role must not be granted.
#[tokio::test]
#[traced_test]
async fn test_inherited_grant_unknown_role() -> Result<()> {
    let client = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let domain = create_test_domain(&client).await?;
    let user = create_user(
        &client,
        UserCreateBuilder::default()
            .name(Uuid::new_v4().simple().to_string())
            .domain_id(domain.id.clone())
            .enabled(true)
            .build()?,
    )
    .await?;
    assert_status(
        add_inherited_grant(
            &client,
            Target::Domain,
            &domain.id,
            Actor::User,
            &user.id,
            &Uuid::new_v4().simple().to_string(),
        )
        .await,
        StatusCode::NOT_FOUND,
        "unknown role",
    );
    user.delete().await?;
    domain.delete().await?;
    Ok(())
}

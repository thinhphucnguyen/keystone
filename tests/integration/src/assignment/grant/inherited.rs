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

//! Inherited (`OS-INHERIT`) grants as used by the `/v3/OS-INHERIT` API.

use eyre::Result;
use tracing_test::traced_test;

use openstack_keystone::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::assignment::*;

use crate::common::get_state;
use crate::{create_domain, create_project, create_role, create_user};

async fn list(
    state: &ServiceState,
    params: RoleAssignmentListParameters,
) -> Result<Vec<Assignment>> {
    Ok(state
        .provider
        .get_assignment_provider()
        .list_role_assignments(&ExecutionContext::internal(state), &params)
        .await?)
}

/// Inherited and plain grants are distinct rows: create, check, list and
/// revoke only see the flavor they are asked for.
#[traced_test]
#[tokio::test]
async fn test_inherited_domain_grant_lifecycle() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let domain = create_domain!(state)?;
    let user = create_user!(state, domain.id.clone())?;
    let role = create_role!(state)?;
    let exec = ExecutionContext::internal(&state);
    let provider = state.provider.get_assignment_provider();

    provider
        .create_grant(
            &exec,
            AssignmentCreate::user_domain(&user.id, &domain.id, &role.id, true),
        )
        .await?;

    let inherited = AssignmentBuilder::default()
        .actor_id(user.id.clone())
        .target_id(domain.id.clone())
        .role_id(role.id.clone())
        .r#type(AssignmentType::UserDomain)
        .inherited(true)
        .build()?;
    let plain = Assignment {
        inherited: false,
        ..inherited.clone()
    };
    assert!(provider.check_grant(&exec, &inherited).await?);
    assert!(!provider.check_grant(&exec, &plain).await?);

    let params = |inherited| RoleAssignmentListParameters {
        user_id: Some(user.id.clone()),
        domain_id: Some(domain.id.clone()),
        effective: Some(false),
        inherited: Some(inherited),
        ..Default::default()
    };
    let listed = list(&state, params(true)).await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].role_id, role.id);
    assert!(listed[0].inherited);
    assert!(list(&state, params(false)).await?.is_empty());

    // Revoking the plain flavor leaves the inherited grant in place.
    assert!(provider.revoke_grant(&exec, plain).await.is_err());
    assert!(provider.check_grant(&exec, &inherited).await?);
    provider.revoke_grant(&exec, inherited.clone()).await?;
    assert!(!provider.check_grant(&exec, &inherited).await?);
    assert!(list(&state, params(true)).await?.is_empty());
    Ok(())
}

/// An inherited grant on a project reaches the whole subtree, but its own row
/// exists only on the project it was assigned to.
#[traced_test]
#[tokio::test]
async fn test_inherited_project_grant_reaches_subtree() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let domain = create_domain!(state)?;
    let parent = create_project!(state, domain.id.clone())?;
    let child = create_project!(state, domain.id.clone(), parent.id.clone())?;
    let grandchild = create_project!(state, domain.id.clone(), child.id.clone())?;
    let user = create_user!(state, domain.id.clone())?;
    let role = create_role!(state)?;
    let exec = ExecutionContext::internal(&state);
    let provider = state.provider.get_assignment_provider();

    provider
        .create_grant(
            &exec,
            AssignmentCreate::user_project(&user.id, &parent.id, &role.id, true),
        )
        .await?;

    let effective = |project_id: &str, effective| RoleAssignmentListParameters {
        user_id: Some(user.id.clone()),
        project_id: Some(project_id.to_string()),
        effective: Some(effective),
        ..Default::default()
    };
    for project in [&parent, &child, &grandchild] {
        let roles = list(&state, effective(&project.id, true)).await?;
        // The role reaches the project only via the inherited grant on the
        // parent: the row stays attached to the project it was assigned to.
        if project.id == parent.id {
            assert!(roles.is_empty(), "the project itself has no plain role");
        } else {
            assert!(
                roles
                    .iter()
                    .any(|x| x.role_id == role.id && x.target_id == parent.id && x.inherited),
                "{} must inherit the role",
                project.id
            );
        }
    }

    provider
        .revoke_grant(
            &exec,
            AssignmentBuilder::default()
                .actor_id(user.id.clone())
                .target_id(parent.id.clone())
                .role_id(role.id.clone())
                .r#type(AssignmentType::UserProject)
                .inherited(true)
                .build()?,
        )
        .await?;
    for project in [&child, &grandchild] {
        assert!(list(&state, effective(&project.id, true)).await?.is_empty());
    }
    Ok(())
}

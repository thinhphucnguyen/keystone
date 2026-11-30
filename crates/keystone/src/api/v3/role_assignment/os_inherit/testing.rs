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
//! Shared harness of the `OS-INHERIT` handler tests.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;
use tower_http::trace::TraceLayer;

use openstack_keystone_core_types::assignment::*;
use openstack_keystone_core_types::identity::{GroupBuilder, UserResponseBuilder};
use openstack_keystone_core_types::resource::{DomainBuilder, Project};
use openstack_keystone_core_types::role::RoleBuilder;

use crate::api::tests::{get_capturing_state, get_mocked_state, test_fixture_scoped};
use crate::api::v3::role_assignment::openapi_router;
use crate::assignment::MockAssignmentProvider;
use crate::identity::MockIdentityProvider;
use crate::provider::{Provider, ProviderBuilder};
use crate::resource::MockResourceProvider;
use crate::role::MockRoleProvider;

/// Id for which the mocked role, domain and project providers find nothing.
const MISSING: &str = "missing_id";

/// One `OS-INHERIT` route: target kind (`domain`, `project`), actor kind
/// (`user`, `group`) and operation (`grant`, `check`, `revoke`, `list`).
pub(super) struct Case {
    target: &'static str,
    actor: &'static str,
    op: &'static str,
}

impl Case {
    pub(super) const fn new(target: &'static str, actor: &'static str, op: &'static str) -> Self {
        Self { target, actor, op }
    }

    fn method(&self) -> &'static str {
        match self.op {
            "grant" => "PUT",
            "check" => "HEAD",
            "revoke" => "DELETE",
            _ => "GET",
        }
    }

    /// Request URI. `missing` makes the role (the domain for the list) unknown.
    fn uri(&self, missing: bool) -> String {
        let (t, a) = (self.target, self.actor);
        if self.op == "list" {
            let id = if missing { MISSING } else { "domain_id" };
            format!("/OS-INHERIT/{t}s/{id}/{a}s/{a}_id/roles/inherited_to_projects")
        } else {
            let role = if missing { MISSING } else { "role_id" };
            format!("/OS-INHERIT/{t}s/{t}_id/{a}s/{a}_id/roles/{role}/inherited_to_projects")
        }
    }

    /// The policy is shared with the plain, not inherited, variant.
    fn policy(&self) -> String {
        format!("identity/{}/{}/role/{}", self.target, self.actor, self.op)
    }

    fn request(&self, missing: bool) -> axum::http::request::Builder {
        Request::builder()
            .method(self.method())
            .uri(self.uri(missing))
    }

    pub(super) async fn allowed(&self, expected: StatusCode) {
        let (state, policy) = get_capturing_state(provider_builder()).await;
        let response = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .as_service()
            .oneshot(
                self.request(false)
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        let calls = policy.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].policy_name, self.policy());
    }

    pub(super) async fn forbidden(&self) {
        let state = get_mocked_state(provider_builder(), false, None).await;
        let response = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .as_service()
            .oneshot(
                self.request(false)
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    pub(super) async fn unauthorized(&self) {
        let state = get_mocked_state(provider_builder(), true, None).await;
        let response = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .as_service()
            .oneshot(self.request(false).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    pub(super) async fn not_found(&self) {
        let state = get_mocked_state(provider_builder(), true, None).await;
        let response = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .as_service()
            .oneshot(
                self.request(true)
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

/// Mocks answering for any id but [`MISSING`]; every assignment call must be
/// flagged as `inherited`.
fn provider_builder() -> ProviderBuilder {
    let mut identity = MockIdentityProvider::default();
    identity.expect_get_user().returning(|_, _| {
        Ok(Some(
            UserResponseBuilder::default()
                .id("user_id")
                .domain_id("user_domain_id")
                .enabled(true)
                .name("name")
                .build()
                .unwrap(),
        ))
    });
    identity.expect_get_group().returning(|_, _| {
        Ok(Some(
            GroupBuilder::default()
                .id("group_id")
                .domain_id("group_domain_id")
                .name("name")
                .build()
                .unwrap(),
        ))
    });
    let mut resource = MockResourceProvider::default();
    resource.expect_get_domain().returning(|_, id: &'_ str| {
        if id == MISSING {
            return Ok(None);
        }
        Ok(Some(
            DomainBuilder::default()
                .id("domain_id")
                .name("name")
                .enabled(true)
                .build()
                .unwrap(),
        ))
    });
    resource.expect_get_project().returning(|_, id: &'_ str| {
        if id == MISSING {
            return Ok(None);
        }
        Ok(Some(Project {
            id: id.to_string(),
            domain_id: "project_domain_id".into(),
            ..Default::default()
        }))
    });
    let mut role = MockRoleProvider::default();
    role.expect_get_role().returning(|_, id: &'_ str| {
        if id == MISSING {
            return Ok(None);
        }
        Ok(Some(
            RoleBuilder::default()
                .id("role_id")
                .name("role")
                .build()
                .unwrap(),
        ))
    });
    let mut assignment = MockAssignmentProvider::default();
    assignment
        .expect_create_grant()
        .withf(|_, p: &AssignmentCreate| p.inherited)
        .returning(|_, p| {
            Ok(Assignment {
                role_id: p.role_id,
                role_name: None,
                actor_id: p.actor_id,
                target_id: p.target_id,
                r#type: p.r#type,
                inherited: true,
                implied_via: None,
            })
        });
    assignment
        .expect_check_grant()
        .withf(|_, g: &Assignment| g.inherited)
        .returning(|_, _| Ok(true));
    assignment
        .expect_revoke_grant()
        .withf(|_, g: &Assignment| g.inherited)
        .returning(|_, _| Ok(()));
    assignment
        .expect_list_role_assignments()
        .withf(|_, p| p.inherited == Some(true))
        .returning(|_, _| {
            Ok(vec![Assignment {
                role_id: "role_id".into(),
                role_name: None,
                actor_id: "user_id".into(),
                target_id: "project_id".into(),
                r#type: AssignmentType::UserProject,
                inherited: true,
                implied_via: None,
            }])
        });
    Provider::mocked_builder()
        .mock_identity(identity)
        .mock_resource(resource)
        .mock_role(role)
        .mock_assignment(assignment)
}

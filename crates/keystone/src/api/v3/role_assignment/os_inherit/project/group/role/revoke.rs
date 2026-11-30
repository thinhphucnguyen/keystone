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
//! Inherited project group role: revoke.
use axum::{
    extract::{Path, State},
    response::IntoResponse,
};

use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// Revoke an inherited role from a group on a project.
///
/// The role is inherited by all projects of the project (`OS-INHERIT`).
#[utoipa::path(
    delete,
    path = "/OS-INHERIT/projects/{project_id}/groups/{group_id}/roles/{role_id}/inherited_to_projects",
    operation_id = "/os_inherit/project/group/role:revoke",
    params(
      ("project_id" = String, Path, description = "The project ID."),
      ("group_id" = String, Path, description = "The group ID."),
      ("role_id" = String, Path, description = "The role ID."),
    ),
    responses(
        (status = NO_CONTENT, description = "Grant is revoked."),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found", example = json!(KeystoneApiError::NotFound(String::from("id = 1"))))
    ),
    security(("x-auth" = [])),
    tag="role_assignments"
)]
#[tracing::instrument(
    name = "api::v3::os_inherit_project_group_role_revoke",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
pub(super) async fn revoke(
    Auth(user_auth): Auth,
    Path((project_id, group_id, role_id)): Path<(String, String, String)>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    crate::api::v3::role_assignment::project::group::role::revoke::revoke_inner(
        Auth(user_auth),
        Path((project_id, group_id, role_id)),
        State(state),
        true,
    )
    .await
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use crate::api::v3::role_assignment::os_inherit::testing::Case;

    const CASE: Case = Case::new("project", "group", "revoke");

    #[tokio::test]
    async fn test_allowed() {
        CASE.allowed(StatusCode::NO_CONTENT).await;
    }

    #[tokio::test]
    async fn test_forbidden() {
        CASE.forbidden().await;
    }

    #[tokio::test]
    async fn test_unauthorized() {
        CASE.unauthorized().await;
    }

    #[tokio::test]
    async fn test_not_found() {
        CASE.not_found().await;
    }
}

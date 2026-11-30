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
//! Inherited domain group role: list.
use axum::{
    extract::{OriginalUri, Path, State},
    response::IntoResponse,
};

use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// List the inherited roles of a group on a domain.
///
/// The role is inherited by all projects of the domain (`OS-INHERIT`).
#[utoipa::path(
    get,
    path = "/OS-INHERIT/domains/{domain_id}/groups/{group_id}/roles/inherited_to_projects",
    operation_id = "/os_inherit/domain/group/role:list",
    params(
      ("domain_id" = String, Path, description = "The domain ID."),
      ("group_id" = String, Path, description = "The group ID."),
    ),
    responses(
        (status = OK, description = "List of roles."),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found", example = json!(KeystoneApiError::NotFound(String::from("id = 1"))))
    ),
    security(("x-auth" = [])),
    tag="role_assignments"
)]
#[tracing::instrument(
    name = "api::v3::os_inherit_domain_group_role_list",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
pub(super) async fn list(
    Auth(user_auth): Auth,
    Path((domain_id, group_id)): Path<(String, String)>,
    State(state): State<ServiceState>,
    OriginalUri(original_url): OriginalUri,
) -> Result<impl IntoResponse, KeystoneApiError> {
    crate::api::v3::role_assignment::domain::group::role::list::list_inner(
        Auth(user_auth),
        Path((domain_id, group_id)),
        State(state),
        OriginalUri(original_url),
        true,
    )
    .await
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use crate::api::v3::role_assignment::os_inherit::testing::Case;

    const CASE: Case = Case::new("domain", "group", "list");

    #[tokio::test]
    async fn test_allowed() {
        CASE.allowed(StatusCode::OK).await;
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

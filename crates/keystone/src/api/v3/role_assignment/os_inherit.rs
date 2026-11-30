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
//! # OS-INHERIT API: inherited role assignments
//!
//! Python Keystone has no dedicated policies for the `OS-INHERIT` extension:
//! the same rules guard the plain and the inherited grants. The handlers
//! here only select `inherited=true` and delegate to the shared
//! implementation next to the plain handler.
use utoipa_axum::router::OpenApiRouter;

use crate::keystone::ServiceState;

mod domain;
mod project;
#[cfg(test)]
mod testing;

pub(crate) fn openapi_router() -> OpenApiRouter<ServiceState> {
    OpenApiRouter::new()
        .merge(domain::openapi_router())
        .merge(project::openapi_router())
}

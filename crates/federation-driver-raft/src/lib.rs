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
//! # OpenStack Keystone Raft driver for the federation provider
//!
//! Identity providers live in the `federation_idp` keyspace keyed by the ID.
//! The record holds the OIDC client secret, so it is stored in the `Secret`
//! data tier: encrypted at rest and never read from a stale local copy.
//!
//! At most one *enabled* identity provider may use a `bound_issuer` in a scope
//! (a domain, or global): token exchange resolves an issuer to exactly one
//! provider. Unlike a check followed by a write, the driver makes the rule
//! atomic: an enabled provider with an issuer owns an entry in the
//! `federation_idp_issuer` keyspace, created together with the provider in one
//! transaction with `CreateIfAbsent`, moved on an update and removed when the
//! provider is disabled or deleted. A disabled provider holds no entry, so an
//! issuer can be rotated by creating the replacement while the old provider is
//! retired.
//!
//! The authentication state of a login (`federation_auth_state`, keyed by the
//! `state`) carries the nonce and the PKCE verifier, so it is a `Secret`
//! record too. The expiry index `federation_auth_state_expiry:<expires_at,
//! microseconds, 20 digits>:<state>` orders the states by the expiry, so the
//! cleanup stops at the first state that is not due and never opens a record.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use openstack_keystone_core::federation::{FederationProviderError, backend::FederationBackend};
use openstack_keystone_core::keystone::ServiceState;
use openstack_keystone_core::plugin_manager::BackendRegistration;
use openstack_keystone_core_types::ListPagination;
use openstack_keystone_core_types::federation::*;
use openstack_keystone_core_types::scope::Scope;
use openstack_keystone_distributed_storage::{
    ApiStoreError, DataTier, Metadata, Mutation, StorageApi, StoreDataEnvelope, require_no_conflict,
};

/// Keyspace of the identity providers.
const IDP_KEYSPACE: &str = "federation_idp";

/// Keyspace of the `(scope, bound_issuer)` entries of the enabled providers.
const ISSUER_KEYSPACE: &str = "federation_idp_issuer";

/// Keyspace of the authentication states.
const AUTH_STATE_KEYSPACE: &str = "federation_auth_state";

/// Prefix of the keys of the expiry index of the authentication states.
const EXPIRY_INDEX_PREFIX: &str = "federation_auth_state_expiry:";

/// Width of the zero padded expiry in the index key, so that the order of
/// the keys is the order of the expiry.
const EXPIRY_WIDTH: usize = 20;

/// States removed per transaction by the cleanup.
const CLEANUP_CHUNK: usize = 500;

/// A stored identity provider.
///
/// Stored with `rmp_serde`, which encodes a struct as a positional array.
/// The layout is therefore append-only: never remove or reorder a field;
/// add a new one at the end with `#[serde(default)]` so that records written
/// by an older release still decode.
///
/// No `Debug`: the record holds the client secret in the clear.
#[derive(Clone, Deserialize, Serialize)]
struct IdpRecord {
    #[serde(default)]
    allowed_redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    bound_issuer: Option<String>,
    #[serde(default)]
    default_mapping_name: Option<String>,
    #[serde(default)]
    domain_id: Option<String>,
    enabled: bool,
    id: String,
    #[serde(default)]
    jwks_url: Option<String>,
    #[serde(default)]
    jwt_validation_pubkeys: Option<Vec<String>>,
    name: String,
    #[serde(default)]
    oidc_client_id: Option<String>,
    /// The only place the secret is unwrapped: the storage write.
    #[serde(default)]
    oidc_client_secret: Option<String>,
    #[serde(default)]
    oidc_discovery_url: Option<String>,
    #[serde(default)]
    oidc_response_mode: Option<String>,
    #[serde(default)]
    oidc_response_types: Option<Vec<String>>,
    #[serde(default)]
    oidc_scopes: Option<Vec<String>>,
    /// The provider config as JSON text, so that the storage format does not
    /// depend on how a value is encoded.
    #[serde(default)]
    provider_config: Option<String>,
}

/// A list the SQL driver keeps as a comma separated string reads as unset
/// when it is empty; so does this one.
fn non_empty(list: Option<Vec<String>>) -> Option<Vec<String>> {
    list.filter(|v| !v.is_empty())
}

impl IdpRecord {
    fn new(idp: IdentityProviderCreate) -> Result<Self, FederationProviderError> {
        Ok(Self {
            allowed_redirect_uris: idp.allowed_redirect_uris,
            bound_issuer: idp.bound_issuer,
            default_mapping_name: idp.default_mapping_name,
            domain_id: idp.domain_id,
            enabled: idp.enabled,
            id: idp
                .id
                .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
            jwks_url: idp.jwks_url,
            jwt_validation_pubkeys: idp.jwt_validation_pubkeys,
            name: idp.name,
            oidc_client_id: idp.oidc_client_id,
            oidc_client_secret: idp
                .oidc_client_secret
                .as_ref()
                .map(|s| s.expose_secret().to_string()),
            oidc_discovery_url: idp.oidc_discovery_url,
            oidc_response_mode: idp.oidc_response_mode,
            oidc_response_types: idp.oidc_response_types,
            oidc_scopes: idp.oidc_scopes,
            provider_config: idp
                .provider_config
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
        })
    }

    fn apply(&mut self, update: IdentityProviderUpdate) -> Result<(), FederationProviderError> {
        if let Some(val) = update.name {
            self.name = val;
        }
        if let Some(val) = update.enabled {
            self.enabled = val;
        }
        if let Some(val) = update.oidc_discovery_url {
            self.oidc_discovery_url = val;
        }
        if let Some(val) = update.oidc_client_id {
            self.oidc_client_id = val;
        }
        if let Some(val) = update.oidc_client_secret {
            self.oidc_client_secret = val.map(|s| s.expose_secret().to_string());
        }
        if let Some(val) = update.oidc_response_mode {
            self.oidc_response_mode = val;
        }
        if let Some(val) = update.oidc_response_types {
            self.oidc_response_types = val;
        }
        if let Some(val) = update.jwks_url {
            self.jwks_url = val;
        }
        if let Some(val) = update.jwt_validation_pubkeys {
            self.jwt_validation_pubkeys = val;
        }
        if let Some(val) = update.bound_issuer {
            self.bound_issuer = val;
        }
        if let Some(val) = update.default_mapping_name {
            self.default_mapping_name = val;
        }
        if let Some(val) = update.oidc_scopes {
            self.oidc_scopes = val;
        }
        if let Some(val) = update.allowed_redirect_uris {
            self.allowed_redirect_uris = val;
        }
        if let Some(val) = update.provider_config {
            self.provider_config = val.as_ref().map(serde_json::to_string).transpose()?;
        }
        Ok(())
    }

    /// The key of the issuer entry this provider owns, if it owns one.
    fn issuer_key(&self) -> Option<String> {
        match (&self.bound_issuer, self.enabled) {
            (Some(issuer), true) => Some(issuer_key(self.domain_id.as_deref(), issuer)),
            _ => None,
        }
    }

    fn to_identity_provider(&self) -> Result<IdentityProvider, FederationProviderError> {
        Ok(IdentityProvider {
            allowed_redirect_uris: non_empty(self.allowed_redirect_uris.clone()),
            bound_issuer: self.bound_issuer.clone(),
            default_mapping_name: self.default_mapping_name.clone(),
            domain_id: self.domain_id.clone(),
            enabled: self.enabled,
            id: self.id.clone(),
            jwks_url: self.jwks_url.clone(),
            jwt_validation_pubkeys: non_empty(self.jwt_validation_pubkeys.clone()),
            name: self.name.clone(),
            oidc_client_id: self.oidc_client_id.clone(),
            // Wrap the stored value back into a SecretString on read.
            oidc_client_secret: self.oidc_client_secret.as_deref().map(SecretString::from),
            oidc_discovery_url: self.oidc_discovery_url.clone(),
            oidc_response_mode: self.oidc_response_mode.clone(),
            oidc_response_types: non_empty(self.oidc_response_types.clone()),
            oidc_scopes: non_empty(self.oidc_scopes.clone()),
            provider_config: self
                .provider_config
                .as_deref()
                .map(serde_json::from_str::<Value>)
                .transpose()?,
        })
    }
}

/// A stored authentication state.
///
/// Stored as a positional array like [`IdpRecord`]: append-only, new fields go
/// at the end with `#[serde(default)]`.
///
/// No `Debug`: the nonce and the verifier are secrets.
#[derive(Clone, Deserialize, Serialize)]
struct AuthStateRecord {
    /// Expiry in microseconds since the epoch.
    expires_at: i64,
    idp_id: String,
    nonce: String,
    pkce_verifier: String,
    redirect_uri: String,
    /// The requested scope as JSON text.
    #[serde(default)]
    scope: Option<String>,
    state: String,
}

impl AuthStateRecord {
    fn new(state: AuthState) -> Result<Self, FederationProviderError> {
        Ok(Self {
            expires_at: state.expires_at.timestamp_micros(),
            idp_id: state.idp_id,
            nonce: state.nonce,
            pkce_verifier: state.pkce_verifier,
            redirect_uri: state.redirect_uri,
            scope: state
                .scope
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
            state: state.state,
        })
    }

    fn to_auth_state(&self) -> Result<AuthState, FederationProviderError> {
        Ok(AuthState {
            expires_at: DateTime::from_timestamp_micros(self.expires_at).unwrap_or_default(),
            idp_id: self.idp_id.clone(),
            nonce: self.nonce.clone(),
            pkce_verifier: self.pkce_verifier.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scope: self
                .scope
                .as_deref()
                .map(serde_json::from_str::<Scope>)
                .transpose()?,
            state: self.state.clone(),
        })
    }

    fn expiry_key(&self) -> String {
        expiry_key(self.expires_at, &self.state)
    }
}

/// Key of the issuer entry. A global provider has no domain, and the length
/// of the domain keeps a domain from running into an issuer.
fn issuer_key(domain_id: Option<&str>, issuer: &str) -> String {
    match domain_id {
        Some(domain) => format!("d{}:{domain}:{issuer}", domain.len()),
        None => format!("g:{issuer}"),
    }
}

/// Key of the expiry index of an authentication state.
fn expiry_key(expires_at: i64, state: &str) -> String {
    format!(
        "{EXPIRY_INDEX_PREFIX}{:0>EXPIRY_WIDTH$}:{state}",
        expires_at.max(0)
    )
}

/// The expiry and the state from a key of the expiry index.
fn parse_expiry_key(key: &str) -> Option<(i64, &str)> {
    let rest = key.strip_prefix(EXPIRY_INDEX_PREFIX)?;
    let (expires_at, state) = rest.split_once(':')?;
    Some((expires_at.parse().ok()?, state))
}

fn driver<E: std::fmt::Display>(e: E) -> FederationProviderError {
    FederationProviderError::Driver(e.to_string())
}

/// The failure of a commit, so that the conflict can be told from the rest.
struct Failure(FederationProviderError);

impl From<ApiStoreError> for Failure {
    fn from(e: ApiStoreError) -> Self {
        Self(driver(e))
    }
}

/// Commits `mutations`; any conflict is reported with `conflict`.
async fn commit(
    storage: &dyn StorageApi,
    mutations: Vec<Mutation>,
    conflict: impl FnOnce() -> FederationProviderError,
) -> Result<(), FederationProviderError> {
    require_no_conflict(storage.transaction(mutations).await, || Failure(conflict()))
        .map(|_| ())
        .map_err(|Failure(e)| e)
}

/// The mutation that releases the issuer entry `key` held by provider `id`.
///
/// `None` when the entry is absent or belongs to another provider: a provider
/// never releases an issuer it does not own.
async fn release_issuer(
    storage: &dyn StorageApi,
    key: String,
    id: &str,
) -> Result<Option<Mutation>, FederationProviderError> {
    let Some(guard) = storage
        .get_by_key(key.as_bytes(), Some(ISSUER_KEYSPACE))
        .await
        .map_err(driver)?
    else {
        return Ok(None);
    };
    let owner = guard.try_deserialize::<String>().map_err(driver)?;
    if owner.data != id {
        return Ok(None);
    }
    Ok(Some(Mutation::remove(
        key,
        Some(ISSUER_KEYSPACE),
        Some(owner.metadata.revision),
    )))
}

/// The metadata of a new record: encrypted at rest, read linearizably.
fn secret_metadata() -> Metadata {
    Metadata::with_tier(DataTier::Secret)
}

/// Raft federation backend.
#[derive(Default)]
pub struct RaftBackend {}

impl RaftBackend {
    fn storage(state: &ServiceState) -> Result<&dyn StorageApi, FederationProviderError> {
        state.storage.as_deref().ok_or_else(|| {
            FederationProviderError::Driver("distributed storage is not available".into())
        })
    }

    async fn get_idp(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<Option<StoreDataEnvelope<IdpRecord>>, FederationProviderError> {
        storage
            .get_by_key(id.as_bytes(), Some(IDP_KEYSPACE))
            .await
            .map_err(driver)?
            .map(|envelope| envelope.try_deserialize::<IdpRecord>())
            .transpose()
            .map_err(driver)
    }

    async fn create_idp_impl(
        storage: &dyn StorageApi,
        idp: IdentityProviderCreate,
    ) -> Result<IdentityProvider, FederationProviderError> {
        let record = IdpRecord::new(idp)?;
        let mut mutations = vec![
            Mutation::create_if_absent(
                record.id.clone(),
                &record,
                secret_metadata(),
                Some(IDP_KEYSPACE),
            )
            .map_err(driver)?,
        ];
        if let Some(key) = record.issuer_key() {
            mutations.push(
                Mutation::create_if_absent(key, &record.id, Metadata::new(), Some(ISSUER_KEYSPACE))
                    .map_err(driver)?,
            );
        }
        commit(storage, mutations, || {
            FederationProviderError::Conflict(format!(
                "identity provider {} already exists or another enabled identity provider \
                 in the same scope already uses this bound_issuer",
                record.id
            ))
        })
        .await?;
        record.to_identity_provider()
    }

    async fn update_idp_impl(
        storage: &dyn StorageApi,
        id: &str,
        update: IdentityProviderUpdate,
    ) -> Result<IdentityProvider, FederationProviderError> {
        let current = Self::get_idp(storage, id)
            .await?
            .ok_or_else(|| FederationProviderError::IdentityProviderNotFound(id.to_string()))?;
        let mut record = current.data.clone();
        record.apply(update)?;

        let mut mutations = vec![
            Mutation::set(
                id,
                &record,
                current.metadata.new_revision(),
                Some(IDP_KEYSPACE),
                Some(current.metadata.revision),
            )
            .map_err(driver)?,
        ];
        // Move the issuer entry along with the provider.
        let (old, new) = (current.data.issuer_key(), record.issuer_key());
        if old != new {
            if let Some(key) = old {
                mutations.extend(release_issuer(storage, key, id).await?);
            }
            if let Some(key) = new {
                mutations.push(
                    Mutation::create_if_absent(
                        key,
                        &record.id,
                        Metadata::new(),
                        Some(ISSUER_KEYSPACE),
                    )
                    .map_err(driver)?,
                );
            }
        }
        commit(storage, mutations, || {
            FederationProviderError::Conflict(format!(
                "identity provider {id} was changed concurrently or another enabled identity \
                 provider in the same scope already uses this bound_issuer"
            ))
        })
        .await?;
        record.to_identity_provider()
    }

    async fn delete_idp_impl(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<(), FederationProviderError> {
        let current = Self::get_idp(storage, id)
            .await?
            .ok_or_else(|| FederationProviderError::IdentityProviderNotFound(id.to_string()))?;
        let mut mutations = vec![Mutation::remove(
            id,
            Some(IDP_KEYSPACE),
            Some(current.metadata.revision),
        )];
        if let Some(key) = current.data.issuer_key() {
            mutations.extend(release_issuer(storage, key, id).await?);
        }
        let conflict = || {
            FederationProviderError::Conflict(format!(
                "identity provider {id} was changed concurrently"
            ))
        };
        match commit(storage, mutations, conflict).await {
            Err(e) => Err(Self::after_failed_delete(storage, id, e).await?),
            Ok(()) => Ok(()),
        }
    }

    /// The error of a delete whose commit failed: a conflict is `NotFound`
    /// when somebody else deleted the provider in between, and stays a
    /// conflict while the provider exists.
    async fn after_failed_delete(
        storage: &dyn StorageApi,
        id: &str,
        e: FederationProviderError,
    ) -> Result<FederationProviderError, FederationProviderError> {
        if matches!(e, FederationProviderError::Conflict(_))
            && Self::get_idp(storage, id).await?.is_none()
        {
            return Ok(FederationProviderError::IdentityProviderNotFound(
                id.to_string(),
            ));
        }
        Ok(e)
    }

    async fn list_idps_impl(
        storage: &dyn StorageApi,
        params: &IdentityProviderListParameters,
    ) -> Result<Vec<IdentityProvider>, FederationProviderError> {
        let mut records = storage
            .prefix(b"", Some(IDP_KEYSPACE))
            .await
            .map_err(driver)?
            .into_iter()
            .map(|(_, envelope)| {
                envelope
                    .try_deserialize::<IdpRecord>()
                    .map(|e| e.data)
                    .map_err(driver)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let domains: Option<&HashSet<Option<String>>> = params.domain_ids.as_ref();
        records.retain(|r| {
            params.name.as_ref().is_none_or(|v| *v == r.name)
                && params
                    .bound_issuer
                    .as_ref()
                    .is_none_or(|v| Some(v) == r.bound_issuer.as_ref())
                && domains.is_none_or(|set| set.contains(&r.domain_id))
        });
        records.sort_by(|a, b| a.id.cmp(&b.id));
        paginate(&mut records, &params.pagination);
        records
            .iter()
            .map(IdpRecord::to_identity_provider)
            .collect()
    }

    async fn create_state_impl(
        storage: &dyn StorageApi,
        auth_state: AuthState,
    ) -> Result<AuthState, FederationProviderError> {
        let record = AuthStateRecord::new(auth_state)?;
        commit(
            storage,
            vec![
                Mutation::create_if_absent(
                    record.state.clone(),
                    &record,
                    secret_metadata(),
                    Some(AUTH_STATE_KEYSPACE),
                )
                .map_err(driver)?,
                Mutation::set_index(record.expiry_key()),
            ],
            || {
                FederationProviderError::Conflict(format!(
                    "authentication state {} already exists",
                    record.state
                ))
            },
        )
        .await?;
        record.to_auth_state()
    }

    async fn get_state_impl(
        storage: &dyn StorageApi,
        state: &str,
    ) -> Result<Option<StoreDataEnvelope<AuthStateRecord>>, FederationProviderError> {
        storage
            .get_by_key(state.as_bytes(), Some(AUTH_STATE_KEYSPACE))
            .await
            .map_err(driver)?
            .map(|envelope| envelope.try_deserialize::<AuthStateRecord>())
            .transpose()
            .map_err(driver)
    }

    async fn delete_state_impl(
        storage: &dyn StorageApi,
        state: &str,
    ) -> Result<(), FederationProviderError> {
        let current = Self::get_state_impl(storage, state)
            .await?
            .ok_or_else(|| FederationProviderError::AuthStateNotFound(state.to_string()))?;
        // A state is used once: when two callbacks race, only the one that
        // removes the record at the revision it read succeeds.
        commit(
            storage,
            vec![
                Mutation::remove(
                    state,
                    Some(AUTH_STATE_KEYSPACE),
                    Some(current.metadata.revision),
                ),
                Mutation::remove_index(current.data.expiry_key()),
            ],
            || FederationProviderError::AuthStateNotFound(state.to_string()),
        )
        .await
    }

    async fn cleanup_impl(
        storage: &dyn StorageApi,
        now: DateTime<Utc>,
    ) -> Result<(), FederationProviderError> {
        let now = now.timestamp_micros();
        let mut mutations = Vec::new();
        for key in storage
            .prefix_index(EXPIRY_INDEX_PREFIX.as_bytes())
            .await
            .map_err(driver)?
        {
            let Some((expires_at, state)) = parse_expiry_key(&key) else {
                continue;
            };
            if expires_at >= now {
                // Keys are ordered by the expiry: nothing further is due.
                break;
            }
            mutations.push(Mutation::remove(state, Some(AUTH_STATE_KEYSPACE), None));
            mutations.push(Mutation::remove_index(key.clone()));
            if mutations.len() >= CLEANUP_CHUNK * 2 {
                // A chunk that is committed stays deleted if a later one
                // fails; the next run continues.
                storage
                    .transaction(std::mem::take(&mut mutations))
                    .await
                    .map_err(driver)?;
            }
        }
        if !mutations.is_empty() {
            storage.transaction(mutations).await.map_err(driver)?;
        }
        Ok(())
    }
}

/// Cuts the page out of the records sorted by the ID, with one more than the
/// limit so that the API layer can tell whether a further page exists.
fn paginate(records: &mut Vec<IdpRecord>, pagination: &ListPagination) {
    if let Some(marker) = &pagination.marker {
        if pagination.page_reverse {
            records.retain(|x| x.id.as_str() < marker.as_str());
        } else {
            records.retain(|x| x.id.as_str() > marker.as_str());
        }
    }
    if let Some(limit) = pagination.limit {
        let limit = (limit + 1) as usize;
        if pagination.page_reverse {
            if records.len() > limit {
                *records = records.split_off(records.len() - limit);
            }
        } else {
            records.truncate(limit);
        }
    }
}

#[async_trait]
impl FederationBackend for RaftBackend {
    #[tracing::instrument(name = "driver.raft.federation.cleanup", level = "debug", skip_all)]
    async fn cleanup(&self, state: &ServiceState) -> Result<(), FederationProviderError> {
        Self::cleanup_impl(Self::storage(state)?, Utc::now()).await
    }

    #[tracing::instrument(
        name = "driver.raft.federation.create_auth_state",
        level = "debug",
        skip_all
    )]
    async fn create_auth_state(
        &self,
        state: &ServiceState,
        auth_state: AuthState,
    ) -> Result<AuthState, FederationProviderError> {
        Self::create_state_impl(Self::storage(state)?, auth_state).await
    }

    #[tracing::instrument(
        name = "driver.raft.federation.create_identity_provider",
        level = "debug",
        skip_all
    )]
    async fn create_identity_provider(
        &self,
        state: &ServiceState,
        idp: IdentityProviderCreate,
    ) -> Result<IdentityProvider, FederationProviderError> {
        Self::create_idp_impl(Self::storage(state)?, idp).await
    }

    #[tracing::instrument(name = "driver.raft.federation.delete_auth_state", level = "debug", skip_all, fields(id = %id))]
    async fn delete_auth_state<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), FederationProviderError> {
        Self::delete_state_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(name = "driver.raft.federation.delete_identity_provider", level = "debug", skip_all, fields(id = %id))]
    async fn delete_identity_provider<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), FederationProviderError> {
        Self::delete_idp_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(name = "driver.raft.federation.get_auth_state", level = "debug", skip_all, fields(id = %id))]
    async fn get_auth_state<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<AuthState>, FederationProviderError> {
        Self::get_state_impl(Self::storage(state)?, id)
            .await?
            .map(|record| record.data.to_auth_state())
            .transpose()
    }

    #[tracing::instrument(name = "driver.raft.federation.get_identity_provider", level = "debug", skip_all, fields(id = %id))]
    async fn get_identity_provider<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<IdentityProvider>, FederationProviderError> {
        Self::get_idp(Self::storage(state)?, id)
            .await?
            .map(|record| record.data.to_identity_provider())
            .transpose()
    }

    #[tracing::instrument(name = "driver.raft.federation.list_identity_providers", level = "debug", skip_all, fields(params = ?params))]
    async fn list_identity_providers(
        &self,
        state: &ServiceState,
        params: &IdentityProviderListParameters,
    ) -> Result<Vec<IdentityProvider>, FederationProviderError> {
        Self::list_idps_impl(Self::storage(state)?, params).await
    }

    #[tracing::instrument(name = "driver.raft.federation.update_identity_provider", level = "debug", skip_all, fields(id = %id))]
    async fn update_identity_provider<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
        idp: IdentityProviderUpdate,
    ) -> Result<IdentityProvider, FederationProviderError> {
        Self::update_idp_impl(Self::storage(state)?, id, idp).await
    }
}

/// Linkage anchor — see ADR-0018. Referenced by the `keystone` crate's
/// `build.rs`-generated `_ANCHORS` static so the linker extracts `.rlib`
/// members, keeping `inventory::submit!` sections visible at runtime.
#[allow(dead_code)]
pub fn anchor() {}

inventory::submit! {
    BackendRegistration::<dyn FederationBackend> {
        name: "raft",
        selected: |_| true,
        build: |_cfg| Box::pin(async {
            Ok(Arc::new(RaftBackend::default()) as Arc<dyn FederationBackend>)
        }),
    }
}

#[cfg(test)]
mod tests;

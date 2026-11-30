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
//! # OpenStack Keystone Raft driver for the role provider
//!
//! Roles live in the `role` keyspace keyed by the role ID. The pair of the
//! domain and the name of a role is unique, which the `role_name` keyspace
//! enforces: the name entry is created together with the role in a single
//! transaction with `CreateIfAbsent`, so a duplicate fails as a conflict.
//!
//! The imply rules live in the `role_imply` keyspace keyed
//! `<prior length>:<prior>:<implied>`. A rule holds nothing but the two
//! IDs; the names and domains of the roles are looked up when the rules are
//! read, so a renamed role is never stale in a rule.
//!
//! The resolved inference is needed by every token validation, so it is kept
//! in memory for one revision of the two keyspaces. The leader vouches for the
//! revision, and a node that cannot reads the keyspaces through.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use openstack_keystone_core::keystone::ServiceState;
use openstack_keystone_core::plugin_manager::BackendRegistration;
use openstack_keystone_core::role::RoleProviderError;
use openstack_keystone_core::role::backend::RoleBackend;
use openstack_keystone_core_types::role::*;
use openstack_keystone_distributed_storage::{
    ApiStoreError, Metadata, Mutation, ReadConsistency, StorageApi, StoreDataEnvelope,
    require_no_conflict,
};

/// Keyspace of the roles.
const ROLE_KEYSPACE: &str = "role";

/// Keyspace of the unique `(domain, name)` entries of the roles.
const NAME_KEYSPACE: &str = "role_name";

/// Keyspace of the imply rules.
const IMPLY_KEYSPACE: &str = "role_imply";

/// A stored role.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RoleRecord {
    description: Option<String>,
    /// `None` for a global role.
    domain_id: Option<String>,
    /// The additional properties as a JSON object. A string, so that the
    /// storage format does not depend on how a value is encoded.
    extra: String,
    id: String,
    immutable: Option<bool>,
    name: String,
}

impl RoleRecord {
    fn new(params: RoleCreate) -> Result<Self, RoleProviderError> {
        Ok(Self {
            description: params.description,
            domain_id: params.domain_id,
            extra: serde_json::to_string(&params.extra)?,
            id: params
                .id
                .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()),
            immutable: params.options.and_then(|options| options.immutable),
            name: params.name,
        })
    }

    fn name_key(&self) -> String {
        name_key(self.domain_id.as_deref(), &self.name)
    }

    fn to_role(&self) -> Result<Role, RoleProviderError> {
        Ok(Role {
            description: self.description.clone(),
            domain_id: self.domain_id.clone(),
            extra: serde_json::from_str::<HashMap<String, Value>>(&self.extra)?,
            id: self.id.clone(),
            name: self.name.clone(),
            options: RoleOptions {
                immutable: self.immutable,
            },
        })
    }

    fn to_ref(&self) -> RoleRef {
        RoleRef {
            domain_id: self.domain_id.clone(),
            id: self.id.clone(),
            name: Some(self.name.clone()),
        }
    }
}

/// Key of the unique `(domain, name)` entry. A global role has no domain,
/// and the length of the domain keeps a domain from running into a name.
fn name_key(domain_id: Option<&str>, name: &str) -> String {
    match domain_id {
        Some(domain) => format!("d{}:{domain}:{name}", domain.len()),
        None => format!("g:{name}"),
    }
}

/// Key of an imply rule.
fn imply_key(prior_role_id: &str, implied_role_id: &str) -> String {
    format!("{}:{prior_role_id}:{implied_role_id}", prior_role_id.len())
}

/// Prefix of the keys of the rules of one prior role.
fn imply_prefix(prior_role_id: &str) -> String {
    format!("{}:{prior_role_id}:", prior_role_id.len())
}

/// The IDs of the prior and the implied role from the key of a rule.
fn split_imply_key(key: &str) -> Option<(String, String)> {
    let (len, rest) = key.split_once(':')?;
    let len: usize = len.parse().ok()?;
    let prior = rest.get(..len)?;
    let implied = rest.get(len..)?.strip_prefix(':')?;
    Some((prior.to_owned(), implied.to_owned()))
}

fn driver<E: std::fmt::Display>(e: E) -> RoleProviderError {
    RoleProviderError::Driver(e.to_string())
}

/// The failure of a commit, so that the conflict can be told from the rest.
struct Failure(RoleProviderError);

impl From<ApiStoreError> for Failure {
    fn from(e: ApiStoreError) -> Self {
        Self(driver(e))
    }
}

/// Commits `mutations`; any conflict is reported with `conflict`.
async fn commit(
    storage: &dyn StorageApi,
    mutations: Vec<Mutation>,
    conflict: impl FnOnce() -> String,
) -> Result<(), RoleProviderError> {
    require_no_conflict(storage.transaction(mutations).await, || {
        Failure(RoleProviderError::Conflict(conflict()))
    })
    .map(|_| ())
    .map_err(|Failure(e)| e)
}

/// The rules and the roles in memory, valid for one revision of the keyspaces.
#[derive(Default)]
struct Snapshot {
    revision: Option<Vec<u64>>,
    inference: Arc<RoleInference>,
}

/// Raft role backend.
#[derive(Default)]
pub struct RaftBackend {
    snapshot: RwLock<Snapshot>,
}

impl RaftBackend {
    fn storage(state: &ServiceState) -> Result<&dyn StorageApi, RoleProviderError> {
        state
            .storage
            .as_deref()
            .ok_or_else(|| RoleProviderError::Driver("distributed storage is not available".into()))
    }

    async fn get_record(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<Option<StoreDataEnvelope<RoleRecord>>, RoleProviderError> {
        storage
            .get_by_key(id.as_bytes(), Some(ROLE_KEYSPACE))
            .await
            .map_err(driver)?
            .map(|envelope| envelope.try_deserialize::<RoleRecord>())
            .transpose()
            .map_err(driver)
    }

    /// The roles with the given IDs. More than one role is read with a single
    /// scan instead of one leader round-trip per role.
    async fn get_records(
        storage: &dyn StorageApi,
        ids: &BTreeSet<&str>,
    ) -> Result<HashMap<String, RoleRecord>, RoleProviderError> {
        let mut res = HashMap::with_capacity(ids.len());
        if ids.len() > 1 {
            for record in Self::list_records(storage).await? {
                if ids.contains(record.id.as_str()) {
                    res.insert(record.id.clone(), record);
                }
            }
        } else {
            for id in ids {
                if let Some(record) = Self::get_record(storage, id).await? {
                    res.insert((*id).to_string(), record.data);
                }
            }
        }
        Ok(res)
    }

    /// Mutation that only guards the role against a concurrent change: the
    /// record is written back unchanged, so a change in between conflicts.
    fn guard_role(current: &StoreDataEnvelope<RoleRecord>) -> Result<Mutation, RoleProviderError> {
        Mutation::set(
            current.data.id.clone(),
            &current.data,
            current.metadata.new_revision(),
            Some(ROLE_KEYSPACE),
            Some(current.metadata.revision),
        )
        .map_err(driver)
    }

    async fn list_records(storage: &dyn StorageApi) -> Result<Vec<RoleRecord>, RoleProviderError> {
        storage
            .prefix(b"", Some(ROLE_KEYSPACE))
            .await
            .map_err(driver)?
            .into_iter()
            .map(|(_, envelope)| {
                envelope
                    .try_deserialize::<RoleRecord>()
                    .map(|e| e.data)
                    .map_err(driver)
            })
            .collect()
    }

    async fn create_impl(
        storage: &dyn StorageApi,
        params: RoleCreate,
    ) -> Result<Role, RoleProviderError> {
        let record = RoleRecord::new(params)?;
        let mutations = vec![
            Mutation::create_if_absent(
                record.id.clone(),
                &record,
                Metadata::new(),
                Some(ROLE_KEYSPACE),
            )
            .map_err(driver)?,
            Mutation::create_if_absent(
                record.name_key(),
                &record.id,
                Metadata::new(),
                Some(NAME_KEYSPACE),
            )
            .map_err(driver)?,
        ];
        commit(storage, mutations, || {
            format!(
                "role {} or the name {} in the domain already exists",
                record.id, record.name
            )
        })
        .await?;
        record.to_role()
    }

    async fn update_impl(
        storage: &dyn StorageApi,
        role_id: &str,
        update: RoleUpdate,
    ) -> Result<Role, RoleProviderError> {
        let current = Self::get_record(storage, role_id)
            .await?
            .ok_or_else(|| RoleProviderError::RoleNotFound(role_id.to_string()))?;
        let mut record = current.data.clone();
        if let Some(name) = update.name {
            record.name = name;
        }
        if let Some(description) = update.description {
            record.description = description;
        }
        if !update.extra.is_empty() {
            record.extra = serde_json::to_string(&update.extra)?;
        }
        if let Some(options) = update.options
            && options.immutable.is_some()
        {
            record.immutable = options.immutable;
        }

        let mut mutations = vec![
            Mutation::set(
                role_id,
                &record,
                current.metadata.new_revision(),
                Some(ROLE_KEYSPACE),
                Some(current.metadata.revision),
            )
            .map_err(driver)?,
        ];
        if record.name_key() != current.data.name_key() {
            mutations.push(Mutation::remove(
                current.data.name_key(),
                Some(NAME_KEYSPACE),
                None,
            ));
            mutations.push(
                Mutation::create_if_absent(
                    record.name_key(),
                    &record.id,
                    Metadata::new(),
                    Some(NAME_KEYSPACE),
                )
                .map_err(driver)?,
            );
        }
        commit(storage, mutations, || {
            format!(
                "role {role_id} was changed concurrently or the name {} in the domain already exists",
                record.name
            )
        })
        .await?;
        record.to_role()
    }

    async fn delete_impl(storage: &dyn StorageApi, id: &str) -> Result<(), RoleProviderError> {
        let Some(current) = Self::get_record(storage, id).await? else {
            return Ok(());
        };
        // Guarded by the revision: a concurrent rename, or a rule created
        // for the role meanwhile, conflicts instead of leaving stale entries.
        let mut mutations = vec![
            Mutation::remove(id, Some(ROLE_KEYSPACE), Some(current.metadata.revision)),
            Mutation::remove(current.data.name_key(), Some(NAME_KEYSPACE), None),
        ];
        // The rules the role takes part in go with it.
        for (key, _) in storage
            .prefix(b"", Some(IMPLY_KEYSPACE))
            .await
            .map_err(driver)?
        {
            if split_imply_key(&key).is_some_and(|(prior, implied)| prior == id || implied == id) {
                mutations.push(Mutation::remove(key, Some(IMPLY_KEYSPACE), None));
            }
        }
        commit(storage, mutations, || {
            format!("role {id} was changed concurrently")
        })
        .await
    }

    async fn create_rule_impl(
        storage: &dyn StorageApi,
        prior_role_id: &str,
        implied_role_id: &str,
    ) -> Result<RoleImply, RoleProviderError> {
        let prior = Self::get_record(storage, prior_role_id)
            .await?
            .ok_or_else(|| RoleProviderError::RoleNotFound(prior_role_id.to_string()))?;
        let implied = Self::get_record(storage, implied_role_id)
            .await?
            .ok_or_else(|| RoleProviderError::RoleNotFound(implied_role_id.to_string()))?;
        // Both roles are guarded, so a delete of one of them in between
        // conflicts instead of leaving a dangling rule.
        let mut mutations = vec![
            Mutation::create_if_absent(
                imply_key(prior_role_id, implied_role_id),
                (),
                Metadata::new(),
                Some(IMPLY_KEYSPACE),
            )
            .map_err(driver)?,
            Self::guard_role(&prior)?,
        ];
        if implied_role_id != prior_role_id {
            mutations.push(Self::guard_role(&implied)?);
        }
        commit(storage, mutations, || {
            format!(
                "role {prior_role_id} already implies {implied_role_id} or a role was changed concurrently"
            )
        })
        .await?;
        Ok(RoleImply {
            prior_role: prior.data.to_ref(),
            implied_role: implied.data.to_ref(),
        })
    }

    async fn get_rule_impl(
        storage: &dyn StorageApi,
        prior_role_id: &str,
        implied_role_id: &str,
    ) -> Result<Option<RoleImply>, RoleProviderError> {
        if !storage
            .contains_key(
                imply_key(prior_role_id, implied_role_id).as_bytes(),
                Some(IMPLY_KEYSPACE),
            )
            .await
            .map_err(driver)?
        {
            return Ok(None);
        }
        let (Some(prior), Some(implied)) = (
            Self::get_record(storage, prior_role_id).await?,
            Self::get_record(storage, implied_role_id).await?,
        ) else {
            return Ok(None);
        };
        Ok(Some(RoleImply {
            prior_role: prior.data.to_ref(),
            implied_role: implied.data.to_ref(),
        }))
    }

    /// The rules whose key starts with `prefix`, with the roles resolved.
    async fn rules(
        storage: &dyn StorageApi,
        prefix: &str,
    ) -> Result<Vec<RoleImply>, RoleProviderError> {
        let mut refs: HashMap<String, Option<RoleRef>> = HashMap::new();
        if prefix.is_empty() {
            // The full load resolves every role: one scan, not one read each.
            for record in Self::list_records(storage).await? {
                refs.insert(record.id.clone(), Some(record.to_ref()));
            }
        }
        let mut res = Vec::new();
        for (key, _) in storage
            .prefix(prefix.as_bytes(), Some(IMPLY_KEYSPACE))
            .await
            .map_err(driver)?
        {
            let Some((prior, implied)) = split_imply_key(&key) else {
                continue;
            };
            for id in [&prior, &implied] {
                if !refs.contains_key(id) && !prefix.is_empty() {
                    let role = Self::get_record(storage, id)
                        .await?
                        .map(|record| record.data.to_ref());
                    refs.insert(id.clone(), role);
                }
            }
            // A rule of a role that is gone is skipped.
            if let (Some(Some(prior_role)), Some(Some(implied_role))) =
                (refs.get(&prior), refs.get(&implied))
            {
                res.push(RoleImply {
                    prior_role: prior_role.clone(),
                    implied_role: implied_role.clone(),
                });
            }
        }
        Ok(res)
    }

    async fn rules_by_priors_impl(
        storage: &dyn StorageApi,
        prior_role_ids: &[&str],
    ) -> Result<Vec<RoleImply>, RoleProviderError> {
        let mut res = Vec::new();
        let mut seen = BTreeSet::new();
        for prior in prior_role_ids {
            if seen.insert(*prior) {
                res.extend(Self::rules(storage, &imply_prefix(prior)).await?);
            }
        }
        Ok(res)
    }

    async fn list_impl(
        storage: &dyn StorageApi,
        params: &RoleListParameters,
    ) -> Result<Vec<Role>, RoleProviderError> {
        let mut records = match &params.ids {
            Some(ids) if ids.is_empty() => return Ok(Vec::new()),
            // The lookup of the assigned roles (every token validation) reads
            // the roles it needs only.
            Some(ids) => {
                let ids: BTreeSet<&str> = ids.iter().map(|id| id.as_str()).collect();
                Self::get_records(storage, &ids)
                    .await?
                    .into_values()
                    .collect()
            }
            None => Self::list_records(storage).await?,
        };
        records.retain(|record| {
            params
                .domain_id
                .as_ref()
                .is_none_or(|domain| *domain == record.domain_id)
                && params.name.as_ref().is_none_or(|name| *name == record.name)
        });
        records.sort_by(|a, b| a.id.cmp(&b.id));
        if let Some(marker) = &params.pagination.marker {
            if params.pagination.page_reverse {
                records.retain(|x| x.id.as_str() < marker.as_str());
            } else {
                records.retain(|x| x.id.as_str() > marker.as_str());
            }
        }
        // One more than the limit, so the API layer tells whether a further
        // page exists.
        if let Some(limit) = params.pagination.limit {
            let limit = usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX);
            if params.pagination.page_reverse {
                if records.len() > limit {
                    records = records.split_off(records.len() - limit);
                }
            } else {
                records.truncate(limit);
            }
        }
        records
            .iter()
            .map(|record| {
                let mut role = record.to_role()?;
                if params.skip_options {
                    role.options = RoleOptions::default();
                }
                Ok(role)
            })
            .collect()
    }

    /// The resolved inference, from memory when neither keyspace changed.
    async fn inference(
        &self,
        storage: &dyn StorageApi,
    ) -> Result<Arc<RoleInference>, RoleProviderError> {
        // Always linearizable: a change of the rules must be honoured by the
        // next validation.
        let revision = storage
            .keyspace_revisions(
                &[ROLE_KEYSPACE, IMPLY_KEYSPACE],
                ReadConsistency::Linearizable,
            )
            .await
            .map_err(driver)?;
        if let Some(revision) = &revision
            && let snapshot = self.snapshot.read().unwrap_or_else(|p| p.into_inner())
            && snapshot.revision.as_ref() == Some(revision)
        {
            return Ok(snapshot.inference.clone());
        }
        let rules = Self::rules(storage, "").await?;
        let inference = Arc::new(RoleInference::from_rules(&rules));
        if let Some(revision) = revision {
            // The revisions were read before the rules, so a write in
            // between only makes the next call reload.
            *self.snapshot.write().unwrap_or_else(|p| p.into_inner()) = Snapshot {
                revision: Some(revision),
                inference: inference.clone(),
            };
        }
        Ok(inference)
    }

    async fn expand_impl(
        &self,
        storage: &dyn StorageApi,
        roles: &mut Vec<RoleRef>,
    ) -> Result<(), RoleProviderError> {
        let inference = self.inference(storage).await?;
        let mut role_ids: BTreeSet<String> = roles.iter().map(|role| role.id.clone()).collect();
        let mut implied_roles: Vec<RoleRef> = Vec::new();
        for implied in roles
            .iter()
            .flat_map(|role| inference.implied(&role.id).iter())
        {
            if role_ids.insert(implied.id.clone()) {
                implied_roles.push(implied.clone());
            }
        }
        roles.extend(implied_roles);
        // The request may only carry the IDs: fill in the name and the domain.
        let missing: BTreeSet<&str> = roles
            .iter()
            .filter(|role| role.name.is_none())
            .map(|role| role.id.as_str())
            .collect();
        let known = Self::get_records(storage, &missing).await?;
        for role in roles.iter_mut().filter(|role| role.name.is_none()) {
            let record = known
                .get(&role.id)
                .ok_or_else(|| RoleProviderError::RoleNotFound(role.id.clone()))?;
            role.name = Some(record.name.clone());
            role.domain_id = record.domain_id.clone();
        }
        Ok(())
    }
}

#[async_trait]
impl RoleBackend for RaftBackend {
    #[tracing::instrument(name = "driver.raft.role.create_role", level = "debug", skip_all)]
    async fn create_role(
        &self,
        state: &ServiceState,
        params: RoleCreate,
    ) -> Result<Role, RoleProviderError> {
        Self::create_impl(Self::storage(state)?, params).await
    }

    #[tracing::instrument(
        name = "driver.raft.role.create_role_imply_rule",
        level = "debug",
        skip_all,
        fields(prior_role_id = %prior_role_id, implied_role_id = %implied_role_id)
    )]
    async fn create_role_imply_rule<'a>(
        &self,
        state: &ServiceState,
        prior_role_id: &'a str,
        implied_role_id: &'a str,
    ) -> Result<RoleImply, RoleProviderError> {
        Self::create_rule_impl(Self::storage(state)?, prior_role_id, implied_role_id).await
    }

    #[tracing::instrument(
        name = "driver.raft.role.check_role_imply_rule",
        level = "debug",
        skip_all,
        fields(prior_role_id = %prior_role_id, implied_role_id = %implied_role_id)
    )]
    async fn check_role_imply_rule<'a>(
        &self,
        state: &ServiceState,
        prior_role_id: &'a str,
        implied_role_id: &'a str,
    ) -> Result<bool, RoleProviderError> {
        Ok(
            Self::get_rule_impl(Self::storage(state)?, prior_role_id, implied_role_id)
                .await?
                .is_some(),
        )
    }

    #[tracing::instrument(name = "driver.raft.role.update_role", level = "debug", skip_all, fields(role_id = %role_id))]
    async fn update_role<'a>(
        &self,
        state: &ServiceState,
        role_id: &'a str,
        role: RoleUpdate,
    ) -> Result<Role, RoleProviderError> {
        Self::update_impl(Self::storage(state)?, role_id, role).await
    }

    #[tracing::instrument(name = "driver.raft.role.delete_role", level = "debug", skip_all, fields(id = %id))]
    async fn delete_role<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), RoleProviderError> {
        Self::delete_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(
        name = "driver.raft.role.delete_role_imply_rule",
        level = "debug",
        skip_all,
        fields(prior_role_id = %prior_role_id, implied_role_id = %implied_role_id)
    )]
    async fn delete_role_imply_rule<'a>(
        &self,
        state: &ServiceState,
        prior_role_id: &'a str,
        implied_role_id: &'a str,
    ) -> Result<(), RoleProviderError> {
        commit(
            Self::storage(state)?,
            vec![Mutation::remove(
                imply_key(prior_role_id, implied_role_id),
                Some(IMPLY_KEYSPACE),
                None,
            )],
            || format!("rule {prior_role_id} -> {implied_role_id} was changed concurrently"),
        )
        .await
    }

    #[tracing::instrument(
        name = "driver.raft.role.expand_implied_roles",
        level = "debug",
        skip_all
    )]
    async fn expand_implied_roles(
        &self,
        state: &ServiceState,
        roles: &mut Vec<RoleRef>,
    ) -> Result<(), RoleProviderError> {
        self.expand_impl(Self::storage(state)?, roles).await
    }

    #[tracing::instrument(
        name = "driver.raft.role.get_role_inference",
        level = "debug",
        skip_all
    )]
    async fn get_role_inference(
        &self,
        state: &ServiceState,
    ) -> Result<Arc<RoleInference>, RoleProviderError> {
        self.inference(Self::storage(state)?).await
    }

    #[tracing::instrument(name = "driver.raft.role.get_role", level = "debug", skip_all, fields(id = %id))]
    async fn get_role<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<Role>, RoleProviderError> {
        Self::get_record(Self::storage(state)?, id)
            .await?
            .map(|record| record.data.to_role())
            .transpose()
    }

    #[tracing::instrument(
        name = "driver.raft.role.get_role_imply_rule",
        level = "debug",
        skip_all,
        fields(prior_role_id = %prior_role_id, implied_role_id = %implied_role_id)
    )]
    async fn get_role_imply_rule<'a>(
        &self,
        state: &ServiceState,
        prior_role_id: &'a str,
        implied_role_id: &'a str,
    ) -> Result<Option<RoleImply>, RoleProviderError> {
        Self::get_rule_impl(Self::storage(state)?, prior_role_id, implied_role_id).await
    }

    #[tracing::instrument(
        name = "driver.raft.role.list_role_imply_rules",
        level = "debug",
        skip_all
    )]
    async fn list_role_imply_rules(
        &self,
        state: &ServiceState,
    ) -> Result<Vec<RoleImply>, RoleProviderError> {
        Self::rules(Self::storage(state)?, "").await
    }

    #[tracing::instrument(name = "driver.raft.role.list_role_imply_rules_by_prior", level = "trace", skip_all, fields(prior_role_id = %prior_role_id))]
    async fn list_role_imply_rules_by_prior<'a>(
        &self,
        state: &ServiceState,
        prior_role_id: &'a str,
    ) -> Result<Vec<RoleImply>, RoleProviderError> {
        Self::rules_by_priors_impl(Self::storage(state)?, &[prior_role_id]).await
    }

    #[tracing::instrument(name = "driver.raft.role.list_role_imply_rules_by_priors", level = "debug", skip_all, fields(count = prior_role_ids.len()))]
    async fn list_role_imply_rules_by_priors<'a>(
        &self,
        state: &ServiceState,
        prior_role_ids: &[&'a str],
    ) -> Result<Vec<RoleImply>, RoleProviderError> {
        Self::rules_by_priors_impl(Self::storage(state)?, prior_role_ids).await
    }

    #[tracing::instrument(name = "driver.raft.role.list_roles", level = "debug", skip_all, fields(params = ?params))]
    async fn list_roles(
        &self,
        state: &ServiceState,
        params: &RoleListParameters,
    ) -> Result<Vec<Role>, RoleProviderError> {
        Self::list_impl(Self::storage(state)?, params).await
    }
}

/// Linkage anchor — see ADR-0018. Referenced by the `keystone` crate's
/// `build.rs`-generated `_ANCHORS` static so the linker extracts `.rlib`
/// members, keeping `inventory::submit!` sections visible at runtime.
#[allow(dead_code)]
pub fn anchor() {}

inventory::submit! {
    BackendRegistration::<dyn RoleBackend> {
        name: "raft",
        selected: |_| true,
        build: |_cfg| Box::pin(async {
            Ok(Arc::new(RaftBackend::default()) as Arc<dyn RoleBackend>)
        }),
    }
}

#[cfg(test)]
mod tests;

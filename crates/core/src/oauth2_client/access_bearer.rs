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
//! # `client_credentials` access token as a bearer of Keystone's own API
//!
//! The OAuth2 provider issues `aud: openstack-apis` access tokens on the
//! `client_credentials` grant (ADR 0026 §4). Downstream services verify them
//! offline; this module lets Keystone's own API accept the same token (ADR 0049
//! section 9).
//!
//! The token is an anchor, not a source of authority: it names the client, the
//! issuer and the ruleset version it was minted from. Keystone verifies it and
//! then re-runs the client through the mapping engine, exactly as `/token`
//! did, so a disabled client, a removed grant, a changed ruleset or a deleted
//! scope stops the token at once. The roles in the token are never used.
//!
//! Only the plain `client_credentials` token is accepted. Delegated tokens
//! (service grant, on-behalf-of) keep their SVID-bound path
//! ([`super::bound_bearer`]), and the OIDC access token has no OpenStack
//! audience.

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use thiserror::Error;

use openstack_keystone_core_types::auth::AuthenticationError;
use openstack_keystone_core_types::oauth2_client::{
    Confirmation, DelegationContext, GrantType, OpenStackAccessTokenClaims,
};

use crate::auth::{ExecutionContext, ValidatedSecurityContext};
use crate::keystone::ServiceState;
use crate::oauth2_client::hydrate_client_credentials_context;
use crate::oauth2_client::verify::verify_openstack_access_token;
use crate::oauth2_key::Oauth2KeyProviderError;

/// The OpenStack service type of Keystone, accepted in a narrowed `aud`.
const IDENTITY_SERVICE_TYPE: &str = "identity";

/// `token_use` of an access token for OpenStack services.
const ACCESS_TOKEN_USE: &str = "access";

/// Why the token was not accepted. The caller answers `401` for every one of
/// them except [`Self::Provider`], a failure that says nothing about the
/// token and is answered as unavailable; the reason is for the log only.
#[derive(Debug, Error)]
pub enum AccessBearerError {
    /// No `public_endpoint` is configured, so no issuer can be trusted.
    #[error("no public endpoint is configured")]
    NoIssuer,
    /// Malformed, expired, revoked or signed by another party.
    #[error("the access token is not valid: {0}")]
    InvalidToken(String),
    /// A valid token that is not a plain `client_credentials` token.
    #[error("the access token is not a plain client_credentials token")]
    NotSupported,
    /// The client or the mapping behind the token is gone or changed.
    #[error("the client behind the access token is no longer usable: {0}")]
    ClientGone(String),
    /// A storage or provider failure.
    #[error("{0}")]
    Provider(String),
}

impl AccessBearerError {
    /// The `reason` label of the authentication metrics.
    #[must_use]
    pub const fn metric_reason(&self) -> &'static str {
        match self {
            Self::NoIssuer => "NoIssuer",
            Self::InvalidToken(_) => "InvalidToken",
            Self::NotSupported => "NotSupported",
            Self::ClientGone(_) => "ClientGone",
            Self::Provider(_) => "ProviderError",
        }
    }
}

/// Whether the credential looks like an access token of the OAuth2 provider
/// (a JWT whose payload has `token_use: access`). Nothing is verified: the
/// result only selects the verifier, and legacy JWS tokens never carry the
/// claim.
///
/// The `client_credentials` token is told apart from a Keystone OAuth2 token
/// by this claim only, because it keeps the default `typ: JWT`. The token
/// service takes `typ: at+jwt` first (`detect_format`), so the issuer must
/// never give the access token that `typ`; a test pins the routing.
#[must_use]
pub fn looks_like_access_token(credential: &str) -> bool {
    let mut segments = credential.split('.');
    let (Some(_), Some(payload), Some(_), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    peek(payload, "token_use").as_deref() == Some(ACCESS_TOKEN_USE)
}

/// Authenticate a `client_credentials` access token presented to the API.
///
/// Returns the freshly resolved context together with the token's `cnf`, which
/// the caller must enforce against the request's DPoP proof.
///
/// # Errors
/// [`AccessBearerError`] for every refusal.
pub async fn authenticate_access_bearer(
    state: &ServiceState,
    token: &str,
) -> Result<(ValidatedSecurityContext, Option<Confirmation>), AccessBearerError> {
    let (public_endpoint, signing_algorithm) = {
        let config = state.config_manager.config.read().await;
        (
            config.default.public_endpoint.clone(),
            crate::oauth2_key::signing_algorithm(config.oauth2.signing_algorithm),
        )
    };
    let prefix = format!(
        "{}/v4/oauth2/",
        public_endpoint
            .map(|e| e.to_string())
            .ok_or(AccessBearerError::NoIssuer)?
            .trim_end_matches('/')
    );
    let domain_id = token
        .split('.')
        .nth(1)
        .and_then(|payload| peek(payload, "iss"))
        .and_then(|iss| iss.strip_prefix(&prefix).map(str::to_string))
        .filter(|d| !d.is_empty() && !d.contains('/'))
        .ok_or_else(|| AccessBearerError::InvalidToken("unknown issuer".into()))?;
    let issuer = format!("{prefix}{domain_id}");

    let keys = state.provider.get_oauth2_key_provider();
    let jwks = keys.jwks(state, &domain_id).await.map_err(|e| match e {
        // An issuer naming a domain without keys is a bad token.
        Oauth2KeyProviderError::NotFound(_) => AccessBearerError::InvalidToken(e.to_string()),
        e => AccessBearerError::Provider(e.to_string()),
    })?;
    // The domain comes from the unverified `iss`, so nothing but the key
    // lookup may happen before the signature is checked. The revocation
    // list is read afterwards, as a point lookup of the verified `jti`: a
    // forged token must not cost a read of the whole list.
    let claims = verify_openstack_access_token(
        token,
        &jwks,
        signing_algorithm,
        std::slice::from_ref(&issuer),
        Some(IDENTITY_SERVICE_TYPE),
        &HashSet::new(),
    )
    .map_err(|e| AccessBearerError::InvalidToken(e.to_string()))?;
    if keys
        .is_jti_revoked(state, &domain_id, &claims.jti)
        .await
        .map_err(|e| AccessBearerError::Provider(e.to_string()))?
    {
        return Err(AccessBearerError::InvalidToken(format!(
            "jti `{}` has been revoked",
            claims.jti
        )));
    }

    if claims.act.is_some() || !matches!(claims.delegation_context, DelegationContext::Plain) {
        return Err(AccessBearerError::NotSupported);
    }
    let vsc = rehydrate(state, &domain_id, &claims).await?;
    Ok((vsc, claims.cnf))
}

/// Run the client named by the token through the mapping engine again and
/// check that it still is the principal and the ruleset the token was minted
/// from.
async fn rehydrate(
    state: &ServiceState,
    domain_id: &str,
    claims: &OpenStackAccessTokenClaims,
) -> Result<ValidatedSecurityContext, AccessBearerError> {
    let client = state
        .provider
        .get_oauth2_client_provider()
        .get_by_client_id(&ExecutionContext::internal(state), &claims.client_id)
        .await
        .map_err(|e| AccessBearerError::Provider(e.to_string()))?
        .filter(|c| c.enabled && c.domain_id == domain_id)
        .filter(|c| c.grant_types.contains(&GrantType::ClientCredentials))
        .ok_or_else(|| AccessBearerError::ClientGone("unknown or disabled client".into()))?;

    let (vsc, ruleset_version) = hydrate_client_credentials_context(state, &client)
        .await
        .map_err(|e| match e {
            // A storage failure is not a verdict on the client.
            AuthenticationError::Provider { .. } => AccessBearerError::Provider(e.to_string()),
            e => AccessBearerError::ClientGone(e.to_string()),
        })?;
    if ruleset_version != claims.keystone_ruleset_version {
        return Err(AccessBearerError::ClientGone(
            "the mapping ruleset changed since the token was issued".into(),
        ));
    }
    let same_subject = matches!(
        &vsc.inner().principal().identity,
        openstack_keystone_core_types::auth::IdentityInfo::Principal(p) if p.id == claims.sub
    );
    if !same_subject {
        return Err(AccessBearerError::ClientGone(
            "the token subject is not the client's principal".into(),
        ));
    }
    Ok(vsc)
}

/// A string claim of a JWT payload segment, read without verifying anything.
fn peek(payload: &str, claim: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get(claim)?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::JwkSet};
    use openstack_keystone_core_types::oauth2_client::{
        ActClaim, ActSubType, Audience, OpenStackContext, OpenStackScope,
    };
    use openstack_keystone_key_repository::asymmetric::{
        ActiveKeys, SigningAlgorithm, generate_keypair, to_encoding_key,
    };

    use crate::mocks::MockOauth2KeyProvider;
    use crate::provider::Provider;
    use crate::tests::get_mocked_state;

    const ISSUER: &str = "https://ks.example/v4/oauth2/domain-1";

    fn claims() -> OpenStackAccessTokenClaims {
        let now = chrono::Utc::now().timestamp();
        OpenStackAccessTokenClaims {
            iss: ISSUER.to_string(),
            sub: "shadow-user".to_string(),
            aud: Audience::control_plane(),
            client_id: "client-1".to_string(),
            exp: now + 900,
            iat: now,
            nbf: now,
            jti: "jti-1".to_string(),
            keystone_ruleset_version: 1,
            amr: vec!["client_credentials".to_string()],
            token_use: "access".to_string(),
            delegation_context: DelegationContext::Plain,
            act: None,
            openstack_context: OpenStackContext {
                user_id: "shadow-user".to_string(),
                user_name: "client-1".to_string(),
                user_domain_id: None,
                scope: OpenStackScope::Project {
                    project_id: "project-1".to_string(),
                    project_domain_id: "domain-1".to_string(),
                    roles: Vec::new(),
                },
                roles: Vec::new(),
            },
            cnf: None,
        }
    }

    /// A signed token and the JWKS that verifies it.
    fn sign(claims: &OpenStackAccessTokenClaims) -> (String, JwkSet) {
        openstack_keystone_jwt_crypto::install().unwrap();
        let material = generate_keypair(SigningAlgorithm::Es256).unwrap();
        let key: EncodingKey = to_encoding_key(&material).unwrap();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(material.kid.clone());
        let token = encode(&header, claims, &key).unwrap();
        let jwks = crate::oauth2_key::jwks::active_keys_to_jwk_set(&ActiveKeys {
            primary: material,
            previous: None,
        })
        .unwrap();
        (token, jwks)
    }

    async fn run(token: &str, keys: MockOauth2KeyProvider) -> Result<(), AccessBearerError> {
        let mut config = openstack_keystone_config::Config::default();
        config.default.public_endpoint = Some("https://ks.example".parse().unwrap());
        let state = get_mocked_state(
            Some(config),
            Some(Provider::mocked_builder().mock_oauth2_key(keys)),
        )
        .await;
        authenticate_access_bearer(&state, token).await.map(|_| ())
    }

    #[tokio::test]
    async fn test_forged_token_does_not_read_the_revocation_list() {
        // Signed by a key that is not the domain's.
        let (token, _) = sign(&claims());
        let (_, other_jwks) = sign(&claims());
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks()
            .returning(move |_, _| Ok(other_jwks.clone()));
        keys.expect_revoked_jtis().never();
        keys.expect_is_jti_revoked().never();
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn test_revoked_jti_is_rejected() {
        let (token, jwks) = sign(&claims());
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
        keys.expect_revoked_jtis().never();
        keys.expect_is_jti_revoked()
            .withf(|_, d, j| d == "domain-1" && j == "jti-1")
            .once()
            .returning(|_, _, _| Ok(true));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(m)) if m.contains("revoked")
        ));
    }

    #[tokio::test]
    async fn test_delegated_and_actor_tokens_are_not_supported() {
        let mut delegated = claims();
        delegated.delegation_context = DelegationContext::Trust {
            project_id: "project-1".into(),
        };
        let mut actor = claims();
        actor.act = Some(ActClaim {
            client_id: "svc".into(),
            sub_type: ActSubType::Spiffe,
            sub: "spiffe://x/y".into(),
        });
        for c in [delegated, actor] {
            let (token, jwks) = sign(&c);
            let mut keys = MockOauth2KeyProvider::new();
            keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
            keys.expect_is_jti_revoked().returning(|_, _, _| Ok(false));
            let res = run(&token, keys).await;
            // Delegation invariants may refuse a hand-built token first;
            // either way it must not authenticate.
            assert!(
                matches!(
                    res,
                    Err(AccessBearerError::NotSupported | AccessBearerError::InvalidToken(_))
                ),
                "{res:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_backend_failures_are_not_a_verdict_on_the_token() {
        let (token, jwks) = sign(&claims());
        let broken = jwks.clone();
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks()
            .returning(|_, _| Err(Oauth2KeyProviderError::Crypto("x".into())));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::Provider(_))
        ));

        // No keys for the domain named by `iss`: the token is bad.
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks()
            .returning(|_, d| Err(Oauth2KeyProviderError::NotFound(d.into())));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(_))
        ));

        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(broken.clone()));
        keys.expect_is_jti_revoked()
            .returning(|_, _, _| Err(Oauth2KeyProviderError::Crypto("x".into())));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::Provider(_))
        ));
    }

    #[tokio::test]
    async fn test_unknown_issuer_is_rejected_before_any_lookup() {
        let mut other = claims();
        other.iss = "https://evil.example/v4/oauth2/domain-1".into();
        let (token, _) = sign(&other);
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().never();
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(_))
        ));
    }

    fn jwt(payload: &str) -> String {
        format!("h.{}.s", URL_SAFE_NO_PAD.encode(payload))
    }

    #[test]
    fn test_looks_like_access_token_ignores_typ() {
        // The routing is on the payload; `typ` must stay `JWT`.
        let header = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"ES256"}"#);
        let token = format!(
            "{header}.{}.s",
            URL_SAFE_NO_PAD.encode(r#"{"token_use":"access"}"#)
        );
        assert!(looks_like_access_token(&token));
        assert_eq!(
            crate::token::format::detect_format(&token),
            crate::token::format::TokenFormat::Jws,
            "an access token must not be taken for an OAuth2 Keystone token"
        );
        let at_jwt = URL_SAFE_NO_PAD.encode(r#"{"typ":"at+jwt","alg":"ES256"}"#);
        assert_eq!(
            crate::token::format::detect_format(&format!("{at_jwt}.e30.s")),
            crate::token::format::TokenFormat::OAuth2
        );
    }

    #[test]
    fn test_looks_like_access_token() {
        assert!(looks_like_access_token(&jwt(r#"{"token_use":"access"}"#)));
        // Keystone tokens and legacy JWS tokens are not access tokens.
        assert!(!looks_like_access_token(&jwt(
            r#"{"token_use":"keystone"}"#
        )));
        assert!(!looks_like_access_token(&jwt(r#"{"sub":"x"}"#)));
        assert!(!looks_like_access_token(&jwt(r#"{"token_use":1}"#)));
        assert!(!looks_like_access_token("gAAAAABk"));
        assert!(!looks_like_access_token("a.b"));
        assert!(!looks_like_access_token("a.!!!.c"));
    }
}

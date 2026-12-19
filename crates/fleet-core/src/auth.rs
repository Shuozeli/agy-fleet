use std::collections::{HashMap, HashSet};

use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Employee,
    Reviewer,
    Admin,
}

impl Role {
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Role::Admin,
            "reviewer" => Role::Reviewer,
            _ => Role::Employee,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Employee => "employee",
            Role::Reviewer => "reviewer",
            Role::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub email: String,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtClaims {
    sub: String,
    email: Option<String>,
    hd: Option<String>,
    role: Option<String>,
    exp: usize,
    iat: Option<usize>,
    iss: Option<String>,
    aud: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// HS256 shared secret for studio-issued JWTs / dev tokens.
    pub jwt_secret: Option<String>,
    /// Optional RS256 public key PEM (e.g. Google Workspace OIDC signing key).
    pub oidc_rsa_public_key_pem: Option<String>,
    /// Optional expected JWT audience (`aud`).
    pub expected_audience: Option<String>,
    /// Optional expected JWT issuer (`iss`).
    pub expected_issuer: Option<String>,
    /// Enforces that caller emails belong to this Google Workspace domain.
    pub allowed_domain: Option<String>,
    /// Opt-in header auth (`x-employee-email`, `x-employee-role`) for local development/testing only.
    pub allow_dev_headers: bool,
    pub reviewer_emails: HashSet<String>,
    pub admin_emails: HashSet<String>,
    /// Per-worker shared authentication tokens (`worker_id -> token`).
    pub worker_tokens: HashMap<String, String>,
    /// Allow workers to register without a pre-configured token (local dev only).
    pub allow_insecure_worker_registration: bool,
}

#[derive(Debug, Clone)]
pub struct AuthProvider {
    config: AuthConfig,
}

impl AuthProvider {
    pub fn new(config: AuthConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    pub fn issue_hs256_token(&self, email: &str, role: Role, ttl_secs: i64) -> Result<String> {
        let secret = self.config.jwt_secret.as_deref().ok_or_else(|| {
            CoreError::Internal("jwt_secret is not configured for HS256 token issuance".to_string())
        })?;
        let now = Utc::now().timestamp();
        let exp = (now + ttl_secs.max(1)) as usize;
        let normalized = email.trim().to_lowercase();
        let hd = normalized.split('@').nth(1).map(|s| s.to_string());

        let claims = JwtClaims {
            sub: normalized.clone(),
            email: Some(normalized),
            hd,
            role: Some(role.as_str().to_string()),
            exp,
            iat: Some(now as usize),
            iss: self.config.expected_issuer.clone(),
            aud: self.config.expected_audience.clone(),
        };

        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .map_err(|e| CoreError::Internal(format!("failed to sign JWT: {e}")))
    }

    pub fn authenticate_bearer(&self, token: &str) -> Result<CallerIdentity> {
        let token = token.trim();
        if token.is_empty() {
            return Err(CoreError::Unauthenticated("empty bearer token".to_string()));
        }

        // Try RS256 OIDC public key first if configured, then HS256 secret.
        let mut last_err: Option<String> = None;

        if let Some(pem) = self.config.oidc_rsa_public_key_pem.as_deref() {
            let mut validation = Validation::new(Algorithm::RS256);
            self.apply_validation_rules(&mut validation);
            match DecodingKey::from_rsa_pem(pem.as_bytes())
                .and_then(|key| decode::<JwtClaims>(token, &key, &validation))
            {
                Ok(data) => return self.claims_to_identity(data.claims),
                Err(e) => last_err = Some(format!("RS256 verification failed: {e}")),
            }
        }

        if let Some(secret) = self.config.jwt_secret.as_deref() {
            let mut validation = Validation::new(Algorithm::HS256);
            self.apply_validation_rules(&mut validation);
            match decode::<JwtClaims>(
                token,
                &DecodingKey::from_secret(secret.as_bytes()),
                &validation,
            ) {
                Ok(data) => return self.claims_to_identity(data.claims),
                Err(e) => last_err = Some(format!("HS256 verification failed: {e}")),
            }
        }

        Err(CoreError::Unauthenticated(last_err.unwrap_or_else(|| {
            "no JWT verifier configured".to_string()
        })))
    }

    fn apply_validation_rules(&self, validation: &mut Validation) {
        if let Some(aud) = &self.config.expected_audience {
            validation.set_audience(&[aud.as_str()]);
        } else {
            validation.validate_aud = false;
        }
        if let Some(iss) = &self.config.expected_issuer {
            validation.set_issuer(&[iss.as_str()]);
        }
    }

    fn claims_to_identity(&self, claims: JwtClaims) -> Result<CallerIdentity> {
        let email = claims.email.unwrap_or(claims.sub).trim().to_lowercase();
        self.validate_email_domain(&email, claims.hd.as_deref())?;
        let role = self.resolve_role(&email, claims.role.as_deref());
        Ok(CallerIdentity { email, role })
    }

    fn validate_email_domain(&self, email: &str, hd_claim: Option<&str>) -> Result<()> {
        if !email.contains('@') {
            return Err(CoreError::Unauthenticated(format!(
                "invalid identity email '{email}'"
            )));
        }
        if let Some(allowed) = &self.config.allowed_domain {
            let allowed_lc = allowed.to_lowercase();
            let suffix = format!("@{allowed_lc}");
            if !email.ends_with(&suffix) {
                return Err(CoreError::PermissionDenied(format!(
                    "email '{email}' is outside Workspace domain '{allowed_lc}'"
                )));
            }
            if let Some(hd) = hd_claim {
                if hd.to_lowercase() != allowed_lc {
                    return Err(CoreError::PermissionDenied(format!(
                        "token hosted domain '{hd}' does not match '{allowed_lc}'"
                    )));
                }
            }
        }
        Ok(())
    }

    fn resolve_role(&self, email: &str, claim_role: Option<&str>) -> Role {
        if self.config.admin_emails.contains(email) {
            return Role::Admin;
        }
        if self.config.reviewer_emails.contains(email) {
            return Role::Reviewer;
        }
        claim_role
            .map(Role::from_str_lossy)
            .unwrap_or(Role::Employee)
    }

    pub fn authenticate_grpc_metadata(
        &self,
        meta: &tonic::metadata::MetadataMap,
    ) -> Result<CallerIdentity> {
        if let Some(auth_val) = meta.get("authorization") {
            let raw = auth_val
                .to_str()
                .map_err(|_| CoreError::Unauthenticated("invalid authorization header".into()))?;
            let token = raw
                .strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
                .ok_or_else(|| {
                    CoreError::Unauthenticated("authorization header must use Bearer scheme".into())
                })?;
            return self.authenticate_bearer(token);
        }

        if self.config.allow_dev_headers {
            if let Some(email_val) = meta.get("x-employee-email") {
                let email = email_val
                    .to_str()
                    .map_err(|_| {
                        CoreError::Unauthenticated("invalid x-employee-email header".into())
                    })?
                    .trim()
                    .to_lowercase();
                self.validate_email_domain(&email, None)?;
                let role_hint = meta.get("x-employee-role").and_then(|v| v.to_str().ok());
                let role = self.resolve_role(&email, role_hint);
                return Ok(CallerIdentity { email, role });
            }
        }

        Err(CoreError::Unauthenticated(
            "missing authentication credentials (Bearer JWT required)".to_string(),
        ))
    }

    pub fn authenticate_http_headers(&self, headers: &http::HeaderMap) -> Result<CallerIdentity> {
        if let Some(auth_val) = headers.get(http::header::AUTHORIZATION) {
            let raw = auth_val
                .to_str()
                .map_err(|_| CoreError::Unauthenticated("invalid authorization header".into()))?;
            let token = raw
                .strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
                .ok_or_else(|| {
                    CoreError::Unauthenticated("authorization header must use Bearer scheme".into())
                })?;
            return self.authenticate_bearer(token);
        }

        if self.config.allow_dev_headers {
            if let Some(email_val) = headers.get("x-employee-email") {
                let email = email_val
                    .to_str()
                    .map_err(|_| {
                        CoreError::Unauthenticated("invalid x-employee-email header".into())
                    })?
                    .trim()
                    .to_lowercase();
                self.validate_email_domain(&email, None)?;
                let role_hint = headers.get("x-employee-role").and_then(|v| v.to_str().ok());
                let role = self.resolve_role(&email, role_hint);
                return Ok(CallerIdentity { email, role });
            }
        }

        Err(CoreError::Unauthenticated(
            "missing authentication credentials".to_string(),
        ))
    }

    pub fn verify_worker_auth(&self, worker_id: &str, token: Option<&str>) -> Result<()> {
        if let Some(expected) = self.config.worker_tokens.get(worker_id) {
            let provided = token.ok_or_else(|| {
                CoreError::Unauthenticated(format!("worker '{worker_id}' missing x-worker-token"))
            })?;
            if constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
                return Ok(());
            }
            return Err(CoreError::PermissionDenied(format!(
                "invalid worker token for '{worker_id}'"
            )));
        }

        if self.config.allow_insecure_worker_registration {
            return Ok(());
        }

        Err(CoreError::PermissionDenied(format!(
            "worker '{worker_id}' is not registered in authorized worker roster"
        )))
    }

    /// Strict 1-to-1 seat ownership guard: even admins cannot borrow another employee's agy seat
    /// to run image generation, attach to their terminal, or perform OAuth login on their behalf.
    pub fn ensure_strict_seat_owner(
        caller: &CallerIdentity,
        target_employee_email: &str,
    ) -> Result<()> {
        if caller
            .email
            .eq_ignore_ascii_case(target_employee_email.trim())
        {
            Ok(())
        } else {
            Err(CoreError::PermissionDenied(format!(
                "1-to-1 seat isolation: '{}' cannot execute or authenticate on '{}''s agy worker",
                caller.email, target_employee_email
            )))
        }
    }

    pub fn can_review(caller: &CallerIdentity) -> bool {
        matches!(caller.role, Role::Reviewer | Role::Admin)
    }

    pub fn can_audit_all(caller: &CallerIdentity) -> bool {
        matches!(caller.role, Role::Reviewer | Role::Admin)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::metadata::{MetadataMap, MetadataValue};

    fn test_auth() -> AuthProvider {
        let mut admins = HashSet::new();
        admins.insert("lead@studio.example.com".to_string());
        let mut tokens = HashMap::new();
        tokens.insert(
            "agy-worker-alice".to_string(),
            "super-secret-worker-token".to_string(),
        );

        AuthProvider::new(AuthConfig {
            jwt_secret: Some("unit-test-hs256-secret-key".to_string()),
            allowed_domain: Some("studio.example.com".to_string()),
            allow_dev_headers: false,
            admin_emails: admins,
            worker_tokens: tokens,
            ..Default::default()
        })
    }

    #[test]
    fn issues_and_verifies_hs256_jwt() {
        let auth = test_auth();
        let jwt = auth
            .issue_hs256_token("alice@studio.example.com", Role::Employee, 3600)
            .expect("sign jwt");

        let mut meta = MetadataMap::new();
        meta.insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {jwt}")).unwrap(),
        );

        let id = auth.authenticate_grpc_metadata(&meta).expect("auth ok");
        assert_eq!(id.email, "alice@studio.example.com");
        assert_eq!(id.role, Role::Employee);
    }

    #[test]
    fn rejects_wrong_workspace_domain() {
        let auth = test_auth();
        let jwt = auth
            .issue_hs256_token("outsider@gmail.com", Role::Employee, 3600)
            .expect("sign jwt");
        assert!(matches!(
            auth.authenticate_bearer(&jwt),
            Err(CoreError::PermissionDenied(_))
        ));
    }

    #[test]
    fn enforces_strict_one_to_one_seat_ownership() {
        let alice = CallerIdentity {
            email: "alice@studio.example.com".into(),
            role: Role::Employee,
        };
        let lead = CallerIdentity {
            email: "lead@studio.example.com".into(),
            role: Role::Admin,
        };

        assert!(AuthProvider::ensure_strict_seat_owner(&alice, "alice@studio.example.com").is_ok());
        assert!(AuthProvider::ensure_strict_seat_owner(&alice, "bob@studio.example.com").is_err());
        // Even an admin cannot borrow Alice's seat to run agy tasks!
        assert!(AuthProvider::ensure_strict_seat_owner(&lead, "alice@studio.example.com").is_err());
        assert!(AuthProvider::can_review(&lead));
        assert!(!AuthProvider::can_review(&alice));
    }

    #[test]
    fn validates_worker_token() {
        let auth = test_auth();
        assert!(auth
            .verify_worker_auth("agy-worker-alice", Some("super-secret-worker-token"))
            .is_ok());
        assert!(auth
            .verify_worker_auth("agy-worker-alice", Some("wrong-token"))
            .is_err());
        assert!(auth
            .verify_worker_auth("agy-worker-unknown", Some("anything"))
            .is_err());
    }

    #[test]
    fn dev_headers_blocked_unless_explicitly_enabled() {
        let auth = test_auth();
        let mut meta = MetadataMap::new();
        meta.insert(
            "x-employee-email",
            MetadataValue::from_static("alice@studio.example.com"),
        );
        assert!(auth.authenticate_grpc_metadata(&meta).is_err());

        let dev_auth = AuthProvider::new(AuthConfig {
            allow_dev_headers: true,
            allowed_domain: Some("studio.example.com".to_string()),
            ..Default::default()
        });
        let id = dev_auth.authenticate_grpc_metadata(&meta).expect("dev ok");
        assert_eq!(id.email, "alice@studio.example.com");
    }

    #[test]
    fn rejects_expired_jwt_and_validates_http_headers() {
        let auth = AuthProvider::new(AuthConfig {
            jwt_secret: Some("unit-test-secret".into()),
            expected_audience: Some("agy-fleet".into()),
            expected_issuer: Some("studio-sso".into()),
            allowed_domain: Some("studio.example.com".into()),
            ..Default::default()
        });

        // Valid token works over HTTP HeaderMap
        let good_jwt = auth
            .issue_hs256_token("alice@studio.example.com", Role::Reviewer, 300)
            .unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {good_jwt}").parse().unwrap(),
        );
        let caller = auth.authenticate_http_headers(&headers).unwrap();
        assert_eq!(caller.email, "alice@studio.example.com");
        assert_eq!(caller.role, Role::Reviewer);

        // Manually craft an expired JWT (exp in the past)
        let expired_claims = JwtClaims {
            sub: "alice@studio.example.com".into(),
            email: Some("alice@studio.example.com".into()),
            hd: Some("studio.example.com".into()),
            role: Some("employee".into()),
            exp: 1_000_000, // year 1970
            iat: Some(999_000),
            iss: Some("studio-sso".into()),
            aud: Some("agy-fleet".into()),
        };
        let expired_jwt = encode(
            &Header::new(Algorithm::HS256),
            &expired_claims,
            &EncodingKey::from_secret(b"unit-test-secret"),
        )
        .unwrap();
        assert!(matches!(
            auth.authenticate_bearer(&expired_jwt),
            Err(CoreError::Unauthenticated(_))
        ));
    }
}

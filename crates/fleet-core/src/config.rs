use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmployeesConfig {
    #[serde(default)]
    pub workspace_domain: Option<String>,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub employees: Vec<EmployeeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmployeeEntry {
    pub worker_id: String,
    pub employee_email: String,
    #[serde(default = "default_role")]
    pub role: String, // "employee" | "reviewer" | "admin"
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: i32,
    #[serde(default)]
    pub worker_token: Option<String>,
}

fn default_role() -> String {
    "employee".to_string()
}

fn default_max_concurrency() -> i32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_max_prompts_per_batch")]
    pub max_prompts_per_batch: usize,
    #[serde(default = "default_max_parallel_per_worker")]
    pub max_parallel_per_worker: i32,
    #[serde(default = "default_job_timeout_secs")]
    pub default_job_timeout_seconds: i32,
    #[serde(default)]
    pub require_pre_tool_approval: bool,
    #[serde(default)]
    pub blocked_prompt_terms: Vec<String>,
}

fn default_max_prompts_per_batch() -> usize {
    16
}

fn default_max_parallel_per_worker() -> i32 {
    4
}

fn default_job_timeout_secs() -> i32 {
    300
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            max_prompts_per_batch: default_max_prompts_per_batch(),
            max_parallel_per_worker: default_max_parallel_per_worker(),
            default_job_timeout_seconds: default_job_timeout_secs(),
            require_pre_tool_approval: false,
            blocked_prompt_terms: Vec::new(),
        }
    }
}

impl PolicyConfig {
    pub fn check_prompt(&self, prompt: &str) -> Result<()> {
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidArgument(
                "prompt cannot be empty".to_string(),
            ));
        }
        let lower = trimmed.to_lowercase();
        for term in &self.blocked_prompt_terms {
            let needle = term.trim().to_lowercase();
            if !needle.is_empty() && lower.contains(&needle) {
                return Err(CoreError::PolicyViolation(format!(
                    "prompt contains blocked studio policy term: '{term}'"
                )));
            }
        }
        Ok(())
    }

    pub fn validate_batch_size(&self, count: usize) -> Result<()> {
        if count == 0 {
            return Err(CoreError::InvalidArgument(
                "batch must contain at least one prompt".to_string(),
            ));
        }
        if count > self.max_prompts_per_batch {
            return Err(CoreError::PolicyViolation(format!(
                "batch size {count} exceeds studio max_prompts_per_batch ({})",
                self.max_prompts_per_batch
            )));
        }
        Ok(())
    }
}

impl EmployeesConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&raw)
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let cfg: Self = serde_yaml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let mut seen_ids = HashSet::new();
        let mut seen_emails = HashSet::new();

        for entry in &self.employees {
            if entry.worker_id.trim().is_empty() {
                return Err(CoreError::InvalidArgument(
                    "employee worker_id cannot be empty".to_string(),
                ));
            }
            let email = entry.employee_email.trim().to_lowercase();
            if !email.contains('@') {
                return Err(CoreError::InvalidArgument(format!(
                    "invalid employee_email '{}'",
                    entry.employee_email
                )));
            }
            if let Some(domain) = &self.workspace_domain {
                let expected_suffix = format!("@{}", domain.to_lowercase());
                if !email.ends_with(&expected_suffix) {
                    return Err(CoreError::PolicyViolation(format!(
                        "employee_email '{}' does not belong to workspace domain '{}'",
                        entry.employee_email, domain
                    )));
                }
            }
            if !seen_ids.insert(entry.worker_id.clone()) {
                return Err(CoreError::InvalidArgument(format!(
                    "duplicate worker_id '{}' in employees config",
                    entry.worker_id
                )));
            }
            if !seen_emails.insert(email) {
                return Err(CoreError::InvalidArgument(format!(
                    "duplicate employee_email '{}' in employees config",
                    entry.employee_email
                )));
            }
            if entry.max_concurrency <= 0 {
                return Err(CoreError::InvalidArgument(format!(
                    "max_concurrency must be positive for '{}'",
                    entry.worker_id
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_employees_yaml() {
        let yaml = r#"
workspace_domain: studio.example.com
policy:
  max_prompts_per_batch: 8
  max_parallel_per_worker: 2
  require_pre_tool_approval: true
  blocked_prompt_terms:
    - "trademark-secret"
employees:
  - worker_id: agy-worker-alice
    employee_email: alice@studio.example.com
    role: admin
    max_concurrency: 2
  - worker_id: agy-worker-bob
    employee_email: bob@studio.example.com
    role: employee
"#;
        let cfg = EmployeesConfig::from_yaml_str(yaml).expect("valid config");
        assert_eq!(cfg.employees.len(), 2);
        assert_eq!(cfg.policy.max_prompts_per_batch, 8);
        assert!(cfg.policy.require_pre_tool_approval);
        assert!(cfg.policy.check_prompt("pixel art knight sprite").is_ok());
        assert!(cfg
            .policy
            .check_prompt("generate TRADEMARK-SECRET hero")
            .is_err());
    }

    #[test]
    fn rejects_duplicate_email_or_wrong_domain() {
        let dup_yaml = r#"
employees:
  - worker_id: w1
    employee_email: alice@studio.example.com
  - worker_id: w2
    employee_email: ALICE@studio.example.com
"#;
        assert!(EmployeesConfig::from_yaml_str(dup_yaml).is_err());

        let domain_yaml = r#"
workspace_domain: studio.example.com
employees:
  - worker_id: w1
    employee_email: alice@gmail.com
"#;
        assert!(EmployeesConfig::from_yaml_str(domain_yaml).is_err());
    }

    #[test]
    fn parses_bundled_employees_yaml_fixture() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../configs/employees.example.yaml");
        let cfg = EmployeesConfig::from_file(&path)
            .expect("bundled employees.example.yaml must be valid");
        assert!(cfg.employees.len() >= 3);
    }
}

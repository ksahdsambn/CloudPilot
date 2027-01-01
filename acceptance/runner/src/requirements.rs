//! Loader and structural integrity validator for `REQUIREMENTS.md` and `acceptance/requirements.json`.

use crate::model::{
    EnvKind, RequirementCase, RequirementsDoc, EXPECTED_CASE_COUNT, EXPECTED_ENV_COMBINATION_COUNT,
    EXPECTED_REQUIREMENTS_SHA256, EXPECTED_REQUIREMENT_COUNT,
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ValidatedRequirements {
    pub doc: RequirementsDoc,
    pub normalized_requirements_md_sha256: String,
    pub combos: BTreeMap<(String, EnvKind), String>,
    pub case_map: BTreeMap<String, RequirementCase>,
    pub per_req_denominator: BTreeMap<String, usize>,
    pub total_denominator: usize,
}

/// Compute normalized UTF-8 LF SHA-256 of `REQUIREMENTS.md` (`\r\n` -> `\n`).
pub fn compute_requirements_md_lf_sha256(repo_root: &Path) -> Result<String> {
    let req_md_path = repo_root.join("REQUIREMENTS.md");
    let raw = fs::read_to_string(&req_md_path)
        .with_context(|| format!("failed to read {}", req_md_path.display()))?;
    let normalized = raw.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
    Ok(hex::encode(digest))
}

/// Compute hex SHA-256 of a file if it exists.
pub fn file_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Load and structurally validate `REQUIREMENTS.md` + `acceptance/requirements.json`.
pub fn load_and_validate_requirements(repo_root: &Path) -> Result<ValidatedRequirements> {
    let md_sha = compute_requirements_md_lf_sha256(repo_root)?;
    if md_sha != EXPECTED_REQUIREMENTS_SHA256 {
        bail!(
            "REQUIREMENTS.md UTF-8 LF SHA-256 mismatch: expected {}, got {}",
            EXPECTED_REQUIREMENTS_SHA256,
            md_sha
        );
    }

    let json_path = repo_root.join("acceptance").join("requirements.json");
    let json_bytes =
        fs::read(&json_path).with_context(|| format!("failed to read {}", json_path.display()))?;
    let doc: RequirementsDoc = serde_json::from_slice(&json_bytes)
        .with_context(|| format!("failed to parse {}", json_path.display()))?;

    validate_requirements_doc(doc, md_sha)
}

/// Validate a parsed `RequirementsDoc` against strict QA-01 structural invariants.
pub fn validate_requirements_doc(
    doc: RequirementsDoc,
    normalized_requirements_md_sha256: String,
) -> Result<ValidatedRequirements> {
    if doc.requirements_sha256 != EXPECTED_REQUIREMENTS_SHA256 {
        bail!(
            "requirements.json requirements_sha256 mismatch: expected {}, got {}",
            EXPECTED_REQUIREMENTS_SHA256,
            doc.requirements_sha256
        );
    }
    if doc.requirements_sha256 != normalized_requirements_md_sha256 {
        bail!(
            "requirements.json sha256 ({}) does not match REQUIREMENTS.md sha256 ({})",
            doc.requirements_sha256,
            normalized_requirements_md_sha256
        );
    }

    if doc.requirement_ids.is_empty() {
        bail!("requirement_ids cannot be empty");
    }

    let mut req_id_set = BTreeSet::new();
    for id in &doc.requirement_ids {
        if id.trim().is_empty() {
            bail!("requirement_ids contains empty requirement ID");
        }
        if !req_id_set.insert(id.clone()) {
            bail!("duplicate requirement_id in requirement_ids: {id}");
        }
    }

    if doc.requirement_ids.len() != EXPECTED_REQUIREMENT_COUNT {
        bail!(
            "expected {} requirement IDs, got {}",
            EXPECTED_REQUIREMENT_COUNT,
            doc.requirement_ids.len()
        );
    }

    if doc.cases.is_empty() || doc.total_cases == 0 {
        bail!("requirements.json contains 0 cases");
    }
    if doc.cases.len() != doc.total_cases {
        bail!(
            "total_cases ({}) does not match actual cases.len() ({})",
            doc.total_cases,
            doc.cases.len()
        );
    }
    if doc.total_cases != EXPECTED_CASE_COUNT {
        bail!(
            "expected {} total cases, got {}",
            EXPECTED_CASE_COUNT,
            doc.total_cases
        );
    }

    let mut case_map = BTreeMap::new();
    let mut combos = BTreeMap::new();
    let mut per_req_case_count: BTreeMap<String, usize> =
        req_id_set.iter().map(|id| (id.clone(), 0usize)).collect();
    let mut per_req_denominator: BTreeMap<String, usize> =
        req_id_set.iter().map(|id| (id.clone(), 0usize)).collect();

    for c in &doc.cases {
        if c.case_id.trim().is_empty() {
            bail!("case has empty case_id");
        }
        if case_map.contains_key(&c.case_id) {
            bail!("duplicate case_id in requirements.json: {}", c.case_id);
        }
        if !req_id_set.contains(&c.requirement_id) {
            bail!(
                "orphan case_id {} references unknown requirement_id {}",
                c.case_id,
                c.requirement_id
            );
        }
        if c.required_envs.is_empty() {
            bail!("case {} has empty required_envs", c.case_id);
        }
        if c.section.trim().is_empty()
            || c.clause.trim().is_empty()
            || c.test_id.trim().is_empty()
            || c.evidence_type.trim().is_empty()
        {
            bail!("case {} is missing required metadata fields", c.case_id);
        }

        let mut seen_envs = BTreeSet::new();
        for &env in &c.required_envs {
            if !seen_envs.insert(env) {
                bail!("case {} has duplicate required_env {}", c.case_id, env);
            }
            combos.insert((c.case_id.clone(), env), c.requirement_id.clone());
            *per_req_denominator
                .entry(c.requirement_id.clone())
                .or_insert(0) += 1;
        }
        *per_req_case_count
            .entry(c.requirement_id.clone())
            .or_insert(0) += 1;
        case_map.insert(c.case_id.clone(), c.clone());
    }

    for (req_id, count) in &per_req_case_count {
        if *count == 0 {
            bail!("requirement_id {} has 0 cases", req_id);
        }
    }

    let total_denominator = combos.len();
    if total_denominator != doc.total_env_combinations {
        bail!(
            "total_env_combinations ({}) does not match computed sum ({})",
            doc.total_env_combinations,
            total_denominator
        );
    }
    if total_denominator != EXPECTED_ENV_COMBINATION_COUNT {
        bail!(
            "expected {} total env combinations, got {}",
            EXPECTED_ENV_COMBINATION_COUNT,
            total_denominator
        );
    }

    Ok(ValidatedRequirements {
        doc,
        normalized_requirements_md_sha256,
        combos,
        case_map,
        per_req_denominator,
        total_denominator,
    })
}

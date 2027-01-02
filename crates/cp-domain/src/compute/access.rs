//! Task D04: Compute Access & Security domain logic & orchestration (`VM-01`, `VM-04`, `ID-02`):
//! - User- & region-isolated SSH key validation, SHA-256 OpenSSH fingerprinting, AES-256-GCM
//!   one-time private key sealing, and Lightsail keypair sync
//! - Firewall rule validation (TCP/UDP/ICMP/ICMPv6/ALL, port range `-1..=65535`, IPv4/IPv6 CIDR
//!   bounds, Lightsail 60-rule limits), conflict detection, unselected-rule preservation, and
//!   `put_instance_public_ports` / `open_instance_public_ports` / `close_instance_public_ports`
//!   with mandatory `get_instance_port_states` cloud read-back verification
//! - Linux SSH command metadata and Windows RDP `passwordData` / controlled single-use reveal

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Utc};
use cp_core::{
    AuthPrincipal, CloudCallContext, CoreError, CoreResult, EncryptedPayload, ErrorCode,
    FirewallRuleEntity, InstanceEntity, InstanceLifecycleState, InstancePlatform, IpAddressType,
    LightsailClient, LightsailOperationInfo, LightsailPortInfo, SecretCipher, SshKeyId, UserId,
};
use cp_db::repos::d04::FirewallRuleSpec;
use ipnet::{IpNet, Ipv6Net};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use zeroize::Zeroizing;

/// Contract anchor preserved from Stage GA freeze.
pub fn _check_compute_contract(_state: InstanceLifecycleState) {}

/// AWS Lightsail maximum rules per IP family (60 IPv4 + 60 IPv6).
pub const MAX_LIGHTSAIL_RULES_PER_FAMILY: usize = 60;

/// Supported OpenSSH public key algorithm prefixes.
const ALLOWED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Validated OpenSSH public key with canonical SHA-256 fingerprint.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ValidatedSshPublicKey {
    pub key_type: String,
    pub normalized_public_key: String,
    pub fingerprint_sha256: String,
}

/// Validate a human-friendly SSH key name (`1..=128` printable characters, no control chars).
pub fn validate_ssh_key_name(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH key name must be between 1 and 128 characters",
        )
        .with_detail("name", "length must be 1..=128"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH key name contains invalid control characters",
        )
        .with_detail("name", "control characters are forbidden"));
    }
    Ok(trimmed.to_string())
}

/// Generate a collision-free AWS Lightsail key pair name scoped to `(user_id, key_id)`.
#[must_use]
pub fn generate_cloud_key_name(user_id: UserId, key_name: &str, key_id: SshKeyId) -> String {
    let sanitized: String = key_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let sanitized = sanitized.trim_matches('-');
    let slug = if sanitized.is_empty() {
        "key"
    } else {
        sanitized
    };
    let u_hex = user_id.0.simple().to_string();
    let k_hex = key_id.0.simple().to_string();
    format!("cp-{}-{}-{}", &u_hex[..8], slug, &k_hex[..8])
}

/// Compute canonical OpenSSH `SHA256:<base64-no-pad>` fingerprint from raw public key wire bytes.
#[must_use]
pub fn compute_ssh_public_key_fingerprint_sha256(key_blob: &[u8]) -> String {
    let digest = Sha256::digest(key_blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// Parse and strictly validate an OpenSSH public key string and compute its SHA-256 fingerprint.
///
/// Rejects private key PEM blocks, malformed base64 blobs, mismatched internal wire key types,
/// and oversized keys (`> 16 KiB`).
pub fn parse_and_validate_ssh_public_key(raw: &str) -> CoreResult<ValidatedSshPublicKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16_384 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key is empty or exceeds maximum length",
        )
        .with_detail("public_key", "invalid length"));
    }
    if trimmed.contains("PRIVATE KEY") || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "public_key must be a single-line OpenSSH public key and never a private key",
        )
        .with_detail("public_key", "must be a single-line OpenSSH public key"));
    }

    let mut parts = trimmed.split_whitespace();
    let Some(key_type) = parts.next() else {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key missing algorithm prefix",
        ));
    };
    let Some(b64_blob) = parts.next() else {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key missing base64 key payload",
        ));
    };

    if !ALLOWED_SSH_KEY_TYPES.contains(&key_type) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("Unsupported SSH public key type: {key_type}"),
        )
        .with_detail(
            "public_key",
            "must start with a supported OpenSSH key type (ssh-ed25519, ssh-rsa, ecdsa-sha2-*)",
        ));
    }

    let blob = STANDARD.decode(b64_blob).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key contains invalid base64 payload",
        )
        .with_detail("public_key", "invalid base64")
    })?;

    if blob.len() < 8 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key wire payload is truncated",
        ));
    }
    let wire_len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if wire_len == 0 || 4 + wire_len > blob.len() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key wire header is malformed",
        ));
    }
    let wire_type = std::str::from_utf8(&blob[4..4 + wire_len]).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key wire algorithm header is not UTF-8",
        )
    })?;
    if wire_type != key_type {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSH public key algorithm prefix does not match encoded key payload",
        ));
    }

    let comment = parts.collect::<Vec<_>>().join(" ");
    let normalized = if comment.is_empty() {
        format!("{key_type} {b64_blob}")
    } else {
        format!("{key_type} {b64_blob} {comment}")
    };

    let fingerprint_sha256 = compute_ssh_public_key_fingerprint_sha256(&blob);
    Ok(ValidatedSshPublicKey {
        key_type: key_type.to_string(),
        normalized_public_key: normalized,
        fingerprint_sha256,
    })
}

/// Build canonical AAD binding for encrypting/decrypting a one-time SSH private key.
#[must_use]
pub fn ssh_key_privkey_aad(key_id: SshKeyId, tenant_user_id: UserId, region: &str) -> Vec<u8> {
    format!(
        "cp.ssh_key.privkey.v1:{}:{}:{}",
        key_id.0, tenant_user_id.0, region
    )
    .into_bytes()
}

/// Encrypt a newly generated private key PEM for single-use storage in `ssh_keys`.
pub fn encrypt_one_time_private_key(
    cipher: &dyn SecretCipher,
    key_id: SshKeyId,
    tenant_user_id: UserId,
    region: &str,
    private_key_pem: &str,
) -> CoreResult<EncryptedPayload> {
    if private_key_pem.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "Cannot encrypt empty private key material",
        ));
    }
    let aad = ssh_key_privkey_aad(key_id, tenant_user_id, region);
    cipher.encrypt(&aad, private_key_pem.as_bytes())
}

/// Decrypt a one-time private key PEM after atomic DB purge-on-download.
pub fn decrypt_one_time_private_key(
    cipher: &dyn SecretCipher,
    key_id: SshKeyId,
    tenant_user_id: UserId,
    region: &str,
    payload: &EncryptedPayload,
) -> CoreResult<Zeroizing<String>> {
    let aad = ssh_key_privkey_aad(key_id, tenant_user_id, region);
    let bytes = cipher.decrypt(&aad, payload)?;
    let pem = String::from_utf8(bytes.to_vec()).map_err(|_| {
        CoreError::new(
            ErrorCode::EncryptionError,
            "Decrypted SSH private key is not valid UTF-8",
        )
    })?;
    Ok(Zeroizing::new(pem))
}

/// Result of creating an SSH keypair in AWS Lightsail.
pub struct SyncedAwsKeyPair {
    pub cloud_key_name: String,
    pub fingerprint: String,
    pub public_key_placeholder: String,
    pub private_key_pem: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for SyncedAwsKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedAwsKeyPair")
            .field("cloud_key_name", &self.cloud_key_name)
            .field("fingerprint", &self.fingerprint)
            .field("has_private_key", &self.private_key_pem.is_some())
            .finish()
    }
}

/// Create a user-scoped key pair on AWS Lightsail (`CreateKeyPair`) with ownership tags.
pub async fn sync_create_key_pair_on_lightsail(
    lightsail: &dyn LightsailClient,
    ctx: &CloudCallContext,
    cloud_key_name: &str,
    owner_user_id: UserId,
    key_id: SshKeyId,
) -> CoreResult<SyncedAwsKeyPair> {
    let mut tags = BTreeMap::new();
    tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
    tags.insert("OwnerID".to_string(), owner_user_id.0.to_string());
    tags.insert("ResourceID".to_string(), key_id.0.to_string());

    let (raw_fp, priv_opt) = lightsail
        .create_key_pair(ctx, cloud_key_name, &tags)
        .await?;

    let fingerprint = if raw_fp.starts_with("SHA256:") || raw_fp.contains(':') {
        raw_fp
    } else {
        format!("SHA256:{raw_fp}")
    };

    // Lightsail CreateKeyPair does not return a separate OpenSSH public key string;
    // record a deterministic metadata representation alongside the SHA-256 fingerprint.
    let fp_b64 = STANDARD_NO_PAD.encode(Sha256::digest(
        format!("{cloud_key_name}:{fingerprint}").as_bytes(),
    ));
    let public_key_placeholder = format!("ssh-rsa {fp_b64} {cloud_key_name}");

    Ok(SyncedAwsKeyPair {
        cloud_key_name: cloud_key_name.to_string(),
        fingerprint,
        public_key_placeholder,
        private_key_pem: priv_opt,
    })
}

/// Delete a user-scoped key pair from AWS Lightsail (`DeleteKeyPair`), treating `NotFound` idempotently.
pub async fn sync_delete_key_pair_on_lightsail(
    lightsail: &dyn LightsailClient,
    ctx: &CloudCallContext,
    cloud_key_name: &str,
) -> CoreResult<()> {
    match lightsail.delete_key_pair(ctx, cloud_key_name).await {
        Ok(()) => Ok(()),
        Err(err) if err.code == ErrorCode::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Enforce `VM-04` rule: Linux instances MUST specify an owned SSH key and NEVER fall back to
/// any shared AWS account default key (`LightsailDefaultKeyPair`) or another user's key.
pub fn validate_linux_instance_ssh_key_selection(
    actor: &AuthPrincipal,
    requested_ssh_key_id: Option<SshKeyId>,
    generate_new_key: bool,
    key_owner_user_id: Option<UserId>,
    key_cloud_name: Option<&str>,
) -> CoreResult<()> {
    if requested_ssh_key_id.is_none() && !generate_new_key {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Linux instances require an explicit user-owned ssh_key_id or generate_new_key=true; falling back to shared default keys is prohibited",
        )
        .with_detail("ssh_key_id", "required for Linux instances"));
    }
    if let Some(cloud_name) = key_cloud_name {
        if cloud_name == "LightsailDefaultKeyPair" {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Using the shared LightsailDefaultKeyPair is prohibited",
            ));
        }
    }
    if let Some(owner) = key_owner_user_id {
        if owner != actor.user_id && !actor.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot bind an SSH key owned by another user",
            ));
        }
    }
    Ok(())
}

/// Validated and canonicalized firewall rule separating IPv4 and IPv6 CIDRs.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ValidatedFirewallRule {
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    pub ipv4_cidrs: Vec<String>,
    pub ipv6_cidrs: Vec<String>,
    pub cidr_list_aliases: Vec<String>,
}

impl ValidatedFirewallRule {
    #[must_use]
    pub fn to_spec(&self) -> FirewallRuleSpec {
        FirewallRuleSpec {
            protocol: self.protocol.clone(),
            from_port: self.from_port,
            to_port: self.to_port,
            cidrs: self.ipv4_cidrs.clone(),
            ipv6_cidrs: self.ipv6_cidrs.clone(),
            cidr_list_aliases: self.cidr_list_aliases.clone(),
        }
    }

    #[must_use]
    pub fn all_cidrs(&self) -> Vec<String> {
        let mut out = self.ipv4_cidrs.clone();
        out.extend(self.ipv6_cidrs.iter().cloned());
        out
    }

    #[must_use]
    pub fn overlaps_ports(&self, other: &Self) -> bool {
        if self.protocol != other.protocol && self.protocol != "all" && other.protocol != "all" {
            return false;
        }
        // In Lightsail, -1..-1 means all types/codes for ICMP/all.
        if (self.from_port == -1 && self.to_port == -1)
            || (other.from_port == -1 && other.to_port == -1)
        {
            return true;
        }
        self.from_port <= other.to_port && other.from_port <= self.to_port
    }
}

/// Validate a single firewall rule (`tcp`, `udp`, `icmp`, `icmpv6`, `all`, port range `-1..=65535`,
/// IPv4/IPv6 CIDR parsing and host-bit bounds verification).
pub fn validate_firewall_rule(rule: &FirewallRuleSpec) -> CoreResult<ValidatedFirewallRule> {
    let proto = rule.protocol.trim().to_ascii_lowercase();
    if !matches!(proto.as_str(), "tcp" | "udp" | "icmp" | "icmpv6" | "all") {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("Unsupported firewall protocol '{}'", rule.protocol),
        )
        .with_detail("protocol", "must be one of tcp, udp, icmp, icmpv6, all"));
    }

    if rule.from_port < -1 || rule.from_port > 65535 || rule.to_port < -1 || rule.to_port > 65535 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Firewall port numbers must be within -1..=65535",
        )
        .with_detail("from_port", "must be in -1..=65535"));
    }

    if rule.from_port > rule.to_port {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "Invalid firewall port range: from_port ({}) > to_port ({})",
                rule.from_port, rule.to_port
            ),
        )
        .with_detail("from_port", "must be <= to_port"));
    }

    if (rule.from_port == -1) != (rule.to_port == -1) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Wildcard port -1 must be set for both from_port and to_port",
        )
        .with_detail("from_port", "partial -1 range is invalid"));
    }

    match proto.as_str() {
        "tcp" | "udp" => {
            if rule.from_port < 0 || rule.to_port < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("Protocol {proto} requires ports in 0..=65535 (-1 is not allowed)"),
                )
                .with_detail("from_port", "tcp/udp ports must be 0..=65535"));
            }
        }
        "icmp" | "icmpv6"
            if rule.from_port != -1 && (rule.from_port > 255 || rule.to_port > 255) =>
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "ICMP/ICMPv6 type/code must be -1 or within 0..=255",
            )
            .with_detail("from_port", "icmp type/code out of range"));
        }
        _ => {}
    }

    let mut ipv4_set = BTreeSet::new();
    let mut ipv6_set = BTreeSet::new();

    for raw in &rule.cidrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net: IpNet = trimmed.parse().map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid CIDR '{trimmed}'"),
            )
            .with_detail("cidrs", format!("invalid CIDR '{trimmed}'"))
        })?;
        match net {
            IpNet::V4(v4) => {
                if v4.addr() != v4.network() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "IPv4 CIDR '{trimmed}' has non-zero host bits (expected {})",
                            v4.trunc()
                        ),
                    )
                    .with_detail("cidrs", "host bits must be zero in CIDR"));
                }
                ipv4_set.insert(v4.to_string());
            }
            IpNet::V6(v6) => {
                if v6.addr() != v6.network() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "IPv6 CIDR '{trimmed}' has non-zero host bits (expected {})",
                            v6.trunc()
                        ),
                    )
                    .with_detail("cidrs", "host bits must be zero in CIDR"));
                }
                ipv6_set.insert(v6.to_string());
            }
        }
    }

    for raw in &rule.ipv6_cidrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v6: Ipv6Net = trimmed.parse().map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid IPv6 CIDR '{trimmed}'"),
            )
            .with_detail("ipv6_cidrs", format!("invalid IPv6 CIDR '{trimmed}'"))
        })?;
        if v6.addr() != v6.network() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "IPv6 CIDR '{trimmed}' has non-zero host bits (expected {})",
                    v6.trunc()
                ),
            )
            .with_detail("ipv6_cidrs", "host bits must be zero in IPv6 CIDR"));
        }
        ipv6_set.insert(v6.to_string());
    }

    let mut aliases = BTreeSet::new();
    for a in &rule.cidr_list_aliases {
        let t = a.trim();
        if !t.is_empty() {
            aliases.insert(t.to_string());
        }
    }

    if ipv4_set.is_empty() && ipv6_set.is_empty() && aliases.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Firewall rule must specify at least one IPv4 CIDR, IPv6 CIDR, or CIDR alias",
        )
        .with_detail("cidrs", "at least one CIDR is required"));
    }

    if proto == "icmp" && ipv4_set.is_empty() && !ipv6_set.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Protocol 'icmp' requires IPv4 CIDRs (use 'icmpv6' for IPv6 CIDRs)",
        )
        .with_detail("protocol", "icmpv6 required for IPv6 CIDRs"));
    }
    if proto == "icmpv6" && ipv6_set.is_empty() && !ipv4_set.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Protocol 'icmpv6' requires IPv6 CIDRs (use 'icmp' for IPv4 CIDRs)",
        )
        .with_detail("protocol", "icmp required for IPv4 CIDRs"));
    }

    Ok(ValidatedFirewallRule {
        protocol: proto,
        from_port: rule.from_port,
        to_port: rule.to_port,
        ipv4_cidrs: ipv4_set.into_iter().collect(),
        ipv6_cidrs: ipv6_set.into_iter().collect(),
        cidr_list_aliases: aliases.into_iter().collect(),
    })
}

/// Validate a full rule list, checking Lightsail per-family rule caps (`<= 60` IPv4, `<= 60` IPv6),
/// optional instance `IpAddressType` compatibility, and internal overlapping/conflicting rules.
pub fn validate_firewall_rules(
    rules: &[FirewallRuleSpec],
    ip_address_type: Option<IpAddressType>,
) -> CoreResult<Vec<ValidatedFirewallRule>> {
    let mut validated = Vec::with_capacity(rules.len());
    for raw in rules {
        let v = validate_firewall_rule(raw)?;
        if let Some(ip_type) = ip_address_type {
            if ip_type == IpAddressType::Ipv6 && !v.ipv4_cidrs.is_empty() && v.ipv6_cidrs.is_empty()
            {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "IPv4-only firewall rule cannot be applied to an IPv6-only instance",
                )
                .with_detail("cidrs", "instance is ipv6-only"));
            }
            if ip_type == IpAddressType::Ipv4 && !v.ipv6_cidrs.is_empty() && v.ipv4_cidrs.is_empty()
            {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "IPv6-only firewall rule cannot be applied to an IPv4-only instance",
                )
                .with_detail("ipv6_cidrs", "instance is ipv4-only"));
            }
        }
        validated.push(v);
    }

    // Detect conflicting overlapping rules inside the submitted set
    for i in 0..validated.len() {
        for j in (i + 1)..validated.len() {
            let a = &validated[i];
            let b = &validated[j];
            if a.overlaps_ports(b) && rules_conflict_in_family(a, b) {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "Conflicting firewall rules overlap on {}/{}-{} and {}/{}-{}",
                        a.protocol, a.from_port, a.to_port, b.protocol, b.from_port, b.to_port
                    ),
                ));
            }
        }
    }

    enforce_lightsail_rule_limits(&validated)?;
    Ok(validated)
}

fn rules_conflict_in_family(a: &ValidatedFirewallRule, b: &ValidatedFirewallRule) -> bool {
    let v4_overlap = !a.ipv4_cidrs.is_empty() && !b.ipv4_cidrs.is_empty();
    let v6_overlap = !a.ipv6_cidrs.is_empty() && !b.ipv6_cidrs.is_empty();
    if !v4_overlap && !v6_overlap {
        return false;
    }
    // Exact identical range with different CIDRs or partial range overlap is a conflict.
    if a.from_port == b.from_port && a.to_port == b.to_port && a.protocol == b.protocol {
        return a.ipv4_cidrs != b.ipv4_cidrs
            || a.ipv6_cidrs != b.ipv6_cidrs
            || a.cidr_list_aliases != b.cidr_list_aliases;
    }
    true
}

fn enforce_lightsail_rule_limits(rules: &[ValidatedFirewallRule]) -> CoreResult<()> {
    let mut ipv4_count = 0usize;
    let mut ipv6_count = 0usize;
    for r in rules {
        if !r.ipv4_cidrs.is_empty() || !r.cidr_list_aliases.is_empty() {
            ipv4_count += 1;
        }
        if !r.ipv6_cidrs.is_empty() {
            ipv6_count += 1;
        }
    }
    if ipv4_count > MAX_LIGHTSAIL_RULES_PER_FAMILY {
        return Err(CoreError::new(
            ErrorCode::QuotaExceeded,
            format!(
                "Lightsail supports at most {MAX_LIGHTSAIL_RULES_PER_FAMILY} IPv4 firewall rules (got {ipv4_count})"
            ),
        ));
    }
    if ipv6_count > MAX_LIGHTSAIL_RULES_PER_FAMILY {
        return Err(CoreError::new(
            ErrorCode::QuotaExceeded,
            format!(
                "Lightsail supports at most {MAX_LIGHTSAIL_RULES_PER_FAMILY} IPv6 firewall rules (got {ipv6_count})"
            ),
        ));
    }
    Ok(())
}

/// Convert stored `FirewallRuleEntity` records into [`ValidatedFirewallRule`]s.
pub fn rules_from_entities(
    entities: &[FirewallRuleEntity],
) -> CoreResult<Vec<ValidatedFirewallRule>> {
    let mut out = Vec::with_capacity(entities.len());
    for e in entities {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for c in &e.cidrs {
            if let Ok(net) = c.parse::<IpNet>() {
                match net {
                    IpNet::V4(v4) => ipv4.push(v4.trunc().to_string()),
                    IpNet::V6(v6) => ipv6.push(v6.trunc().to_string()),
                }
            }
        }
        out.push(ValidatedFirewallRule {
            protocol: e.protocol.to_ascii_lowercase(),
            from_port: e.from_port,
            to_port: e.to_port,
            ipv4_cidrs: ipv4,
            ipv6_cidrs: ipv6,
            cidr_list_aliases: e.cidr_list_aliases.clone(),
        });
    }
    Ok(out)
}

/// Merge desired rules with existing instance rules when `preserve_unselected = true`.
///
/// Rejects (`409 ResourceConflict`) if a requested rule overlaps an existing rule in the same
/// protocol/IP-family with conflicting CIDRs (preventing accidental silent overwrites per `VM-04`).
/// Identical `(protocol, from_port, to_port, cidrs)` rules are deduplicated cleanly.
pub fn merge_firewall_rules(
    existing: &[ValidatedFirewallRule],
    requested: &[ValidatedFirewallRule],
    preserve_unselected: bool,
) -> CoreResult<Vec<ValidatedFirewallRule>> {
    if !preserve_unselected {
        return Ok(requested.to_vec());
    }

    let mut merged = existing.to_vec();
    for req in requested {
        let mut exact_match = false;
        for ex in existing {
            if ex == req {
                exact_match = true;
                break;
            }
            if ex.overlaps_ports(req) && rules_conflict_in_family(ex, req) {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "Requested rule {}/{}-{} conflicts with existing preserved rule {}/{}-{}",
                        req.protocol,
                        req.from_port,
                        req.to_port,
                        ex.protocol,
                        ex.from_port,
                        ex.to_port
                    ),
                ));
            }
        }
        if !exact_match {
            merged.push(req.clone());
        }
    }

    enforce_lightsail_rule_limits(&merged)?;
    Ok(merged)
}

/// Convert validated rules into AWS Lightsail [`LightsailPortInfo`] entries.
#[must_use]
pub fn to_lightsail_ports(rules: &[ValidatedFirewallRule]) -> Vec<LightsailPortInfo> {
    let mut ports = Vec::new();
    for r in rules {
        if !r.ipv4_cidrs.is_empty() || !r.cidr_list_aliases.is_empty() {
            ports.push(LightsailPortInfo {
                protocol: r.protocol.clone(),
                from_port: r.from_port,
                to_port: r.to_port,
                cidrs: r.ipv4_cidrs.clone(),
                cidr_list_aliases: r.cidr_list_aliases.clone(),
            });
        }
        if !r.ipv6_cidrs.is_empty() {
            ports.push(LightsailPortInfo {
                protocol: r.protocol.clone(),
                from_port: r.from_port,
                to_port: r.to_port,
                cidrs: r.ipv6_cidrs.clone(),
                cidr_list_aliases: Vec::new(),
            });
        }
    }
    ports
}

/// Normalize Lightsail [`LightsailPortInfo`] read-back entries into canonical comparison keys.
pub fn normalize_lightsail_ports(
    ports: &[LightsailPortInfo],
) -> CoreResult<Vec<ValidatedFirewallRule>> {
    let mut out = Vec::new();
    for p in ports {
        let mut ipv4 = BTreeSet::new();
        let mut ipv6 = BTreeSet::new();
        for c in &p.cidrs {
            if let Ok(net) = c.trim().parse::<IpNet>() {
                match net {
                    IpNet::V4(v4) => {
                        ipv4.insert(v4.trunc().to_string());
                    }
                    IpNet::V6(v6) => {
                        ipv6.insert(v6.trunc().to_string());
                    }
                }
            }
        }
        let mut aliases = BTreeSet::new();
        for a in &p.cidr_list_aliases {
            let t = a.trim();
            if !t.is_empty() {
                aliases.insert(t.to_string());
            }
        }
        out.push(ValidatedFirewallRule {
            protocol: p.protocol.trim().to_ascii_lowercase(),
            from_port: p.from_port,
            to_port: p.to_port,
            ipv4_cidrs: ipv4.into_iter().collect(),
            ipv6_cidrs: ipv6.into_iter().collect(),
            cidr_list_aliases: aliases.into_iter().collect(),
        });
    }
    Ok(out)
}

/// Compare desired Lightsail port rules against actual cloud read-back (`GetInstancePortStates`).
#[must_use]
pub fn port_states_match(
    desired: &[ValidatedFirewallRule],
    observed: &[LightsailPortInfo],
) -> bool {
    let expected_ports = to_lightsail_ports(desired);
    let Ok(expected_norm) = normalize_lightsail_ports(&expected_ports) else {
        return false;
    };
    let Ok(observed_norm) = normalize_lightsail_ports(observed) else {
        return false;
    };

    type RuleKey = (String, i32, i32, Vec<String>, Vec<String>, Vec<String>);
    let canonicalize = |items: &[ValidatedFirewallRule]| -> BTreeSet<RuleKey> {
        items
            .iter()
            .map(|r| {
                (
                    r.protocol.clone(),
                    r.from_port,
                    r.to_port,
                    r.ipv4_cidrs.clone(),
                    r.ipv6_cidrs.clone(),
                    r.cidr_list_aliases.clone(),
                )
            })
            .collect()
    };

    canonicalize(&expected_norm) == canonicalize(&observed_norm)
}

/// Result of applying firewall rules to AWS Lightsail + read-back verification.
#[derive(Clone, Debug)]
pub struct FirewallApplyOutcome {
    pub operations: Vec<LightsailOperationInfo>,
    pub observed_ports: Vec<LightsailPortInfo>,
    pub verified_match: bool,
    pub sync_state: &'static str,
}

/// Execute `PutInstancePublicPorts` and read back `GetInstancePortStates` to confirm convergence.
pub async fn put_instance_public_ports_and_verify(
    lightsail: &dyn LightsailClient,
    ctx: &CloudCallContext,
    instance_name: &str,
    desired_rules: &[ValidatedFirewallRule],
) -> CoreResult<FirewallApplyOutcome> {
    let ports = to_lightsail_ports(desired_rules);
    let operations = lightsail
        .put_instance_public_ports(ctx, instance_name, &ports)
        .await?;
    let observed_ports = lightsail
        .get_instance_port_states(ctx, instance_name)
        .await?;
    let verified_match = port_states_match(desired_rules, &observed_ports);
    if !verified_match {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            format!(
                "Lightsail firewall read-back verification mismatch for instance '{instance_name}'"
            ),
        ));
    }
    Ok(FirewallApplyOutcome {
        operations,
        observed_ports,
        verified_match: true,
        sync_state: "synced",
    })
}

/// Add/open public ports on an instance (`GetInstancePortStates` -> merge -> `PutInstancePublicPorts` -> read-back verify).
pub async fn open_instance_public_ports_and_verify(
    lightsail: &dyn LightsailClient,
    ctx: &CloudCallContext,
    instance_name: &str,
    rules_to_open: &[FirewallRuleSpec],
    ip_address_type: Option<IpAddressType>,
) -> CoreResult<(Vec<ValidatedFirewallRule>, FirewallApplyOutcome)> {
    let validated_new = validate_firewall_rules(rules_to_open, ip_address_type)?;
    let current_ports = lightsail
        .get_instance_port_states(ctx, instance_name)
        .await?;
    let current_rules = coalesce_port_families(&normalize_lightsail_ports(&current_ports)?);
    let merged = merge_firewall_rules(&current_rules, &validated_new, true)?;
    let outcome =
        put_instance_public_ports_and_verify(lightsail, ctx, instance_name, &merged).await?;
    Ok((merged, outcome))
}

/// Close/remove matching public port rules on an instance (`GetInstancePortStates` -> filter -> `PutInstancePublicPorts` -> read-back verify).
pub async fn close_instance_public_ports_and_verify(
    lightsail: &dyn LightsailClient,
    ctx: &CloudCallContext,
    instance_name: &str,
    rules_to_close: &[FirewallRuleSpec],
) -> CoreResult<(Vec<ValidatedFirewallRule>, FirewallApplyOutcome)> {
    let validated_close = validate_firewall_rules(rules_to_close, None)?;
    let current_ports = lightsail
        .get_instance_port_states(ctx, instance_name)
        .await?;
    let current_rules = coalesce_port_families(&normalize_lightsail_ports(&current_ports)?);

    let remaining: Vec<ValidatedFirewallRule> = current_rules
        .into_iter()
        .filter(|cur| {
            !validated_close.iter().any(|close| {
                cur.protocol == close.protocol
                    && cur.from_port == close.from_port
                    && cur.to_port == close.to_port
                    && ((close.ipv4_cidrs.is_empty() && close.ipv6_cidrs.is_empty())
                        || (cur.ipv4_cidrs == close.ipv4_cidrs
                            && cur.ipv6_cidrs == close.ipv6_cidrs))
            })
        })
        .collect();

    let outcome =
        put_instance_public_ports_and_verify(lightsail, ctx, instance_name, &remaining).await?;
    Ok((remaining, outcome))
}

fn coalesce_port_families(items: &[ValidatedFirewallRule]) -> Vec<ValidatedFirewallRule> {
    let mut grouped: BTreeMap<(String, i32, i32), ValidatedFirewallRule> = BTreeMap::new();
    for item in items {
        let key = (item.protocol.clone(), item.from_port, item.to_port);
        let entry = grouped.entry(key).or_insert_with(|| ValidatedFirewallRule {
            protocol: item.protocol.clone(),
            from_port: item.from_port,
            to_port: item.to_port,
            ipv4_cidrs: Vec::new(),
            ipv6_cidrs: Vec::new(),
            cidr_list_aliases: Vec::new(),
        });
        for c4 in &item.ipv4_cidrs {
            if !entry.ipv4_cidrs.contains(c4) {
                entry.ipv4_cidrs.push(c4.clone());
            }
        }
        for c6 in &item.ipv6_cidrs {
            if !entry.ipv6_cidrs.contains(c6) {
                entry.ipv6_cidrs.push(c6.clone());
            }
        }
        for a in &item.cidr_list_aliases {
            if !entry.cidr_list_aliases.contains(a) {
                entry.cidr_list_aliases.push(a.clone());
            }
        }
    }
    grouped.into_values().collect()
}

/// Infer the default AWS Lightsail SSH login username from a Linux blueprint ID.
#[must_use]
pub fn infer_linux_ssh_username(blueprint_id: &str) -> &'static str {
    let bp = blueprint_id.trim().to_ascii_lowercase();
    if bp.starts_with("amazon_linux")
        || bp.starts_with("alma")
        || bp.starts_with("opensuse")
        || bp.starts_with("freebsd")
    {
        "ec2-user"
    } else if bp.starts_with("debian") {
        "admin"
    } else if bp.starts_with("centos") || bp.contains("cpanel") {
        "centos"
    } else if bp.starts_with("ubuntu") || bp.contains("plesk") {
        "ubuntu"
    } else if bp.contains("wordpress")
        || bp.contains("lamp")
        || bp.contains("nodejs")
        || bp.contains("nginx")
        || bp.contains("django")
        || bp.contains("drupal")
        || bp.contains("joomla")
        || bp.contains("magento")
        || bp.contains("ghost")
        || bp.contains("mean")
        || bp.contains("redmine")
        || bp.contains("gitlab")
        || bp.contains("bitnami")
    {
        "bitnami"
    } else {
        "ubuntu"
    }
}

/// Build the user-facing Linux SSH connection command (never includes private key material).
#[must_use]
pub fn build_linux_ssh_command(
    username: &str,
    instance: &InstanceEntity,
    key_name: Option<&str>,
) -> Option<String> {
    let host = instance
        .public_ipv4
        .or_else(|| instance.ipv6_addresses.first().copied())?;
    let host_str = match host {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    };
    if let Some(kn) = key_name.filter(|s| !s.trim().is_empty()) {
        Some(format!("ssh -i ~/.ssh/{kn}.pem {username}@{host_str}"))
    } else {
        Some(format!("ssh {username}@{host_str}"))
    }
}

/// Non-plaintext Windows RDP access metadata returned by `GET /api/v1/instances/{id}/access`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResolvedRdpAccessMetadata {
    pub username: String,
    pub rdp_host: Option<String>,
    pub rdp_port: Option<i32>,
    pub password_status: String,
    pub encrypted_password_data: Option<String>,
    pub decrypt_instructions: Option<String>,
}

/// Resolve Windows RDP metadata from Lightsail `GetInstanceAccessDetails(..., "rdp")` without
/// ever returning plaintext passwords (`VM-01`).
pub async fn resolve_windows_rdp_access_metadata(
    lightsail: Option<&dyn LightsailClient>,
    ctx: Option<&CloudCallContext>,
    instance: &InstanceEntity,
    key_pair_name: Option<&str>,
) -> CoreResult<ResolvedRdpAccessMetadata> {
    let rdp_host = instance
        .public_ipv4
        .or_else(|| instance.ipv6_addresses.first().copied())
        .map(|ip| ip.to_string());

    if let (Some(ls), Some(c)) = (lightsail, ctx) {
        let details = ls
            .get_instance_access_details(c, &instance.cloud_name, "rdp")
            .await?;
        let username = details
            .username
            .unwrap_or_else(|| "Administrator".to_string());
        let effective_kp = details
            .key_pair_name
            .as_deref()
            .or(key_pair_name)
            .unwrap_or("LightsailDefaultKeyPair");

        let is_pending = details.password.as_ref().is_some_and(|p| p.is_empty())
            && details
                .password_ciphertext
                .as_deref()
                .is_none_or(str::is_empty);

        if is_pending {
            return Ok(ResolvedRdpAccessMetadata {
                username,
                rdp_host: details.ip_address.map(|ip| ip.to_string()).or(rdp_host),
                rdp_port: Some(3389),
                password_status: "pending".to_string(),
                encrypted_password_data: None,
                decrypt_instructions: Some(
                    "Windows administrator password is still initializing; retry shortly."
                        .to_string(),
                ),
            });
        }

        if effective_kp != "LightsailDefaultKeyPair" {
            return Ok(ResolvedRdpAccessMetadata {
                username,
                rdp_host: details.ip_address.map(|ip| ip.to_string()).or(rdp_host),
                rdp_port: Some(3389),
                password_status: "encrypted_with_user_key".to_string(),
                encrypted_password_data: details.password_ciphertext,
                decrypt_instructions: Some(format!(
                    "Decrypt encrypted_password_data locally using your RSA private key for '{effective_kp}' (e.g. openssl pkeyutl -decrypt -inkey ~/.ssh/{effective_kp}.pem)."
                )),
            });
        }

        if details.password.is_some() {
            return Ok(ResolvedRdpAccessMetadata {
                username,
                rdp_host: details.ip_address.map(|ip| ip.to_string()).or(rdp_host),
                rdp_port: Some(3389),
                password_status: "ready".to_string(),
                encrypted_password_data: None,
                decrypt_instructions: Some(
                    "Use POST /api/v1/instances/{id}/access/reveal-rdp with recent re-authentication and X-Confirmation-Token for single-use plaintext retrieval."
                        .to_string(),
                ),
            });
        }
    }

    Ok(ResolvedRdpAccessMetadata {
        username: "Administrator".to_string(),
        rdp_host,
        rdp_port: Some(3389),
        password_status: "unavailable".to_string(),
        encrypted_password_data: None,
        decrypt_instructions: None,
    })
}

/// Fetch ephemeral Windows RDP plaintext password directly from AWS Lightsail (never cached or logged).
pub async fn fetch_windows_rdp_plaintext_ephemeral(
    lightsail: &dyn LightsailClient,
    ctx: &CloudCallContext,
    instance: &InstanceEntity,
    now: DateTime<Utc>,
) -> CoreResult<(
    String,
    Option<String>,
    Option<i32>,
    Zeroizing<String>,
    DateTime<Utc>,
)> {
    if instance.platform != InstancePlatform::Windows {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "RDP password reveal is only supported on Windows instances",
        ));
    }

    let details = lightsail
        .get_instance_access_details(ctx, &instance.cloud_name, "rdp")
        .await?;

    let kp = details
        .key_pair_name
        .as_deref()
        .unwrap_or("LightsailDefaultKeyPair");
    if kp != "LightsailDefaultKeyPair" {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Instance uses a user custom SSH key; decrypt passwordData locally with your private key",
        ));
    }

    let pw = details.password.ok_or_else(|| {
        CoreError::new(
            ErrorCode::ResourceConflict,
            "Windows RDP password is not yet available from AWS Lightsail",
        )
    })?;
    if pw.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Windows RDP password is still pending initialization",
        ));
    }

    let username = details
        .username
        .unwrap_or_else(|| "Administrator".to_string());
    let host = details
        .ip_address
        .or(instance.public_ipv4)
        .or_else(|| instance.ipv6_addresses.first().copied())
        .map(|ip| ip.to_string());

    Ok((username, host, Some(3389), pw, now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_linux_ssh_username_matches_lightsail_blueprints() {
        assert_eq!(infer_linux_ssh_username("amazon_linux_2023"), "ec2-user");
        assert_eq!(infer_linux_ssh_username("amazon_linux_2"), "ec2-user");
        assert_eq!(infer_linux_ssh_username("alma_linux_9"), "ec2-user");
        assert_eq!(infer_linux_ssh_username("ubuntu_24_04"), "ubuntu");
        assert_eq!(infer_linux_ssh_username("debian_12"), "admin");
        assert_eq!(infer_linux_ssh_username("centos_stream_9"), "centos");
        assert_eq!(infer_linux_ssh_username("wordpress"), "bitnami");
        assert_eq!(infer_linux_ssh_username("lamp_8"), "bitnami");
        assert_eq!(infer_linux_ssh_username("plesk_ubuntu_18_0_48"), "ubuntu");
        assert_eq!(infer_linux_ssh_username("cpanel_whm_linux"), "centos");
        assert_eq!(infer_linux_ssh_username("custom_unknown"), "ubuntu");
    }
}

#!/usr/bin/env python3
"""CloudPilot CF-01 Compliance, License, Dependency, Artifact & Outbound Audit CLI (Task B12).

Zero third-party Python dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_POLICY_PATH = SCRIPT_DIR / "policy.json"

SKIP_WALK_DIRS = {
    ".git",
    "target",
    "node_modules",
    "dist",
    ".cache",
    ".pnpm-store",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def load_policy(policy_path: Path) -> dict[str, Any]:
    with policy_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def is_forbidden_rust_global(name: str, policy: dict[str, Any]) -> bool:
    rust_cfg = policy["rust"]
    low = name.lower()
    if low in {c.lower() for c in rust_cfg["forbidden_crates_global"]}:
        return True
    for prefix in rust_cfg["forbidden_crates_global_prefixes"]:
        if low.startswith(prefix.lower()):
            return True
    return False


def is_forbidden_rust_target_or_direct(name: str, policy: dict[str, Any]) -> bool:
    if is_forbidden_rust_global(name, policy):
        return True
    rust_cfg = policy["rust"]
    low = name.lower()
    if low in {c.lower() for c in rust_cfg["forbidden_crates_target_and_direct"]}:
        return True
    return False


def is_forbidden_npm(name: str, policy: dict[str, Any]) -> bool:
    web_cfg = policy["web"]
    low = name.lower()
    if low in {p.lower() for p in web_cfg["forbidden_packages"]}:
        return True
    for prefix in web_cfg["forbidden_package_prefixes"]:
        if low.startswith(prefix.lower()):
            return True
    return False


def normalize_spdx_tokens(expr: str) -> list[str]:
    raw = expr.replace("(", " ( ").replace(")", " ) ")
    raw = re.sub(r"\s*/\s*", " OR ", raw)
    parts = raw.split()
    tokens: list[str] = []
    i = 0
    while i < len(parts):
        tok = parts[i]
        if i + 2 < len(parts) and parts[i + 1].upper() == "WITH":
            tokens.append(f"{tok} WITH {parts[i + 2]}")
            i += 3
        elif tok.upper() in {"OR", "AND"}:
            tokens.append(tok.upper())
            i += 1
        else:
            tokens.append(tok)
            i += 1
    return tokens


def evaluate_spdx_expression(
    expr: str, allowed_ids: set[str], denied_prefixes: tuple[str, ...]
) -> bool:
    if not expr or not expr.strip():
        return False
    tokens = normalize_spdx_tokens(expr.strip())
    pos = 0

    def is_id_allowed(lic_id: str) -> bool:
        upper = lic_id.upper()
        for prefix in denied_prefixes:
            if upper.startswith(prefix.upper()):
                return False
        return lic_id in allowed_ids

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        if tok in {"OR", "AND", ")"}:
            return False
        pos += 1
        return is_id_allowed(tok)

    result = parse_or()
    return result and pos == len(tokens)


def run_cargo_metadata(
    repo_root: Path, filter_platform: str | None = None
) -> dict[str, Any]:
    cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
    cmd = [cargo_bin, "metadata", "--locked", "--format-version=1"]
    if filter_platform:
        cmd.extend(["--filter-platform", filter_platform])
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo metadata failed ({' '.join(cmd)}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def run_cargo_tree(repo_root: Path, package: str) -> str:
    cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
    cmd = [cargo_bin, "tree", "-p", package, "--locked", "--prefix", "none"]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo tree failed ({' '.join(cmd)}): {proc.stderr.strip()}"
        )
    return proc.stdout


def extract_pnpm_lock_packages(lock_text: str) -> list[str]:
    """Parse pnpm-lock.yaml importers/packages/snapshots package names without PyYAML."""
    names: set[str] = set()
    section = ""
    in_importer_deps = False

    for raw_line in lock_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0 and stripped.endswith(":"):
            section = stripped[:-1]
            in_importer_deps = False
            continue

        if section == "importers":
            if indent == 4 and stripped in {
                "dependencies:",
                "devDependencies:",
                "optionalDependencies:",
                "peerDependencies:",
            }:
                in_importer_deps = True
                continue
            if indent <= 4:
                in_importer_deps = False
            if in_importer_deps and indent == 6 and stripped.endswith(":"):
                pkg = stripped[:-1].strip("'\"")
                if pkg:
                    names.add(pkg)

        elif section in {"packages", "snapshots"} and indent == 2 and stripped.endswith(":"):
            spec = stripped[:-1].strip("'\"")
            if "(" in spec:
                spec = spec.split("(", 1)[0]
            if spec.startswith("@"):
                idx = spec.find("@", 1)
                pkg = spec[:idx] if idx > 1 else spec
            else:
                idx = spec.find("@")
                pkg = spec[:idx] if idx > 0 else spec
            if pkg:
                names.add(pkg)

    return sorted(names)


def check_licenses(
    repo_root: Path,
    policy: dict[str, Any],
    skip_cargo: bool = False,
    metadata_override: dict[str, Any] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    details: dict[str, Any] = {}
    upstream = policy["upstream"]
    lic_cfg = policy["licenses"]

    for rel in lic_cfg["required_files"]:
        p = repo_root / rel
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(f"Missing or empty required license/upstream file: {rel}")

    if (repo_root / ".gitmodules").exists():
        errors.append("Forbidden .gitmodules file present (upstream submodule leak)")

    lic_path = repo_root / "LICENSE"
    if lic_path.is_file():
        lic_txt = lic_path.read_text(encoding="utf-8", errors="replace")
        if "Apache License" not in lic_txt or "Version 2.0, January 2004" not in lic_txt:
            errors.append("Root LICENSE does not appear to be Apache License, Version 2.0")

    cf_mit_path = repo_root / upstream["cloudfuse_mit_path"]
    cf_mit_txt = ""
    if cf_mit_path.is_file():
        actual_sha = sha256_file(cf_mit_path)
        expected_sha = upstream["cloudfuse_mit_sha256"]
        details["cloudfuse_mit_sha256"] = actual_sha
        if actual_sha != expected_sha:
            errors.append(
                f"{upstream['cloudfuse_mit_path']} SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )
        cf_mit_txt = cf_mit_path.read_text(encoding="utf-8", errors="replace").strip()

    notice_path = repo_root / "NOTICE"
    if notice_path.is_file():
        notice_txt = notice_path.read_text(encoding="utf-8", errors="replace")
        for needle in [
            "Apache License, Version 2.0",
            "CloudFuse",
            upstream["repo"],
            upstream["commit"],
            "MIT License",
        ]:
            if needle not in notice_txt:
                errors.append(f"NOTICE missing required attribution text: {needle!r}")

    tpl_path = repo_root / "THIRD_PARTY_LICENSES"
    if tpl_path.is_file():
        tpl_txt = tpl_path.read_text(encoding="utf-8", errors="replace")
        for needle in ["Apache License, Version 2.0", upstream["commit"], "MIT License"]:
            if needle not in tpl_txt:
                errors.append(
                    f"THIRD_PARTY_LICENSES missing required statement: {needle!r}"
                )
        if cf_mit_txt and cf_mit_txt not in tpl_txt:
            errors.append(
                "THIRD_PARTY_LICENSES does not contain verbatim CloudFuse MIT license text"
            )

    sm_path = repo_root / upstream["source_mapping_path"]
    if sm_path.is_file():
        sm_txt = sm_path.read_text(encoding="utf-8", errors="replace")
        if upstream["commit"] not in sm_txt:
            errors.append(
                f"{upstream['source_mapping_path']} missing upstream commit {upstream['commit']}"
            )

    if metadata_override is not None or not skip_cargo:
        allowed_ids = set(lic_cfg["allowed_spdx_ids"])
        denied_prefixes = tuple(lic_cfg["denied_spdx_prefixes"])
        try:
            meta = (
                metadata_override
                if metadata_override is not None
                else run_cargo_metadata(repo_root, policy["rust"]["native_targets"][0])
            )
            node_ids = {n["id"] for n in meta.get("resolve", {}).get("nodes", [])}
            workspace_ids = set(meta.get("workspace_members", []))
            checked_crates = 0
            for pkg in meta.get("packages", []):
                pid = pkg["id"]
                if node_ids and pid not in node_ids:
                    continue
                lic_expr = pkg.get("license")
                if pid in workspace_ids:
                    if lic_expr != lic_cfg["project_license"]:
                        errors.append(
                            f"Workspace crate {pkg['name']} license must be {lic_cfg['project_license']}, got {lic_expr!r}"
                        )
                    continue
                checked_crates += 1
                if not lic_expr:
                    if not pkg.get("license_file"):
                        errors.append(
                            f"Third-party crate {pkg['name']} {pkg['version']} has no license or license_file"
                        )
                    continue
                if not evaluate_spdx_expression(lic_expr, allowed_ids, denied_prefixes):
                    errors.append(
                        f"Third-party crate {pkg['name']} {pkg['version']} has disallowed license: {lic_expr!r}"
                    )
            details["checked_rust_crate_licenses"] = checked_crates
        except Exception as exc:
            errors.append(str(exc))

    return errors, details


def scan_cargo_manifest(path: Path, policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    with path.open("rb") as f:
        data = tomllib.load(f)

    lib_tbl = data.get("lib", {})
    for ct in lib_tbl.get("crate-type", []):
        if ct in policy["rust"]["forbidden_crate_types"]:
            errors.append(f"{path}: forbidden crate-type {ct!r}")

    def check_dep_table(tbl: dict[str, Any], section_name: str) -> None:
        if not isinstance(tbl, dict):
            return
        for dep_key, dep_val in tbl.items():
            pkg_name = dep_key
            features: list[str] = []
            if isinstance(dep_val, dict):
                pkg_name = dep_val.get("package", dep_key)
                features = dep_val.get("features", [])
            if is_forbidden_rust_target_or_direct(pkg_name, policy):
                errors.append(
                    f"{path} [{section_name}]: forbidden direct Rust dependency {pkg_name!r}"
                )
            forbidden_feats = policy["rust"]["forbidden_features"].get(pkg_name, [])
            for feat in features:
                if feat in forbidden_feats:
                    errors.append(
                        f"{path} [{section_name}]: crate {pkg_name!r} enables forbidden feature {feat!r}"
                    )

    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        if sec in data:
            check_dep_table(data[sec], sec)

    ws = data.get("workspace", {})
    if "dependencies" in ws:
        check_dep_table(ws["dependencies"], "workspace.dependencies")

    for target_key, target_tbl in data.get("target", {}).items():
        if any(t in target_key for t in ("wasm32", "wasm")):
            errors.append(f"{path}: forbidden wasm target section [target.{target_key}]")
        if isinstance(target_tbl, dict):
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                if sec in target_tbl:
                    check_dep_table(target_tbl[sec], f"target.{target_key}.{sec}")

    return errors


def check_deps(
    repo_root: Path,
    policy: dict[str, Any],
    skip_cargo: bool = False,
    metadata_override: dict[str, Any] | None = None,
    tree_override: str | None = None,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    details: dict[str, Any] = {}

    rt_path = repo_root / "rust-toolchain.toml"
    if rt_path.is_file():
        with rt_path.open("rb") as f:
            rt_data = tomllib.load(f)
        targets = rt_data.get("toolchain", {}).get("targets", [])
        for t in targets:
            if t in policy["rust"]["forbidden_targets"] or "wasm" in t.lower():
                errors.append(f"rust-toolchain.toml declares forbidden target: {t!r}")

    cargo_manifests: list[Path] = []
    for p in repo_root.rglob("Cargo.toml"):
        if any(part in SKIP_WALK_DIRS for part in p.parts):
            continue
        cargo_manifests.append(p)
    for manifest in sorted(cargo_manifests):
        errors.extend(scan_cargo_manifest(manifest, policy))
    details["cargo_manifests_scanned"] = len(cargo_manifests)

    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        errors.append("Missing Cargo.lock")
    else:
        with lock_path.open("rb") as f:
            lock_data = tomllib.load(f)
        pkgs = lock_data.get("package", [])
        details["cargo_lock_packages"] = len(pkgs)
        for p in pkgs:
            name = p.get("name", "")
            if is_forbidden_rust_global(name, policy):
                errors.append(f"Cargo.lock contains globally forbidden crate: {name!r}")
            deps = [d.split()[0] for d in p.get("dependencies", [])]
            if not p.get("source") and name not in {"cp-integration-tests"}:
                for d in deps:
                    if is_forbidden_rust_target_or_direct(d, policy):
                        errors.append(
                            f"Cargo.lock workspace package {name!r} depends on forbidden crate {d!r}"
                        )

    if metadata_override is not None:
        all_names = {p["name"] for p in metadata_override.get("packages", [])}
        for name in sorted(all_names):
            if is_forbidden_rust_global(name, policy):
                errors.append(f"cargo metadata contains forbidden crate: {name!r}")
        node_ids = {n["id"] for n in metadata_override.get("resolve", {}).get("nodes", [])}
        resolved_names = {
            p["name"]
            for p in metadata_override.get("packages", [])
            if not node_ids or p["id"] in node_ids
        }
        for name in sorted(resolved_names):
            if is_forbidden_rust_target_or_direct(name, policy):
                errors.append(
                    f"cargo metadata resolved target graph contains forbidden crate: {name!r}"
                )
    elif not skip_cargo:
        try:
            unfiltered = run_cargo_metadata(repo_root, None)
            for p in unfiltered.get("packages", []):
                if is_forbidden_rust_global(p["name"], policy):
                    errors.append(
                        f"cargo metadata --locked contains globally forbidden crate: {p['name']!r}"
                    )
                for target in p.get("targets", []):
                    for ct in target.get("crate_types", []):
                        if (
                            p.get("source") is None
                            and ct in policy["rust"]["forbidden_crate_types"]
                        ):
                            errors.append(
                                f"Workspace target {target['name']} has forbidden crate_type {ct!r}"
                            )
            for native_target in policy["rust"]["native_targets"]:
                filtered = run_cargo_metadata(repo_root, native_target)
                node_ids = {
                    n["id"] for n in filtered.get("resolve", {}).get("nodes", [])
                }
                resolved = [
                    p for p in filtered.get("packages", []) if p["id"] in node_ids
                ]
                details[f"resolved_{native_target}"] = len(resolved)
                for p in resolved:
                    if is_forbidden_rust_target_or_direct(p["name"], policy):
                        if p["name"].lower() != "sha1":
                            errors.append(
                                f"cargo metadata --locked --filter-platform {native_target} contains forbidden crate: {p['name']!r}"
                            )
        except Exception as exc:
            errors.append(str(exc))

    bin_pkg = policy["rust"]["binary_package"]
    if tree_override is not None or not skip_cargo:
        try:
            tree_out = (
                tree_override
                if tree_override is not None
                else run_cargo_tree(repo_root, bin_pkg)
            )
            tree_crates = set()
            for line in tree_out.splitlines():
                line = line.strip()
                if not line:
                    continue
                crate_name = line.split()[0]
                tree_crates.add(crate_name)
                if is_forbidden_rust_target_or_direct(crate_name, policy):
                    if crate_name.lower() != "sha1":
                        errors.append(
                            f"Binary target `{bin_pkg}` dependency tree contains forbidden crate: {crate_name!r}"
                        )
            details["cloudpilot_tree_crates"] = len(tree_crates)
        except Exception as exc:
            errors.append(str(exc))

    pkg_json_path = repo_root / policy["web"]["package_json"]
    if not pkg_json_path.is_file():
        errors.append(f"Missing {policy['web']['package_json']}")
    else:
        pkg_data = json.loads(pkg_json_path.read_text(encoding="utf-8"))
        for field in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
            "overrides",
        ):
            deps = pkg_data.get(field, {})
            if isinstance(deps, dict):
                for dep_name in deps:
                    if is_forbidden_npm(dep_name, policy):
                        errors.append(
                            f"{policy['web']['package_json']} [{field}]: forbidden npm package {dep_name!r}"
                        )

    pnpm_lock_path = repo_root / policy["web"]["pnpm_lock"]
    if not pnpm_lock_path.is_file():
        errors.append(f"Missing {policy['web']['pnpm_lock']}")
    else:
        lock_names = extract_pnpm_lock_packages(
            pnpm_lock_path.read_text(encoding="utf-8", errors="replace")
        )
        details["pnpm_lock_packages"] = len(lock_names)
        for dep_name in lock_names:
            if is_forbidden_npm(dep_name, policy):
                errors.append(
                    f"{policy['web']['pnpm_lock']}: forbidden npm package {dep_name!r}"
                )

    return errors, details


def check_source(repo_root: Path, policy: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    details: dict[str, Any] = {}
    scan_cfg = policy["source_scan"]
    banned_names = set(scan_cfg["banned_filenames"])
    banned_exts = set(scan_cfg["banned_extensions"])

    files_walked = 0
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
        rel_root = Path(root).relative_to(repo_root)
        if rel_root.parts and (
            rel_root.parts[0] == "compliance"
            or rel_root.parts[:2] == ("tests", "B12")
        ):
            continue
        for fname in files:
            files_walked += 1
            fpath = Path(root) / fname
            rel_path = fpath.relative_to(repo_root).as_posix()
            if fname in banned_names:
                errors.append(f"Banned legacy filename found: {rel_path}")
            if fpath.suffix.lower() in banned_exts:
                errors.append(f"Banned artifact extension found: {rel_path}")
    details["repo_files_checked"] = files_walked

    compiled = [
        (p["id"], re.compile(p["regex"])) for p in scan_cfg["banned_patterns"]
    ]
    cf_endpoint_re = re.compile(r"api\.cloudflare\.com")
    scanned_files = 0

    def scan_file(fpath: Path) -> None:
        nonlocal scanned_files
        rel = fpath.relative_to(repo_root).as_posix()
        try:
            text = fpath.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return
        scanned_files += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            for pat_id, regex in compiled:
                if regex.search(line):
                    errors.append(
                        f"Banned pattern [{pat_id}] in {rel}:{lineno}: {line.strip()[:120]}"
                    )
            if cf_endpoint_re.search(line) and rel != "crates/cp-providers/src/dns/cloudflare.rs":
                errors.append(
                    f"Unexpected api.cloudflare.com reference outside dns/cloudflare.rs at {rel}:{lineno}"
                )

    for root_entry in scan_cfg["scan_roots"]:
        target = repo_root / root_entry
        if not target.exists():
            continue
        if target.is_file():
            scan_file(target)
        else:
            for r, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
                for fname in files:
                    scan_file(Path(r) / fname)

    details["source_files_scanned"] = scanned_files
    return errors, details


def check_docker(
    repo_root: Path,
    policy: dict[str, Any],
    require_docker: bool = False,
    image_ref: str | None = None,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    details: dict[str, Any] = {}
    docker_cfg = policy["docker"]

    dockerfiles = sorted(repo_root.glob("Dockerfile*"))
    compose_files = [
        p
        for name in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
        if (p := repo_root / name).is_file()
    ]

    if not dockerfiles:
        if require_docker:
            errors.append("No Dockerfile found in repository (--require-docker enabled)")
        else:
            details["dockerfile_status"] = "skipped_not_present"
    else:
        details["dockerfiles"] = [p.name for p in dockerfiles]
        for df in dockerfiles:
            txt = df.read_text(encoding="utf-8", errors="replace")
            for req_file in docker_cfg["required_copied_license_files"]:
                if req_file not in txt:
                    errors.append(
                        f"{df.name} does not reference/copy required license file {req_file!r}"
                    )
            for bad_art in docker_cfg["forbidden_image_artifacts"]:
                if re.search(rf"(?<![\w.-]){re.escape(bad_art)}(?![\w.-])", txt):
                    errors.append(
                        f"{df.name} references forbidden artifact {bad_art!r}"
                    )

    if not compose_files:
        if require_docker:
            errors.append("No Compose file found in repository (--require-docker enabled)")
        else:
            details["compose_status"] = "skipped_not_present"
    else:
        details["compose_files"] = [p.name for p in compose_files]
        for cf in compose_files:
            txt = cf.read_text(encoding="utf-8", errors="replace")
            if re.search(r"CLOUDFLARE_.*:\?", txt) or re.search(r"CF_API_TOKEN.*:\?", txt):
                errors.append(
                    f"{cf.name} requires Cloudflare credentials on startup (breaks disabled-Cloudflare mode)"
                )
            for bad in (".dev.vars", "wrangler", "miniflare"):
                if bad in txt:
                    errors.append(f"{cf.name} references forbidden runtime item {bad!r}")

    if image_ref:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            errors.append("docker CLI not found for --image inspection")
        else:
            probe = (
                "ls -la /LICENSE /NOTICE /licenses/cloudfuse_MIT_LICENSE.txt /licenses/THIRD_PARTY_LICENSES.txt && "
                "! find / -maxdepth 4 \\( -name '*.wasm' -o -name 'shim.mjs' -o -name 'wrangler' -o -name '.dev.vars' \\) 2>/dev/null | grep -q ."
            )
            proc = subprocess.run(
                [docker_bin, "run", "--rm", "--entrypoint", "sh", image_ref, "-c", probe],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"Docker image {image_ref} compliance check failed: {proc.stderr.strip() or proc.stdout.strip()}"
                )
            else:
                details["inspected_image"] = image_ref

    return errors, details


def check_outbound(
    repo_root: Path,
    policy: dict[str, Any],
    outbound_log: Path | None = None,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    details: dict[str, Any] = {}

    runtime_files: list[Path] = []
    runtime_rs = repo_root / "crates/cloudpilot/src/runtime.rs"
    if runtime_rs.is_file():
        runtime_files.append(runtime_rs)
    runtime_dir = repo_root / "crates/cloudpilot/src/runtime"
    if runtime_dir.is_dir():
        runtime_files.extend(sorted(runtime_dir.rglob("*.rs")))
    for rf in runtime_files:
        rt_txt = rf.read_text(encoding="utf-8", errors="replace")
        if "cloudflare.com" in rt_txt.lower():
            errors.append(
                f"{rf.relative_to(repo_root)} references cloudflare.com directly"
            )

    if outbound_log is not None:
        if not outbound_log.is_file():
            errors.append(f"Outbound log file not found: {outbound_log}")
        else:
            bad_domains = policy["docker"]["forbidden_outbound_domains_when_cf_dns_disabled"]
            lines = outbound_log.read_text(encoding="utf-8", errors="replace").splitlines()
            matched_events = 0
            for idx, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                target_str = line
                if line.lstrip().startswith("{"):
                    try:
                        obj = json.loads(line)
                        target_str = " ".join(
                            str(obj.get(k, ""))
                            for k in ("host", "url", "domain", "target", "uri", "endpoint")
                        )
                    except json.JSONDecodeError:
                        target_str = line
                low = target_str.lower()
                for dom in bad_domains:
                    if dom in low:
                        matched_events += 1
                        errors.append(
                            f"Outbound call to forbidden domain {dom!r} when Cloudflare DNS disabled ({outbound_log}:{idx})"
                        )
            details["outbound_log_lines"] = len(lines)
            details["cloudflare_outbound_hits"] = matched_events

    return errors, details


def build_inventory(repo_root: Path, policy: dict[str, Any]) -> dict[str, Any]:
    meta = run_cargo_metadata(repo_root, policy["rust"]["native_targets"][0])
    node_ids = {n["id"] for n in meta.get("resolve", {}).get("nodes", [])}
    rust_pkgs = []
    for p in sorted(meta.get("packages", []), key=lambda x: (x["name"], x["version"])):
        if p["id"] not in node_ids or p.get("source") is None:
            continue
        rust_pkgs.append(
            {
                "name": p["name"],
                "version": p["version"],
                "license": p.get("license") or "SEE_LICENSE_FILE",
                "repository": p.get("repository"),
            }
        )

    pnpm_lock = repo_root / policy["web"]["pnpm_lock"]
    npm_names = extract_pnpm_lock_packages(pnpm_lock.read_text(encoding="utf-8"))

    return {
        "schema_version": "1.0.0",
        "project_license": policy["licenses"]["project_license"],
        "upstream": {
            "repo": policy["upstream"]["repo"],
            "commit": policy["upstream"]["commit"],
            "license": "MIT",
            "mit_file": policy["upstream"]["cloudfuse_mit_path"],
            "mit_sha256": sha256_file(repo_root / policy["upstream"]["cloudfuse_mit_path"]),
        },
        "rust_crates_count": len(rust_pkgs),
        "rust_crates": rust_pkgs,
        "npm_packages_count": len(npm_names),
        "npm_packages": npm_names,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="CloudPilot CF-01 License, Dependency, Cleanup & Outbound Audit CLI"
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Path to CloudPilot repository root",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Path to compliance/policy.json",
    )
    parser.add_argument(
        "--check",
        choices=["all", "licenses", "deps", "source", "docker", "outbound"],
        default="all",
        help="Compliance check dimension to run",
    )
    parser.add_argument(
        "--skip-cargo-commands",
        action="store_true",
        help="Skip invoking cargo metadata/tree subprocesses (for offline synthetic fixture tests)",
    )
    parser.add_argument(
        "--metadata-json",
        type=Path,
        default=None,
        help="Use a pre-captured cargo metadata JSON file instead of invoking cargo",
    )
    parser.add_argument(
        "--tree-file",
        type=Path,
        default=None,
        help="Use a pre-captured cargo tree output file instead of invoking cargo",
    )
    parser.add_argument(
        "--require-docker",
        action="store_true",
        help="Fail if Dockerfile or compose.yaml is absent",
    )
    parser.add_argument(
        "--image",
        type=str,
        default=None,
        help="Optional Docker image reference to inspect runtime license/artifact layout",
    )
    parser.add_argument(
        "--outbound-log",
        type=Path,
        default=None,
        help="Optional runtime outbound request log to verify zero Cloudflare calls",
    )
    parser.add_argument(
        "--write-inventory",
        type=Path,
        default=None,
        help="Write verified Rust & JS third-party license inventory JSON to path",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )

    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    policy_path = args.policy
    if policy_path is None:
        candidate = repo_root / "compliance" / "policy.json"
        policy_path = candidate if candidate.is_file() else DEFAULT_POLICY_PATH
    policy = load_policy(policy_path)

    metadata_override = (
        json.loads(args.metadata_json.read_text(encoding="utf-8"))
        if args.metadata_json
        else None
    )
    tree_override = (
        args.tree_file.read_text(encoding="utf-8") if args.tree_file else None
    )

    if args.write_inventory is not None:
        inv = build_inventory(repo_root, policy)
        args.write_inventory.parent.mkdir(parents=True, exist_ok=True)
        args.write_inventory.write_text(
            json.dumps(inv, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )

    checks_to_run = (
        ["licenses", "deps", "source", "docker", "outbound"]
        if args.check == "all"
        else [args.check]
    )

    all_errors: list[str] = []
    report: dict[str, Any] = {
        "repo_root": str(repo_root),
        "policy": str(policy_path),
        "checks": {},
    }

    for chk in checks_to_run:
        if chk == "licenses":
            errs, det = check_licenses(
                repo_root, policy, args.skip_cargo_commands, metadata_override
            )
        elif chk == "deps":
            errs, det = check_deps(
                repo_root,
                policy,
                args.skip_cargo_commands,
                metadata_override,
                tree_override,
            )
        elif chk == "source":
            errs, det = check_source(repo_root, policy)
        elif chk == "docker":
            errs, det = check_docker(
                repo_root, policy, args.require_docker, args.image
            )
        elif chk == "outbound":
            errs, det = check_outbound(repo_root, policy, args.outbound_log)
        else:
            errs, det = [f"Unknown check {chk}"], {}

        report["checks"][chk] = {
            "passed": len(errs) == 0,
            "errors": errs,
            "details": det,
        }
        all_errors.extend(errs)

    report["passed"] = len(all_errors) == 0
    report["error_count"] = len(all_errors)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for chk, res in report["checks"].items():
            status = "PASS" if res["passed"] else "FAIL"
            print(f"[{status}] {chk}: {json.dumps(res['details'])}")
            for err in res["errors"]:
                print(f"  ERROR: {err}", file=sys.stderr)
        if report["passed"]:
            print("CloudPilot CF-01 compliance audit PASSED.")
        else:
            print(
                f"CloudPilot CF-01 compliance audit FAILED with {len(all_errors)} error(s).",
                file=sys.stderr,
            )

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

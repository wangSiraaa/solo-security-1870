#!/usr/bin/env python3
"""Canonical standalone verifier for the supplementary handover exercise.

The handover demo copies this file to
``deliverables/handover/verify_handover.py``.  It is standard-library only
and uses the system OpenSSL executable for Ed25519 signatures.  It checks:

* public-key anchor fingerprints in ``trust/anchors.json``;
* SHA-256 hashes of every signed record listed in ``records/manifest.json``;
* every Ed25519 envelope signature in ``records/*.json``.

Exit codes:
  0  all anchor, manifest and signature checks pass
  2  evidence is readable but integrity/signature verification failed
  3  command/environment error
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_ed25519(data: Any, signature_b64: str, pub_path: Path) -> tuple[bool, str]:
    openssl = shutil.which("openssl")
    if not openssl:
        return False, "openssl executable not found"
    if not pub_path.is_file():
        return False, f"public key missing: {pub_path}"
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:  # noqa: BLE001
        return False, f"signature is not valid base64: {exc}"

    with tempfile.TemporaryDirectory(prefix="handover-verify-") as td:
        root = Path(td)
        data_path = root / "canonical.json"
        sig_path = root / "signature.bin"
        data_path.write_bytes(canonical_bytes(data))
        sig_path.write_bytes(signature)
        proc = subprocess.run(
            [
                openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_path),
                "-rawin", "-in", str(data_path), "-sigfile", str(sig_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.returncode == 0:
            return True, "Ed25519 signature valid"
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        return False, detail or "OpenSSL rejected signature"


def build_parser() -> argparse.ArgumentParser:
    default_dir = Path(__file__).resolve().parent
    # When run from scripts/, the generated delivery copy lives one level down
    # in deliverables/handover.  The installed copy has trust/ beside it.
    if not (default_dir / "trust").is_dir() and (ROOT_HANDOVER := Path(__file__).resolve().parents[1] / "deliverables" / "handover").is_dir():
        default_dir = ROOT_HANDOVER
    p = argparse.ArgumentParser(description="Verify handover record anchors, manifest hashes, and signatures")
    p.add_argument("handover_dir", nargs="?", default=str(default_dir),
                   help="directory containing trust/ and records/ (default: adjacent handover directory)")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON report")
    p.add_argument("--out", help="write JSON report to this path")
    return p


def verify_handover_dir(handover_dir: Path) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(check_id: str, ok: bool, message: str, **extra: Any) -> None:
        item = {"id": check_id, "status": "pass" if ok else "fail", "message": message}
        item.update(extra)
        checks.append(item)

    trust_dir = handover_dir / "trust"
    record_dir = handover_dir / "records"
    if not handover_dir.is_dir():
        raise FileNotFoundError(f"handover directory does not exist: {handover_dir}")
    if not trust_dir.is_dir():
        raise FileNotFoundError(f"trust directory missing: {trust_dir}")
    if not record_dir.is_dir():
        raise FileNotFoundError(f"records directory missing: {record_dir}")

    anchors_path = trust_dir / "anchors.json"
    anchors = load_json(anchors_path) if anchors_path.is_file() else {}
    for key_id, anchor in anchors.items():
        pub_name = anchor.get("public_key")
        pub_path = trust_dir / pub_name if pub_name else trust_dir / f"{key_id}.pub.pem"
        if not pub_path.is_file():
            add(f"anchor-{key_id}", False, f"public key missing: {pub_path}")
            continue
        actual = sha256_file(pub_path)
        expected = anchor.get("sha256")
        add(f"anchor-{key_id}", actual == expected,
            "public key fingerprint matches anchors.json" if actual == expected else "public key fingerprint mismatch",
            expected=expected, actual=actual, public_key=pub_path.name)

    manifest_path = record_dir / "manifest.json"
    manifest = load_json(manifest_path) if manifest_path.is_file() else {"records": []}
    manifest_entries = manifest.get("records", [])
    manifest_by_file = {entry.get("file"): entry for entry in manifest_entries if isinstance(entry, dict)}

    envelope_paths = sorted(p for p in record_dir.glob("*.json") if p.name != "manifest.json")
    for path in envelope_paths:
        rel_name = path.name
        entry = manifest_by_file.get(rel_name)
        if entry is None:
            add(f"manifest-entry-{rel_name}", False, "record is absent from records/manifest.json")
        else:
            actual_hash = sha256_file(path)
            expected_hash = entry.get("sha256")
            add(f"manifest-hash-{rel_name}", actual_hash == expected_hash,
                "record SHA-256 matches manifest" if actual_hash == expected_hash else "record hash does not match manifest",
                expected=expected_hash, actual=actual_hash)

        try:
            envelope = load_json(path)
        except Exception as exc:  # noqa: BLE001
            add(f"envelope-parse-{rel_name}", False, f"invalid JSON envelope: {exc}")
            continue
        key_id = envelope.get("key_id")
        pub_path = trust_dir / f"{key_id}.pub.pem" if key_id else None
        if not key_id or pub_path is None:
            add(f"signature-{rel_name}", False, "envelope has no key_id")
            continue
        ok, message = verify_ed25519(envelope.get("data", {}), envelope.get("signature_b64", ""), pub_path)
        add(f"signature-{rel_name}", ok, message, key_id=key_id, envelope_sha256=sha256_file(path))

    listed_files = {entry.get("file") for entry in manifest_entries}
    actual_files = {p.name for p in envelope_paths}
    missing_from_disk = sorted(listed_files - actual_files)
    if missing_from_disk:
        add("manifest-files-present", False, "manifest lists files absent from records/", missing=missing_from_disk)
    else:
        add("manifest-files-present", True, "all manifest record files are present")

    failures = [c for c in checks if c["status"] == "fail"]
    return {
        "schema": "handover-independent-verification-report/1",
        "verified_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "handover_dir": str(handover_dir.resolve()),
        "ok": not failures,
        "record_count": len(envelope_paths),
        "check_count": len(checks),
        "failure_count": len(failures),
        "failures": failures,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = verify_handover_dir(Path(args.handover_dir).resolve())
    except Exception as exc:  # noqa: BLE001 - CLI environment/input error
        print(f"verifier error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("=" * 78)
        print("Handover evidence independent verification")
        print("=" * 78)
        print(f"Directory: {report['handover_dir']}")
        print(f"Records  : {report['record_count']}")
        for check in report["checks"]:
            icon = "[PASS]" if check["status"] == "pass" else "[FAIL]"
            print(f"{icon} {check['id']}: {check['message']}")
        print("-" * 78)
        print("VERIFIED" if report["ok"] else "NOT VERIFIED")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

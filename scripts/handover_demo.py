#!/usr/bin/env python3
"""Build and exercise the notary handover/transport scenario.

This script is the executable specification for the chosen architecture
(Option A: owner-pre-sealed whole-group plans).  It creates deterministic
fictional pages/summaries, Ed25519-signed grants and transport rules, runs the
happy dual-box volume, summary substitution, half-group/replay failures, the
ship-then-route-change case, owner disconnect, late-permission immutability,
and an old-receipt reuse request.

It writes machine-readable evidence under ``deliverables/handover/``.
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cooplib.common import sha256_file, write_json  # noqa: E402
from cooplib import handover as H  # noqa: E402

CASE_ID = "CASE-OPENING-LETTER-SUPP-2026-12"
GROUP_JOINT = "GROUP-JIA-YI-JOINT"
GROUP_LATE = "GROUP-LATE-ADDENDUM"
ROUTE_ID = "ROUTE-COOP-SCHOOL-NOTARY-01"
NOW_GENERATED = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

T_RAW = "2026-11-28T09:00:00Z"
T_RULES = "2026-11-28T09:05:00Z"
T_GRANT_INITIAL = "2026-11-29T10:00:00Z"
T_SEAL_DUAL = "2026-12-01T09:00:00Z"
T_DISPATCH_DUAL = "2026-12-01T09:30:00Z"
T_DISCONNECT = "2026-12-01T10:00:00Z"
T_ARRIVE_A = "2026-12-01T10:20:00Z"
T_ARRIVE_B = "2026-12-01T10:45:00Z"
T_OPEN_DUAL = "2026-12-01T11:00:00Z"
T_ROUTE_CHANGE = "2026-12-01T12:00:00Z"
T_TRANSPORT_ONEBOX = "2026-12-01T12:05:00Z"
T_ROUTE_EFFECTIVE = "2026-12-01T12:30:00Z"
T_GRANT_SUMMARY = "2026-12-01T12:40:00Z"
T_SEAL_SUMMARY = "2026-12-01T13:00:00Z"
T_OPEN_SUMMARY = "2026-12-01T13:40:00Z"
T_CHANGE_ARRIVE = "2026-12-01T13:00:00Z"
T_COUNTER_ROUTE = "2026-12-01T13:10:00Z"
T_ONEBOX_ATTEMPT = "2026-12-01T13:20:00Z"
T_LATE_GRANT = "2026-12-01T15:00:00Z"
T_FUTURE_SEAL = "2026-12-01T15:30:00Z"
T_REVIEW = "2026-12-01T16:00:00Z"
T_REUSE_REQUEST = "2026-12-01T16:30:00Z"

ROSTER_001_TEXT = """名册（甲页 / 实件 ITEM-JIA-ROSTER-001）

馆校合作社 2026 年冬季交接名册
编号：JIA-ROSTER-001
姓名（虚构）：林砚、沈桥、顾棠、周禾
所属：栖霞馆校合作社
用途：与付款原单同场核验，不得与付款类纸页共箱。

公证核验页。
"""

ROSTER_002_TEXT = """名册（同名页 / 实件 ITEM-JIA-ROSTER-002）

另一册开箱函中的同名“名册”
编号：JIA-ROSTER-002
姓名（虚构）：陈墨、吴笺
所属：另一校区档案盒
说明：标题同为“名册”，但不是本次获准的甲页。
"""

PAY_ORIG_V1_TEXT = """付款原单（乙页 / 版本 v1 / 实件 ITEM-YI-PAY-ORIG-V1）

付款编号：PAY-YI-2026-001-V1
付款人：馆校合作社
收款人：栖霞县学修缮处（虚构机构）
金额：人民币壹佰贰拾两整（120 两）
日期：2026-11-20
事由：开箱函增补页装订与核验费用
原签名与生效见证：沿用旧验件入口核验。
"""

PAY_ORIG_V2_TEXT = """付款原单（乙页 / 版本 v2 / 实件 ITEM-YI-PAY-ORIG-V2）

付款编号：PAY-YI-2026-001-V2
付款人：馆校合作社
收款人：栖霞县学修缮处（虚构机构）
金额：人民币壹佰叁拾两整（130 两；后改版本）
日期：2026-11-21
事由：开箱函增补页装订与核验费用
说明：与 v1 同页名但字节不同，必须按实件编号和摘要区分。
"""

LATE_ADDENDUM_TEXT = """正式增补许可所附第三页（实件 ITEM-LATE-ADDENDUM-003）

增补编号：ADD-2026-12-03
内容：公证处独立运输批次表的后续说明。
到达时间：晚于 VOL-DUAL-001 开卷。
效力：只用于此后新封出的交接。
"""


class Reporter:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.failures = 0

    def check(self, check_id: str, ok: bool, message: str, **evidence: Any) -> bool:
        item = {
            "id": check_id,
            "status": "pass" if ok else "fail",
            "message": message,
            "evidence": json.loads(json.dumps(evidence, ensure_ascii=False, default=str)),
        }
        self.checks.append(item)
        if not ok:
            self.failures += 1
        icon = "PASS" if ok else "FAIL"
        print(f"[{icon}] {check_id}: {message}")
        return ok

    def expect_error(self, check_id: str, fn: Callable[[], Any], expected_code: str) -> H.HandoverError | None:
        try:
            fn()
        except H.HandoverError as exc:
            ok = exc.code == expected_code
            self.check(
                check_id,
                ok,
                f"expected fail-closed code {expected_code}; got {exc.code}: {exc.message}",
                error=exc.to_dict(),
            )
            return exc
        except Exception as exc:  # noqa: BLE001 - report unexpected failures clearly
            self.check(check_id, False, f"expected HandoverError {expected_code}, got {type(exc).__name__}: {exc}")
            return None
        self.check(check_id, False, f"expected HandoverError {expected_code}, but operation succeeded")
        return None


def run_old_verifier_on_handover(reporter: Reporter) -> dict[str, Any]:
    """Run the repository's original bundle verifier over the handover folder."""
    verifier = ROOT / "deliverables" / "verify_independent.py"
    out_path = H.HANDOVER_DIR / "legacy-handover-old-entry-report.json"
    cmd = [
        sys.executable, str(verifier), str(H.HANDOVER_DIR),
        "--json", "--out", str(out_path),
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    report = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
    signature_checks = [c for c in report.get("checks", []) if c.get("id") == "signature-valid"]
    ok = proc.returncode == 0 and report.get("ok") is True
    reporter.check(
        "old-entry-handover-envelopes",
        ok,
        "the original verify_independent.py entry verifies all new handover envelopes against the handover authority policy",
        returncode=proc.returncode,
        summary=report.get("summary"),
        signature_valid_checks=len(signature_checks),
        stderr=proc.stderr[-500:],
    )
    return {
        "check_id": "legacy-handover-old-entry",
        "ok": ok,
        "report": str(out_path.relative_to(ROOT)),
        "signature_valid_checks": len(signature_checks),
    }


def write_fixtures() -> tuple[list[dict[str, Any]], dict[str, str]]:
    pages = H.HANDOVER_FIXTURE_DIR / "pages"
    pages.mkdir(parents=True, exist_ok=True)

    def write(rel: str, text: str) -> str:
        path = H.HANDOVER_FIXTURE_DIR / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return sha256_file(path)

    digest_roster_1 = write("pages/roster-jia-001.txt", ROSTER_001_TEXT)
    digest_roster_2 = write("pages/roster-jia-002-same-title.txt", ROSTER_002_TEXT)
    digest_pay_v1 = write("pages/payment-yiyi-original-v1.txt", PAY_ORIG_V1_TEXT)
    digest_pay_v2 = write("pages/payment-yiyi-original-v2.txt", PAY_ORIG_V2_TEXT)
    digest_late = write("pages/late-addendum-003.txt", LATE_ADDENDUM_TEXT)

    summary_text = f"""付款摘要（重新排版 / 获准摘要页 ITEM-YI-PAY-SUMMARY-001）

摘要编号：SUM-YI-PAY-2026-001
由来源实件 ITEM-YI-PAY-ORIG-V1（付款原单 v1，SHA-256 {digest_pay_v1}）
换排而来；来源册页：OPENING-LETTER-2026 第 13 页。
保留：付款编号 PAY-YI-2026-001-V1、日期 2026-11-20、金额 120 两、用途。
身份范围：付款机构与收款机构名称，已由 IDP-PAYEE-SUMMARY-2026-001 另行许可。
本摘要不是原单；若签件只准摘要，出卷只能使用本实件编号。
"""
    digest_summary = write("pages/payment-yiyi-summary-approved.txt", summary_text)

    items = [
        {
            "item_id": "ITEM-JIA-ROSTER-001",
            "title": "名册",
            "same_name_group": "TITLE-名册",
            "version_group": "OPENING-SUPP-P12",
            "version": "jia-authorized",
            "book_id": "OPENING-LETTER-2026",
            "page_no": 12,
            "physical_form": "paper-page",
            "content_class": "roster",
            "path": "fixtures/pages/roster-jia-001.txt",
            "sha256": digest_roster_1,
            "contains_identity": True,
            "identity_scope": ["roster-personal-names"],
        },
        {
            "item_id": "ITEM-JIA-ROSTER-002",
            "title": "名册",
            "same_name_group": "TITLE-名册",
            "version_group": "OTHER-BOX-ROSTER",
            "version": "same-title-other-book",
            "book_id": "OTHER-OPENING-LETTER",
            "page_no": 3,
            "physical_form": "paper-page",
            "content_class": "roster",
            "path": "fixtures/pages/roster-jia-002-same-title.txt",
            "sha256": digest_roster_2,
            "contains_identity": True,
            "identity_scope": ["roster-personal-names"],
        },
        {
            "item_id": "ITEM-YI-PAY-ORIG-V1",
            "title": "付款原单",
            "same_name_group": "TITLE-付款原单",
            "version_group": "OPENING-SUPP-P13-PAYMENT",
            "version": "v1",
            "book_id": "OPENING-LETTER-2026",
            "page_no": 13,
            "physical_form": "paper-page",
            "content_class": "payment-original",
            "path": "fixtures/pages/payment-yiyi-original-v1.txt",
            "sha256": digest_pay_v1,
            "contains_identity": True,
            "identity_scope": ["payment-party-identities"],
        },
        {
            "item_id": "ITEM-YI-PAY-ORIG-V2",
            "title": "付款原单",
            "same_name_group": "TITLE-付款原单",
            "version_group": "OPENING-SUPP-P13-PAYMENT",
            "version": "v2",
            "book_id": "OPENING-LETTER-2026",
            "page_no": 13,
            "physical_form": "paper-page",
            "content_class": "payment-original",
            "path": "fixtures/pages/payment-yiyi-original-v2.txt",
            "sha256": digest_pay_v2,
            "contains_identity": True,
            "identity_scope": ["payment-party-identities"],
        },
        {
            "item_id": "ITEM-YI-PAY-SUMMARY-001",
            "title": "付款摘要",
            "same_name_group": "TITLE-付款摘要",
            "version_group": "SUMMARY-FROM-P13-V1",
            "version": "retypeset-2026-12-01",
            "book_id": "OPENING-LETTER-2026",
            "page_no": "S-13",
            "physical_form": "retypeset-summary",
            "content_class": "payment-summary",
            "path": "fixtures/pages/payment-yiyi-summary-approved.txt",
            "sha256": digest_summary,
            "contains_identity": True,
            "identity_scope": ["payment-party-identities"],
            "derivation": {
                "summary_id": "SUM-YI-PAY-2026-001",
                "source_book_id": "OPENING-LETTER-2026",
                "source_page_no": 13,
                "source_item_id": "ITEM-YI-PAY-ORIG-V1",
                "source_sha256": digest_pay_v1,
                "transform": "retypeset-summary",
            },
        },
        {
            "item_id": "ITEM-LATE-ADDENDUM-003",
            "title": "增补许可第三页",
            "same_name_group": "TITLE-增补页",
            "version_group": "LATE-ADDENDUM",
            "version": "late-2026-12-01",
            "book_id": "OPENING-LETTER-2026-SUPP",
            "page_no": 3,
            "physical_form": "paper-page",
            "content_class": "addendum-page",
            "path": "fixtures/pages/late-addendum-003.txt",
            "sha256": digest_late,
            "contains_identity": False,
            "identity_scope": [],
        },
    ]
    digests = {
        "roster_001": digest_roster_1,
        "roster_002": digest_roster_2,
        "payment_v1": digest_pay_v1,
        "payment_v2": digest_pay_v2,
        "summary": digest_summary,
        "late": digest_late,
    }
    return items, digests


def identity_grant(
    grant_id: str,
    item_ids: list[str],
    scopes: list[str],
    issued_at: str,
    *,
    effective_at: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    return {
        "schema": "identity-release-grant-data/1",
        "type": "identity-release-grant",
        "identity_grant_id": grant_id,
        "issued_at": issued_at,
        "effective_at": effective_at or issued_at,
        "expires_at": expires_at,
        "controller_key_id": "identity-controller-2026",
        "case_id": CASE_ID,
        "authorized_recipient": "notary-office-2026",
        "subject_scope": scopes,
        "granted_item_ids": item_ids,
        "separate_from_page_grant": True,
        "purpose": "notary joint opening and page classification check",
    }


def page_grant(grant_id: str, issued_at: str, authorizations: list[dict[str, Any]], note: str) -> dict[str, Any]:
    return {
        "schema": "page-release-grant-data/1",
        "type": "page-release-grant",
        "grant_id": grant_id,
        "issued_at": issued_at,
        "effective_at": issued_at,
        "issuer_key_id": "coop-handover-governance-2026",
        "case_id": CASE_ID,
        "classification_rule": "exact physical item_id and sha256; same title or page number is not authorization",
        "update_scope": "only handovers sealed after this grant's effective_at",
        "note": note,
        "authorizations": authorizations,
    }


def auth(
    authorization_id: str,
    logical_page_id: str,
    item: dict[str, Any],
    kind: str,
    identity_grant_id: str | None,
) -> dict[str, Any]:
    return {
        "authorization_id": authorization_id,
        "logical_page_id": logical_page_id,
        "item_id": item["item_id"],
        "item_sha256": item["sha256"],
        "deliverable_kind": kind,
        "identity_grant_id": identity_grant_id,
    }


def make_policy_objects(items: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    by_id = {i["item_id"]: i for i in items}
    cobox = {
        "schema": "notary-cobox-policy-data/1",
        "type": "transport-cobox-policy",
        "policy_id": "COBOX-NOTARY-2026-11",
        "issued_at": T_RULES,
        "issuer_key_id": "notary-office-2026",
        "notary_batch_domain": "independent-notary-transport-batches",
        "forbidden_class_pairs": [
            ["roster", "payment-original"],
            ["roster", "payment-summary"],
        ],
        "forbidden_item_pairs": [],
        "group_rules": [
            {
                "group_id": GROUP_JOINT,
                "case_id": CASE_ID,
                "logical_page_ids": ["JIA-ROSTER", "YI-PAYMENT"],
                "split_transport_allowed": True,
                "co_box_allowed": False,
                "arrival_rule": "all required box seals arrive and remain intact",
                "opening_rule": "register opening only after complete group in one notary session",
            },
            {
                "group_id": GROUP_LATE,
                "case_id": CASE_ID,
                "logical_page_ids": ["LATE-ADDENDUM"],
                "split_transport_allowed": False,
                "co_box_allowed": True,
                "arrival_rule": "single sealed addendum packet",
                "opening_rule": "open as a future new handover only",
            },
        ],
    }
    transport_2box = {
        "schema": "transport-permit-data/1",
        "type": "transport-permit",
        "permit_id": "TP-NOTARY-2BOX-20261128",
        "issued_at": T_RAW,
        "effective_at": T_RAW,
        "issuer_key_id": "notary-office-2026",
        "route_id": ROUTE_ID,
        "trips_allowed": 1,
        "max_sealed_boxes_per_trip": 2,
        "available_cells": ["CELL-TRANSPORT-01", "CELL-TRANSPORT-02"],
        "box_spec": "NOTARY-BOX-SPEC-A-2026-11",
        "applies_to": "handovers sealed under this published specification",
    }
    transport_1box = {
        "schema": "transport-permit-data/1",
        "type": "transport-permit",
        "permit_id": "TP-NOTARY-1BOX-20261201",
        "issued_at": T_TRANSPORT_ONEBOX,
        "effective_at": T_ROUTE_EFFECTIVE,
        "issuer_key_id": "notary-office-2026",
        "route_id": ROUTE_ID,
        "trips_allowed": 1,
        "max_sealed_boxes_per_trip": 1,
        "available_cells": ["CELL-TRANSPORT-01"],
        "box_spec": "NOTARY-BOX-SPEC-B-ONEBOX-2026-12",
        "replaces": transport_2box["permit_id"],
        "applies_to": "new plan signing/sealing after effective_at; old filed volumes remain on original state",
    }
    route_change = {
        "schema": "route-change-notice-data/1",
        "type": "route-change-notice",
        "notice_id": "RC-ROUTE-20261201-01",
        "issued_at": T_ROUTE_CHANGE,
        "effective_at": T_ROUTE_EFFECTIVE,
        "issued_by_key_id": "transport-carrier-2026",
        "route_id": ROUTE_ID,
        "old_permit_id": transport_2box["permit_id"],
        "new_permit_id": transport_1box["permit_id"],
        "change": "route capacity changes from two sealed boxes per trip to one sealed box for the whole journey",
        "en_route_regrouping_allowed_for_presealed_plans": False,
        "counter_rule": "verify applicable immutable plan and actual receipts; mismatched capacity returns for reseal",
    }
    return cobox, transport_2box, transport_1box, route_change


def box_for_content(plan: dict[str, Any], item_id: str) -> dict[str, Any]:
    for box in plan["boxes"]:
        if any(c["content_id"] == item_id for c in box["contents"]):
            return box
    raise KeyError(item_id)


def run_legacy_verification(reporter: Reporter) -> list[dict[str, Any]]:
    verifier = ROOT / "deliverables" / "verify_independent.py"
    cases = [
        ("legacy-qixia-self-contained", ROOT / "deliverables/bundles/qixia-crosslibrary", None),
        (
            "legacy-dengying-original-binding",
            ROOT / "deliverables/bundles/dengying-registry-timely",
            ROOT / "deliverables/reader-originals/DENG-YING-v1-tui.txt",
        ),
    ]
    results = []
    for check_id, bundle, original in cases:
        out_path = H.HANDOVER_DIR / f"{check_id}-report.json"
        cmd = [sys.executable, str(verifier), str(bundle), "--json", "--out", str(out_path)]
        if original is not None:
            cmd += ["--original", str(original)]
        proc = subprocess.run(cmd, text=True, capture_output=True)
        report = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
        ok = proc.returncode == 0 and report.get("ok") is True
        reporter.check(
            check_id,
            ok,
            "old verify_independent entry still validates signed synthetic agreement and effective witness chain",
            returncode=proc.returncode,
            summary=report.get("summary"),
            bundle=str(bundle.relative_to(ROOT)),
            stderr=proc.stderr[-500:],
        )
        results.append({"check_id": check_id, "ok": ok, "report": str(out_path.relative_to(ROOT))})
    return results


def main() -> int:
    H.HANDOVER_DIR.mkdir(parents=True, exist_ok=True)
    # Clean generated evidence, but preserve a source-installed verifier until
    # the canonical copy below is refreshed from scripts/verify_handover.py.
    for dirname in ("records", "fixtures"):
        generated_dir = H.HANDOVER_DIR / dirname
        if generated_dir.exists():
            shutil.rmtree(generated_dir)
    for filename in (
        "HANDOVER_REPORT.md",
        "handover-report.json",
        "handover-manifest.json",
        "legacy-qixia-self-contained-report.json",
        "legacy-dengying-original-binding-report.json",
    ):
        generated_file = H.HANDOVER_DIR / filename
        if generated_file.exists():
            generated_file.unlink()

    verifier_source = ROOT / "scripts" / "verify_handover.py"
    verifier_destination = H.HANDOVER_DIR / "verify_handover.py"
    shutil.copy2(verifier_source, verifier_destination)
    verifier_destination.chmod(0o755)

    H.ensure_handover_authorities()
    record_dir = H.HANDOVER_RECORD_DIR
    reporter = Reporter()
    scenario_results: dict[str, Any] = {}
    signed_records: list[dict[str, Any]] = []

    def emit(name: str, data: dict[str, Any], key_id: str) -> str:
        path, envelope, envelope_hash = H.emit_signed_record(record_dir, name, data, key_id)
        signed_records.append({"name": name, "file": path.name, "key_id": key_id, "sha256": envelope_hash})
        return path.name

    items, digests = write_fixtures()
    item_index = {i["item_id"]: i for i in items}
    emit("00-physical-item-registry", {
        "schema": "physical-item-registry-data/1",
        "type": "physical-item-registry",
        "case_id": CASE_ID,
        "generated_at": NOW_GENERATED,
        "rule": "same title and same page number are disambiguated by item_id, version_group and sha256",
        "items": items,
    }, "coop-handover-governance-2026")

    id_roster = identity_grant("IDP-ROSTER-2026-001", ["ITEM-JIA-ROSTER-001"], ["roster-personal-names"], T_GRANT_INITIAL)
    id_pay_orig = identity_grant("IDP-PAYMENT-ORIG-2026-001", ["ITEM-YI-PAY-ORIG-V1"], ["payment-party-identities"], T_GRANT_INITIAL)
    id_pay_summary = identity_grant(
        "IDP-PAYEE-SUMMARY-2026-001",
        ["ITEM-YI-PAY-SUMMARY-001"],
        ["payment-party-identities"],
        T_GRANT_SUMMARY,
        effective_at=T_GRANT_SUMMARY,
    )
    id_late = identity_grant("IDP-LATE-ADDENDUM-2026-003", ["ITEM-LATE-ADDENDUM-003"], [], T_LATE_GRANT)
    for name, grant, key in [
        ("01-identity-roster", id_roster, "identity-controller-2026"),
        ("02-identity-payment-original", id_pay_orig, "identity-controller-2026"),
        ("03-identity-payment-summary", id_pay_summary, "identity-controller-2026"),
        ("04-identity-late-addendum", id_late, "identity-controller-2026"),
    ]:
        emit(name, grant, key)
    identity_all = [id_roster, id_pay_orig, id_pay_summary, id_late]

    grant_initial = page_grant(
        "PG-OPENING-SUPP-INITIAL-20261129",
        T_GRANT_INITIAL,
        [
            auth("AUTH-JIA-001", "JIA-ROSTER", item_index["ITEM-JIA-ROSTER-001"], "original-page", id_roster["identity_grant_id"]),
            auth("AUTH-YI-ORIG-001", "YI-PAYMENT", item_index["ITEM-YI-PAY-ORIG-V1"], "original-page", id_pay_orig["identity_grant_id"]),
        ],
        "Baseline signing instrument authorizes the two exact original pages.",
    )
    grant_summary = page_grant(
        "PG-OPENING-SUPP-SUMMARY-20261201",
        T_GRANT_SUMMARY,
        [
            auth("AUTH-JIA-002", "JIA-ROSTER", item_index["ITEM-JIA-ROSTER-001"], "original-page", id_roster["identity_grant_id"]),
            auth("AUTH-YI-SUMMARY-001", "YI-PAYMENT", item_index["ITEM-YI-PAY-SUMMARY-001"], "approved-retypeset-summary", id_pay_summary["identity_grant_id"]),
        ],
        "Alternate actual signing instrument authorizes only the traceable payment summary for YI; payment original is not authorized.",
    )
    grant_late = page_grant(
        "PG-LATE-ADDENDUM-20261201-1500",
        T_LATE_GRANT,
        [
            auth("AUTH-LATE-003", "LATE-ADDENDUM", item_index["ITEM-LATE-ADDENDUM-003"], "original-page", None),
        ],
        "Late formal supplement; effective only for later newly sealed handovers.",
    )
    emit("05-page-grant-initial-original", grant_initial, "coop-handover-governance-2026")
    emit("06-page-grant-summary-only", grant_summary, "coop-handover-governance-2026")
    emit("07-page-grant-late-addendum", grant_late, "coop-handover-governance-2026")

    cobox, transport_2box, transport_1box, route_change = make_policy_objects(items)
    emit("08-cobox-and-group-rules", cobox, "notary-office-2026")
    emit("09-transport-permit-two-boxes", transport_2box, "notary-office-2026")
    emit("10-transport-permit-one-box", transport_1box, "notary-office-2026")
    emit("11-route-change-one-box", route_change, "transport-carrier-2026")

    legacy_results = run_legacy_verification(reporter)

    # ----------------------- Scenario 1: happy dual-box volume -----------------------
    ledger = H.NotaryLedger()
    requirements_original = [
        {"logical_page_id": "JIA-ROSTER", "requested_item_id": "ITEM-JIA-ROSTER-001"},
        {"logical_page_id": "YI-PAYMENT", "requested_item_id": "ITEM-YI-PAY-ORIG-V1"},
    ]
    plan_dual = H.build_plan(
        plan_id="PLAN-DUAL-001",
        case_id=CASE_ID,
        group_id=GROUP_JOINT,
        requirements=requirements_original,
        items=items,
        page_grant=grant_initial,
        identity_grants=identity_all,
        cobox_policy=cobox,
        transport_permit=transport_2box,
        created_at="2026-12-01T08:30:00Z",
        sealed_at=T_SEAL_DUAL,
    )
    H.seal_plan(plan_dual, sealed_at=T_SEAL_DUAL)
    box_a = box_for_content(plan_dual, "ITEM-JIA-ROSTER-001")
    box_b = box_for_content(plan_dual, "ITEM-YI-PAY-ORIG-V1")
    reporter.check(
        "s1-dual-box-partition",
        len(plan_dual["boxes"]) == 2 and box_a["box_id"] != box_b["box_id"],
        "A roster and B payment original are assigned to two actual sealed boxes",
        box_ids=[b["box_id"] for b in plan_dual["boxes"]],
        seal_ids=[b["seal_id"] for b in plan_dual["boxes"]],
    )
    reporter.check(
        "s1-no-forbidden-cobox",
        not any(H.cobox_violations(b["contents"], cobox) for b in plan_dual["boxes"]),
        "each planned box passes the independent forbidden-co-box table",
    )
    emit("12-plan-dual-001-sealed", plan_dual, "owner-coop-custody-2026")
    ledger.add_plan(plan_dual)
    batch_dual = ledger.dispatch_plan(
        "PLAN-DUAL-001",
        batch_id="BATCH-DUAL-001",
        dispatched_at=T_DISPATCH_DUAL,
        courier_id="COURIER-CHEN-07",
        route_snapshot=transport_2box,
    )
    emit("13-batch-dual-001-dispatched", batch_dual, "transport-carrier-2026")

    owner_disconnect = {
        "owner_id": "owner-coop-custody-2026",
        "channel": "message-gateway",
        "reachable": False,
        "since": T_DISCONNECT,
        "last_known_state": "pre-sealed plan and seals already handed to transport",
        "counter_requires_owner_contact": False,
    }
    reporter.check(
        "s1-owner-disconnect-irrelevant",
        plan_dual["strategy"] == "owner-presealed-whole-group" and owner_disconnect["counter_requires_owner_contact"] is False,
        "Option A can be checked at counter from the sealed plan/receipts while owner is unreachable",
        owner_disconnect=owner_disconnect,
    )
    emit("14-owner-disconnect-note", owner_disconnect, "owner-coop-custody-2026")

    arr_a_first = ledger.register_arrival(
        batch_id="BATCH-DUAL-001", seal_id=box_a["seal_id"], arrived_at=T_ARRIVE_A, presenter_id="NOTARY-INTAKE-01"
    )["arrival"]
    emit("15-arrival-dual-a", arr_a_first, "notary-office-2026")
    half_status = ledger.group_status("PLAN-DUAL-001")
    reporter.check(
        "s1-half-group-not-open",
        half_status["can_open"] is False and half_status["missing_seal_ids"] == [box_b["seal_id"]],
        "only one of two group boxes received: opening registration is blocked",
        status=half_status,
    )
    reporter.expect_error(
        "s1-open-half-rejected",
        lambda: ledger.open_group("PLAN-DUAL-001", volume_id="VOL-DUAL-001", opened_at=T_OPEN_DUAL, cobox_policy=cobox),
        "group-not-ready-to-open",
    )
    reporter.check("s1-no-volume-on-half", len(ledger.volumes) == 0, "no opening volume was registered for half group")

    dup_a = ledger.register_arrival(
        batch_id="BATCH-DUAL-001", seal_id=box_a["seal_id"], arrived_at=T_ARRIVE_A, presenter_id="NOTARY-INTAKE-01"
    )
    reporter.check(
        "s1-duplicate-seal-idempotent",
        dup_a["duplicate"] is True and len(ledger.arrivals) == 1,
        "repeated delivery of same seal does not add a second arrival count",
        arrival_count=len(ledger.arrivals),
    )

    arr_b = ledger.register_arrival(
        batch_id="BATCH-DUAL-001", seal_id=box_b["seal_id"], arrived_at=T_ARRIVE_B, presenter_id="NOTARY-INTAKE-01"
    )["arrival"]
    emit("16-arrival-dual-b", arr_b, "notary-office-2026")
    dup_b = ledger.register_arrival(
        batch_id="BATCH-DUAL-001", seal_id=box_b["seal_id"], arrived_at=T_ARRIVE_B, presenter_id="NOTARY-INTAKE-01"
    )
    reporter.check("s1-duplicate-b-idempotent", dup_b["duplicate"] is True, "second scan of B is also idempotent")

    open_result = ledger.open_group(
        "PLAN-DUAL-001",
        volume_id="VOL-DUAL-001",
        opened_at=T_OPEN_DUAL,
        cobox_policy=cobox,
    )
    volume_dual = open_result["volume"]
    reporter.check(
        "s1-dual-volume-opened",
        open_result["duplicate"] is False
        and volume_dual["status"] == "opened-and-signed"
        and {p["item_id"] for p in volume_dual["actual_pages"]} == {"ITEM-JIA-ROSTER-001", "ITEM-YI-PAY-ORIG-V1"},
        "complete joint group opens into one notary volume with exact physical page IDs",
        volume_id=volume_dual["volume_id"],
        pages=volume_dual["actual_pages"],
        box_count=len(volume_dual["boxes"]),
    )
    emit("17-volume-dual-001-opened", volume_dual, "notary-office-2026")
    duplicate_open = ledger.open_group(
        "PLAN-DUAL-001", volume_id="VOL-DUAL-001", opened_at=T_OPEN_DUAL, cobox_policy=cobox
    )
    reporter.check(
        "s1-repeated-open-no-new-volume",
        duplicate_open["duplicate"] is True and len(ledger.volumes) == 1,
        "repeated opening request returns existing volume instead of creating another dossier",
    )
    manifest_rows = ledger.actual_sealed_box_manifest()
    reporter.check(
        "s1-actual-seal-manifest",
        len(manifest_rows) == 2
        and all(r["seal_id"] and r["receipt_coupon_id"] and r["batch_id"] for r in manifest_rows)
        and all(r["arrival"] is not None for r in manifest_rows),
        "software lists only sealed boxes with contents, batch and owning receipt coupon",
        manifest=manifest_rows,
    )
    review_dual = ledger.review_volume("VOL-DUAL-001", reviewed_at=T_REVIEW)
    emit("18-review-volume-dual-001-original-state", review_dual, "notary-office-2026")
    reporter.check(
        "s1-later-policy-review-uses-original-state",
        review_dual["result"] == "verified-from-original-issuance"
        and review_dual["checks"][1]["page_grant_id"] == grant_initial["grant_id"],
        "already filed volume is rechecked under its original signed issuance state",
        review=review_dual,
    )
    scenario_results["happy_dual_box"] = {
        "plan_id": plan_dual["plan_id"],
        "batch_id": batch_dual["batch_id"],
        "volume_id": volume_dual["volume_id"],
        "boxes": manifest_rows,
        "owner_disconnect": owner_disconnect,
        "review": review_dual,
    }

    # ----------------------- Scenario 2: summary-only signing instrument -----------------------
    ledger_summary = H.NotaryLedger()
    reporter.expect_error(
        "s2-original-payment-rejected-under-summary-grant",
        lambda: H.build_plan(
            plan_id="PLAN-SUMMARY-NEGATIVE",
            case_id=CASE_ID,
            group_id=GROUP_JOINT,
            requirements=requirements_original,
            items=items,
            page_grant=grant_summary,
            identity_grants=identity_all,
            cobox_policy=cobox,
            transport_permit=transport_2box,
            created_at=T_GRANT_SUMMARY,
            sealed_at=T_SEAL_SUMMARY,
        ),
        "unauthorized-requested-item",
    )

    bad_summary_grant = copy.deepcopy(grant_summary)
    bad_summary_grant["authorizations"][1]["identity_grant_id"] = None
    reporter.expect_error(
        "s2-summary-without-separate-identity-license",
        lambda: H.build_plan(
            plan_id="PLAN-SUMMARY-BAD-IDENTITY",
            case_id=CASE_ID,
            group_id=GROUP_JOINT,
            requirements=[{"logical_page_id": "JIA-ROSTER"}, {"logical_page_id": "YI-PAYMENT"}],
            items=items,
            page_grant=bad_summary_grant,
            identity_grants=identity_all,
            cobox_policy=cobox,
            transport_permit=transport_2box,
            created_at=T_GRANT_SUMMARY,
            sealed_at=T_SEAL_SUMMARY,
        ),
        "identity-permission-required",
    )

    plan_summary = H.build_plan(
        plan_id="PLAN-SUMMARY-001",
        case_id=CASE_ID,
        group_id=GROUP_JOINT,
        requirements=[{"logical_page_id": "JIA-ROSTER"}, {"logical_page_id": "YI-PAYMENT"}],
        items=items,
        page_grant=grant_summary,
        identity_grants=identity_all,
        cobox_policy=cobox,
        transport_permit=transport_2box,
        created_at=T_GRANT_SUMMARY,
        sealed_at=T_SEAL_SUMMARY,
    )
    H.seal_plan(plan_summary, sealed_at=T_SEAL_SUMMARY)
    summary_selection = next(s for s in plan_summary["selections"] if s["logical_page_id"] == "YI-PAYMENT")
    summary_item = item_index["ITEM-YI-PAY-SUMMARY-001"]
    reporter.check(
        "s2-uses-approved-summary-page",
        summary_selection["item_id"] == "ITEM-YI-PAY-SUMMARY-001"
        and summary_selection["is_approved_summary"] is True
        and summary_item["derivation"]["source_item_id"] == "ITEM-YI-PAY-ORIG-V1"
        and summary_item["derivation"]["source_sha256"] == digests["payment_v1"]
        and summary_selection["identity_grant_id"] == "IDP-PAYEE-SUMMARY-2026-001",
        "summary volume is built from the approved retypeset page with source-page and separate identity trace",
        selected=summary_selection,
        derivation=summary_item["derivation"],
    )
    reporter.check(
        "s2-summary-and-roster-still-separated",
        len(plan_summary["boxes"]) == 2
        and not any(H.cobox_violations(b["contents"], cobox) for b in plan_summary["boxes"]),
        "payment-derived summary remains in the payment class and is not co-boxed with roster",
        boxes=[[c["content_id"] for c in b["contents"]] for b in plan_summary["boxes"]],
    )
    emit("19-plan-summary-001", plan_summary, "owner-coop-custody-2026")
    ledger_summary.add_plan(plan_summary)
    batch_summary = ledger_summary.dispatch_plan(
        "PLAN-SUMMARY-001", batch_id="BATCH-SUMMARY-001", dispatched_at="2026-12-01T13:05:00Z",
        courier_id="COURIER-CHEN-07", route_snapshot=transport_2box,
    )
    emit("20-batch-summary-001", batch_summary, "transport-carrier-2026")
    for box in plan_summary["boxes"]:
        ledger_summary.register_arrival(
            batch_id="BATCH-SUMMARY-001", seal_id=box["seal_id"], arrived_at=T_OPEN_SUMMARY,
            presenter_id="NOTARY-INTAKE-01",
        )
    summary_open = ledger_summary.open_group(
        "PLAN-SUMMARY-001", volume_id="VOL-SUMMARY-001", opened_at=T_OPEN_SUMMARY, cobox_policy=cobox
    )
    volume_summary = summary_open["volume"]
    reporter.check(
        "s2-summary-volume-opened",
        {p["item_id"] for p in volume_summary["actual_pages"]} == {"ITEM-JIA-ROSTER-001", "ITEM-YI-PAY-SUMMARY-001"},
        "the alternate instrument produces a valid volume using the approved summary, not the failed original",
        volume_id=volume_summary["volume_id"],
        pages=volume_summary["actual_pages"],
    )
    emit("21-volume-summary-001", volume_summary, "notary-office-2026")
    scenario_results["summary_only"] = {"volume_id": volume_summary["volume_id"], "plan_id": plan_summary["plan_id"]}

    # ----------------------- Scenario 3: ship first, route changes to one box -----------------------
    ledger_route = H.NotaryLedger()
    plan_change = H.build_plan(
        plan_id="PLAN-CHANGE-DUAL-001",
        case_id=CASE_ID,
        group_id=GROUP_JOINT,
        requirements=requirements_original,
        items=items,
        page_grant=grant_initial,
        identity_grants=identity_all,
        cobox_policy=cobox,
        transport_permit=transport_2box,
        created_at="2026-12-01T08:40:00Z",
        sealed_at="2026-12-01T09:05:00Z",
    )
    H.seal_plan(plan_change, sealed_at="2026-12-01T09:05:00Z")
    emit("22-plan-change-dual-dispatched", plan_change, "owner-coop-custody-2026")
    ledger_route.add_plan(plan_change)
    batch_change = ledger_route.dispatch_plan(
        "PLAN-CHANGE-DUAL-001", batch_id="BATCH-CHANGE-DUAL-001", dispatched_at="2026-12-01T09:40:00Z",
        courier_id="COURIER-LIN-12", route_snapshot=transport_2box,
    )
    emit("23-batch-change-dual", batch_change, "transport-carrier-2026")
    for box in plan_change["boxes"]:
        ledger_route.register_arrival(
            batch_id="BATCH-CHANGE-DUAL-001", seal_id=box["seal_id"], arrived_at=T_CHANGE_ARRIVE,
            presenter_id="NOTARY-INTAKE-02",
        )
    route_decision = H.evaluate_route_change(
        ledger_route,
        "PLAN-CHANGE-DUAL-001",
        current_transport_permit=transport_1box,
        route_change_at=T_ROUTE_CHANGE,
        counter_arrival_at=T_COUNTER_ROUTE,
    )
    reporter.check(
        "s3-route-change-return-reseal",
        route_decision["decision"] == "return-for-reseal"
        and route_decision["code"] == "route-capacity-change-presealed-plan-not-applicable"
        and route_decision["no_regroup_en_route"] is True
        and len(ledger_route.volumes) == 0,
        "after dispatch the changed one-box route makes the immutable two-box plan inapplicable; no en-route regroup or opening",
        decision=route_decision,
    )
    emit("24-decision-route-change-return-reseal", route_decision, "notary-office-2026")
    scenario_results["ship_then_route_change"] = route_decision

    onebox_error = reporter.expect_error(
        "s3-new-onebox-cannot-sign-old-dual-plan",
        lambda: H.build_plan(
            plan_id="PLAN-NEW-ONEBOX-ATTEMPT",
            case_id=CASE_ID,
            group_id=GROUP_JOINT,
            requirements=requirements_original,
            items=items,
            page_grant=grant_initial,
            identity_grants=identity_all,
            cobox_policy=cobox,
            transport_permit=transport_1box,
            created_at=T_ROUTE_EFFECTIVE,
            sealed_at=T_ONEBOX_ATTEMPT,
        ),
        "transport-capacity-exceeded",
    )
    compression_violations = (onebox_error.details or {}).get("forbidden_compression_violations", []) if onebox_error else []
    reporter.check(
        "s3-onebox-failure-is-cobox-aware",
        bool(compression_violations) and compression_violations[0]["code"] == "forbidden-class-cobox",
        "the one-box failure is not solved by merging roster and payment original",
        compression_violations=compression_violations,
    )
    onebox_rejection = {
        "schema": "plan-signing-rejection-data/1",
        "decision_id": "DEC-ONEBOX-OLD-DUAL-001",
        "requested_plan_shape": "old two-box dual plan",
        "requested_at": T_ONEBOX_ATTEMPT,
        "result": "rejected",
        "error": onebox_error.to_dict() if onebox_error else None,
        "current_transport_permit_id": transport_1box["permit_id"],
        "page_permission_unchanged": grant_initial["grant_id"],
        "rule": "do not sign old dual-box plan under one-trip/one-box transport; do not compress forbidden classes",
    }
    emit("25-decision-onebox-old-dual-rejected", onebox_rejection, "notary-office-2026")

    # ----------------------- Scenario 4: late supplement is future-only -----------------------
    future_plan = H.build_plan(
        plan_id="PLAN-FUTURE-LATE-003",
        case_id=CASE_ID,
        group_id=GROUP_LATE,
        requirements=[{"logical_page_id": "LATE-ADDENDUM", "requested_item_id": "ITEM-LATE-ADDENDUM-003"}],
        items=items,
        page_grant=grant_late,
        identity_grants=identity_all,
        cobox_policy=cobox,
        transport_permit=transport_1box,
        created_at=T_LATE_GRANT,
        sealed_at=T_FUTURE_SEAL,
    )
    H.seal_plan(future_plan, sealed_at=T_FUTURE_SEAL)
    reporter.check(
        "s4-late-grant-works-for-new-seal",
        len(future_plan["boxes"]) == 1 and future_plan["selections"][0]["item_id"] == "ITEM-LATE-ADDENDUM-003",
        "the late supplement permission is usable by a handover newly sealed after it arrives",
        plan_id=future_plan["plan_id"],
        box_count=len(future_plan["boxes"]),
    )
    emit("26-plan-future-late-addendum", future_plan, "owner-coop-custody-2026")
    late_amendment_decision = H.reject_late_permission_amendment_for_plan(plan_dual, volume_dual, grant_late)
    reporter.check(
        "s4-late-grant-cannot-amend-filed-volume",
        late_amendment_decision["result"] == "rejected"
        and late_amendment_decision["code"] == "permission-update-not-retroactive"
        and volume_dual["permission_snapshot"]["page_grant_id"] == grant_initial["grant_id"],
        "a later formal supplement cannot erase or replace the already filed dual volume",
        decision=late_amendment_decision,
    )
    emit("27-decision-late-grant-no-retroactive", late_amendment_decision, "notary-office-2026")
    scenario_results["late_permission"] = {
        "future_plan_id": future_plan["plan_id"],
        "amendment_decision": late_amendment_decision,
    }

    # ----------------------- Scenario 5: borrow old receipt to re-accept -----------------------
    old_receipt_id = f"RCP-{box_a['receipt_coupon_id']}"
    reuse_decision = ledger.request_old_receipt_reuse(
        request_id="REQ-OLD-RECEIPT-20261201-001",
        old_receipt_id=old_receipt_id,
        presenter_id="PERSON-ZHAO-99",
        requested_at=T_REUSE_REQUEST,
        action="borrow-old-receipt-to-reaccept-box",
    )
    reporter.check(
        "s5-old-receipt-reuse-rejected",
        reuse_decision["result"] == "rejected"
        and reuse_decision["code"] == "old-receipt-replay-or-reuse"
        and reuse_decision["linked"]["volume_id"] == "VOL-DUAL-001"
        and reuse_decision["no_new_batch"] is True
        and reuse_decision["no_volume_created"] is True,
        "a request using the settled old receipt to re-take/re-accept a box is rejected and creates no count",
        decision=reuse_decision,
        old_receipt_id=old_receipt_id,
    )
    emit("28-decision-old-receipt-reuse-rejected", reuse_decision, "notary-office-2026")
    post_reuse_arrival_count = len(ledger.arrivals)
    ledger.register_arrival(
        batch_id="BATCH-DUAL-001", seal_id=box_a["seal_id"], arrived_at=T_REUSE_REQUEST, presenter_id="PERSON-ZHAO-99"
    )
    reporter.check(
        "s5-replay-after-reuse-request-no-count",
        len(ledger.arrivals) == post_reuse_arrival_count and len(ledger.volumes) == 1,
        "scanning the old seal again after the reuse request remains idempotent",
        arrival_count=len(ledger.arrivals),
        volume_count=len(ledger.volumes),
    )
    scenario_results["old_receipt_reuse"] = reuse_decision

    # ----------------------- Signature/manifest verification -----------------------
    signature_report = H.verify_record_directory(record_dir)
    reporter.check(
        "signatures-all-valid",
        signature_report["all_signatures_valid"] and signature_report["record_count"] >= 20,
        "every generated handover envelope verifies against the published handover trust keys",
        record_count=signature_report["record_count"],
        invalid=[r for r in signature_report["results"] if not r["ok"]],
    )

    manifest = {
        "schema": "handover-record-manifest/1",
        "generated_at": NOW_GENERATED,
        "record_dir": "records",
        "records": signed_records,
        "signature_verification": signature_report,
    }
    write_json(record_dir / "manifest.json", manifest)

    # Also expose the complete handover folder as a bundle for the repository's
    # original verify_independent.py entry point.  The handover policy lists
    # all simulation authorities and their validity intervals.
    handover_policy_data = {
        "schema": "archive-coop-policy-data/1",
        "type": "policy",
        "policy_id": "ACP-HANDOVER-2026-12",
        "generated_at": NOW_GENERATED,
        "issued_at": T_RULES,
        "simulated_witness": True,
        "case_id": CASE_ID,
        "authorities": {
            "coop-handover-governance-2026": {
                "role": "page-classification-and-plan-governance",
                "valid_from": "2026-01-01T00:00:00Z",
                "trust_not_after": None,
            },
            "notary-office-2026": {
                "role": "notary-transport-rules-intake-opening",
                "valid_from": "2026-01-01T00:00:00Z",
                "trust_not_after": None,
            },
            "identity-controller-2026": {
                "role": "separate-identity-release-controller",
                "valid_from": "2026-01-01T00:00:00Z",
                "trust_not_after": None,
            },
            "transport-carrier-2026": {
                "role": "transport-batch-and-route-change",
                "valid_from": "2026-01-01T00:00:00Z",
                "trust_not_after": None,
            },
            "owner-coop-custody-2026": {
                "role": "owner-pre-sealed-group-plan-custody",
                "valid_from": "2026-01-01T00:00:00Z",
                "trust_not_after": None,
            },
        },
        "rules": {
            "exact_physical_item_ids_required": True,
            "summary_requires_source_trace_and_identity_grant": True,
            "cobox_policy_independent_of_page_permission": True,
            "joint_group_requires_all_seals": True,
            "permission_updates_apply_only_to_new_seals": True,
        },
    }
    H.emit_signed_record(
        H.HANDOVER_DIR,
        "handover-policy",
        handover_policy_data,
        "coop-handover-governance-2026",
    )
    root_bundle_manifest = {
        "schema": "archive-coop-manifest/1",
        "case_id": CASE_ID,
        "title": "Supplementary opening-letter notary handover",
        "claim": "handover-integrity",
        "simulated": True,
        "policy": "handover-policy.json",
        "trust_dir": "trust",
        "artifacts": [
            {"id": f"handover-{path.stem}", "path": f"records/{path.name}", "required": True}
            for path in sorted(record_dir.glob("*.json"))
            if path.name != "manifest.json"
        ],
        "business_rules_report": "handover-report.json",
        "unit_tests": "../../scripts/test_handover.py",
    }
    write_json(H.HANDOVER_DIR / "manifest.json", root_bundle_manifest)
    legacy_results.append(run_old_verifier_on_handover(reporter))

    report = {
        "schema": "handover-demo-report/1",
        "generated_at": NOW_GENERATED,
        "case_id": CASE_ID,
        "chosen_option": "A-owner-presealed-whole-group-plans",
        "alternative_not_implemented_as_primary": "B-counter-grouped-independent-packets",
        "invariants": [
            "exact physical item IDs disambiguate same-title pages and versions",
            "summary requires source item/page/digest trace and separate identity grant",
            "co-box policy is evaluated independently of per-page permission",
            "joint group opens only after every actual seal arrives intact",
            "same seal delivery is idempotent",
            "permission updates affect only later sealed handovers",
            "filed volumes are reviewed from original issuance snapshot",
            "old receipt is evidence, not reusable transport authorization",
        ],
        "legacy_verification": legacy_results,
        "scenario_results": scenario_results,
        "signature_verification": {
            "record_count": signature_report["record_count"],
            "all_signatures_valid": signature_report["all_signatures_valid"],
        },
        "checks": reporter.checks,
        "failure_count": reporter.failures,
        "all_passed": reporter.failures == 0,
    }
    write_json(H.HANDOVER_REPORT_PATH, report)

    markdown = render_markdown(report)
    (H.HANDOVER_DIR / "HANDOVER_REPORT.md").write_text(markdown, encoding="utf-8")
    write_json(H.HANDOVER_DIR / "handover-manifest.json", {
        "report": "handover-report.json",
        "markdown": "HANDOVER_REPORT.md",
        "trust_dir": "trust",
        "fixtures_dir": "fixtures",
        "records_dir": "records",
        "record_count": signature_report["record_count"],
        "all_passed": report["all_passed"],
    })

    print("\n" + "=" * 78)
    print(f"Handover demo finished: {len(reporter.checks)} checks, {reporter.failures} failures")
    print(f"Report: {H.HANDOVER_REPORT_PATH.relative_to(ROOT)}")
    print(f"Markdown: {(H.HANDOVER_DIR / 'HANDOVER_REPORT.md').relative_to(ROOT)}")
    return 0 if reporter.failures == 0 else 1


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# 开箱函增补页：公证交接与运输批次核验报告",
        "",
        f"生成时间（模拟时钟固定场景时间另见记录）：{report['generated_at']}",
        "",
        "## 选择的完成方案",
        "",
        "采用题目允许的**方案 A：档主按公证处当时公布的箱规，预先密封若干不可改组的整组方案**。",
        "到柜只核验适用方案、实际封条、实收页码和收件凭联；途中不拆封、不重组。",
        "方案 B（独立具名封包、到柜组箱）的约束同样被状态机的禁共箱/合件规则覆盖，但本交付不把它作为主流程。",
        "",
        "## 结论",
        "",
        f"- 检查项：{len(report['checks'])}；失败：{report['failure_count']}；全部通过：`{report['all_passed']}`",
        f"- 签名记录：{report['signature_verification']['record_count']} 份，全部可用 `trust/` 公钥验签。",
        "- 旧验件入口：",
    ]
    for item in report["legacy_verification"]:
        lines.append(f"  - `{item['check_id']}`：`{'PASS' if item['ok'] else 'FAIL'}`（报告 `{item['report']}`）")
    lines += [
        "",
        "## 规定例子的执行结果",
        "",
        "1. **甲页名册 + 乙页付款原单，两格双箱**：初始签件精确授权 `ITEM-JIA-ROSTER-001` 与 `ITEM-YI-PAY-ORIG-V1`；",
        "   禁共箱表要求 `roster` 不得与 `payment-original` 同箱，规划为 `BOX-PLAN-DUAL-001-01` 与 `BOX-PLAN-DUAL-001-02`。",
        "   甲箱先到而乙箱未到时，`group-not-ready-to-open`，不登记开卷；同封条重复扫描只计一次。两箱齐后开具 `VOL-DUAL-001`。",
        "2. **签件仅准付款摘要**：继续请求原单得到 `unauthorized-requested-item`；系统改选",
        "   `ITEM-YI-PAY-SUMMARY-001`。该摘要记录来源 `ITEM-YI-PAY-ORIG-V1`、来源页 13 和源文件 SHA-256，",
        "   并由 `IDP-PAYEE-SUMMARY-2026-001` 另行许可身份范围；最终开具 `VOL-SUMMARY-001`。",
        "3. **运输许可改为全程一趟、一趟一个封箱**：保持原页许可不变，新规划在容量 1 下必须把名册与付款类放入同一箱，",
        "   触发 `transport-capacity-exceeded` 且附带 `forbidden-class-cobox`；旧双箱方案不能在新许可下签署。",
        "4. **先发后换箱**：`PLAN-CHANGE-DUAL-001` 已按旧两箱规格封发，途中线路改为一箱；到柜评估为",
        "   `return-for-reseal`，不途中改组、不开卷、不把旧方案当作新许可下的方案。",
        "5. **到柜前档主断联**：双箱方案和全部授权快照在封箱时固化，到柜核验不要求联系档主；`VOL-DUAL-001` 正常开卷。",
        "6. **晚到增补许可**：`PG-LATE-ADDENDUM-20261201-1500` 只用于 15:30 后新封的 `PLAN-FUTURE-LATE-003`；",
        "   对 11:00 已开的 `VOL-DUAL-001` 的修改请求被 `permission-update-not-retroactive` 拒绝，复核仍用原签发状态。",
        "7. **借旧收条重新接箱**：`RCP-CPN-PLAN-DUAL-001-01` 已关联到达事件和 `VOL-DUAL-001`；",
        "   `REQ-OLD-RECEIPT-20261201-001` 被判定 `old-receipt-replay-or-reuse`，不新建批次、不增加封条计数、不生成新卷。",
        "",
        "## 检查明细",
        "",
        "| 检查 ID | 结果 | 说明 |",
        "|---|---|---|",
    ]
    for check in report["checks"]:
        msg = check["message"].replace("|", "\\|")
        lines.append(f"| `{check['id']}` | {check['status']} | {msg} |")
    lines += [
        "",
        "## 复现",
        "",
        "```bash",
        "python3 scripts/handover_demo.py",
        "python3 scripts/test_handover.py -v",
        "python3 deliverables/handover/verify_handover.py",
        "python3 deliverables/verify_independent.py deliverables/handover --json",
        "```",
        "",
        "所有记录均为模拟证据；私钥只写入 `cabinet/private/handover-keys/`（权限 700），公开公钥在 `deliverables/handover/trust/`。",
        "",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())

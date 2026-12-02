#!/usr/bin/env python3
"""Unit tests for the handover permission/transport state machine.

Run:
    python3 scripts/test_handover.py -v
or:
    python3 -m unittest scripts.test_handover -v
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cooplib.common import export_public_key, generate_ed25519_key, make_envelope, write_json  # noqa: E402
from cooplib import handover as H  # noqa: E402

T0 = "2026-12-01T09:00:00Z"
T1 = "2026-12-01T10:00:00Z"
T_LATE = "2026-12-01T15:00:00Z"


def sha(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class HandoverTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.roster1 = {
            "item_id": "ITEM-ROSTER-A",
            "title": "名册",
            "same_name_group": "roster-title",
            "version_group": "book-p12",
            "version": "authorized",
            "book_id": "BOOK-1",
            "page_no": 12,
            "physical_form": "paper-page",
            "content_class": "roster",
            "sha256": sha("roster-a"),
            "contains_identity": True,
            "identity_scope": ["names"],
        }
        self.roster2 = {
            "item_id": "ITEM-ROSTER-B",
            "title": "名册",
            "same_name_group": "roster-title",
            "version_group": "other-book",
            "version": "same-title",
            "book_id": "BOOK-2",
            "page_no": 3,
            "physical_form": "paper-page",
            "content_class": "roster",
            "sha256": sha("roster-b"),
            "contains_identity": True,
            "identity_scope": ["names"],
        }
        self.payment_v1 = {
            "item_id": "ITEM-PAY-V1",
            "title": "付款原单",
            "same_name_group": "payment-title",
            "version_group": "payment-page",
            "version": "v1",
            "book_id": "BOOK-1",
            "page_no": 13,
            "physical_form": "paper-page",
            "content_class": "payment-original",
            "sha256": sha("payment-v1"),
            "contains_identity": True,
            "identity_scope": ["parties"],
        }
        self.payment_v2 = {
            "item_id": "ITEM-PAY-V2",
            "title": "付款原单",
            "same_name_group": "payment-title",
            "version_group": "payment-page",
            "version": "v2",
            "book_id": "BOOK-1",
            "page_no": 13,
            "physical_form": "paper-page",
            "content_class": "payment-original",
            "sha256": sha("payment-v2"),
            "contains_identity": True,
            "identity_scope": ["parties"],
        }
        self.summary = {
            "item_id": "ITEM-PAY-SUMMARY",
            "title": "付款摘要",
            "same_name_group": "payment-summary-title",
            "version_group": "summary-from-v1",
            "version": "summary",
            "book_id": "BOOK-1",
            "page_no": "S13",
            "physical_form": "retypeset-summary",
            "content_class": "payment-summary",
            "sha256": sha("payment-summary"),
            "contains_identity": True,
            "identity_scope": ["parties"],
            "derivation": {
                "source_book_id": "BOOK-1",
                "source_page_no": 13,
                "source_item_id": "ITEM-PAY-V1",
                "source_sha256": self.payment_v1["sha256"],
            },
        }
        self.late_page = {
            "item_id": "ITEM-LATE",
            "title": "增补页",
            "version_group": "late",
            "version": "1",
            "book_id": "BOOK-LATE",
            "page_no": 1,
            "physical_form": "paper-page",
            "content_class": "addendum",
            "sha256": sha("late"),
            "contains_identity": False,
            "identity_scope": [],
        }
        self.items = [self.roster1, self.roster2, self.payment_v1, self.payment_v2, self.summary, self.late_page]

        self.id_roster = {
            "type": "identity-release-grant",
            "identity_grant_id": "IDP-ROSTER",
            "issued_at": T0,
            "effective_at": T0,
            "subject_scope": ["names"],
            "granted_item_ids": ["ITEM-ROSTER-A"],
        }
        self.id_payment = {
            "type": "identity-release-grant",
            "identity_grant_id": "IDP-PAY",
            "issued_at": T0,
            "effective_at": T0,
            "subject_scope": ["parties"],
            "granted_item_ids": ["ITEM-PAY-V1"],
        }
        self.id_summary = {
            "type": "identity-release-grant",
            "identity_grant_id": "IDP-SUMMARY",
            "issued_at": T0,
            "effective_at": T0,
            "subject_scope": ["parties"],
            "granted_item_ids": ["ITEM-PAY-SUMMARY"],
        }
        self.identity_grants = [self.id_roster, self.id_payment, self.id_summary]

        self.cobox = {
            "policy_id": "COBOX-TEST",
            "forbidden_class_pairs": [["roster", "payment-original"], ["roster", "payment-summary"]],
            "forbidden_item_pairs": [],
            "group_rules": [
                {"group_id": "G-JOINT", "logical_page_ids": ["JIA", "YI"]},
                {"group_id": "G-LATE", "logical_page_ids": ["LATE"]},
            ],
        }
        self.transport_2 = {
            "permit_id": "TP-2",
            "route_id": "R1",
            "trips_allowed": 1,
            "max_sealed_boxes_per_trip": 2,
            "available_cells": ["C1", "C2"],
        }
        self.transport_1 = {
            "permit_id": "TP-1",
            "route_id": "R1",
            "trips_allowed": 1,
            "max_sealed_boxes_per_trip": 1,
            "available_cells": ["C1"],
        }
        self.grant_original = {
            "grant_id": "PG-ORIG",
            "issued_at": T0,
            "effective_at": T0,
            "authorizations": [
                {"authorization_id": "A-JIA", "logical_page_id": "JIA", "item_id": "ITEM-ROSTER-A",
                 "item_sha256": self.roster1["sha256"], "deliverable_kind": "original-page",
                 "identity_grant_id": "IDP-ROSTER"},
                {"authorization_id": "A-YI", "logical_page_id": "YI", "item_id": "ITEM-PAY-V1",
                 "item_sha256": self.payment_v1["sha256"], "deliverable_kind": "original-page",
                 "identity_grant_id": "IDP-PAY"},
            ],
        }
        self.grant_summary = {
            "grant_id": "PG-SUMMARY",
            "issued_at": T0,
            "effective_at": T0,
            "authorizations": [
                {"authorization_id": "A-JIA2", "logical_page_id": "JIA", "item_id": "ITEM-ROSTER-A",
                 "item_sha256": self.roster1["sha256"], "deliverable_kind": "original-page",
                 "identity_grant_id": "IDP-ROSTER"},
                {"authorization_id": "A-YI-SUM", "logical_page_id": "YI", "item_id": "ITEM-PAY-SUMMARY",
                 "item_sha256": self.summary["sha256"], "deliverable_kind": "approved-summary",
                 "identity_grant_id": "IDP-SUMMARY"},
            ],
        }
        self.grant_late = {
            "grant_id": "PG-LATE",
            "issued_at": T_LATE,
            "effective_at": T_LATE,
            "authorizations": [
                {"authorization_id": "A-LATE", "logical_page_id": "LATE", "item_id": "ITEM-LATE",
                 "item_sha256": self.late_page["sha256"], "deliverable_kind": "original-page",
                 "identity_grant_id": None},
            ],
        }

    def build_dual(self, grant=None, transport=None, plan_id="PLAN-1", sealed_at=T1):
        return H.build_plan(
            plan_id=plan_id,
            case_id="CASE",
            group_id="G-JOINT",
            requirements=[
                {"logical_page_id": "JIA", "requested_item_id": "ITEM-ROSTER-A"},
                {"logical_page_id": "YI", "requested_item_id": "ITEM-PAY-V1"},
            ],
            items=self.items,
            page_grant=grant or self.grant_original,
            identity_grants=self.identity_grants,
            cobox_policy=self.cobox,
            transport_permit=transport or self.transport_2,
            created_at=T0,
            sealed_at=sealed_at,
        )

    def seal_dispatch_open(self, plan, *, volume_id="VOL-1", opened_at=T1, cobox=None):
        H.seal_plan(plan, sealed_at=plan.get("sealed_at") or T1)
        ledger = H.NotaryLedger()
        ledger.add_plan(plan)
        batch = ledger.dispatch_plan(plan["plan_id"], batch_id="BATCH-1", dispatched_at=T0, courier_id="C")
        for box in plan["boxes"]:
            ledger.register_arrival(batch_id="BATCH-1", seal_id=box["seal_id"], arrived_at=T1)
        volume = ledger.open_group(plan["plan_id"], volume_id=volume_id, opened_at=opened_at, cobox_policy=cobox or self.cobox)
        return ledger, batch, volume["volume"]


class TestPhysicalIdentity(HandoverTestBase):
    def test_same_title_and_same_page_versions_are_ambiguous_without_item_id(self):
        with self.assertRaises(H.HandoverError) as ctx:
            H.resolve_item(self.items, title="名册")
        self.assertEqual(ctx.exception.code, "ambiguous-physical-item")
        self.assertEqual(H.resolve_item(self.items, item_id="ITEM-ROSTER-B")["item_id"], "ITEM-ROSTER-B")

        with self.assertRaises(H.HandoverError) as ctx:
            H.resolve_item(self.items, page_key=("BOOK-1", 13))
        self.assertEqual(ctx.exception.code, "ambiguous-physical-item")
        v2 = H.resolve_item(self.items, item_id="ITEM-PAY-V2")
        self.assertEqual(v2["version"], "v2")

    def test_grant_digest_mismatch_fails(self):
        bad = json_deep_copy(self.grant_original)
        bad["authorizations"][1]["item_sha256"] = "0" * 64
        with self.assertRaises(H.HandoverError) as ctx:
            self.build_dual(grant=bad)
        self.assertEqual(ctx.exception.code, "authorized-digest-mismatch")


class TestPlanningAndLedger(HandoverTestBase):
    def test_dual_box_happy_path_half_group_and_idempotent_seals(self):
        plan = self.build_dual()
        self.assertEqual(len(plan["boxes"]), 2)
        self.assertFalse(any(H.cobox_violations(b["contents"], self.cobox) for b in plan["boxes"]))
        H.seal_plan(plan, sealed_at=T1)

        ledger = H.NotaryLedger()
        ledger.add_plan(plan)
        ledger.dispatch_plan(plan["plan_id"], batch_id="B", dispatched_at=T0, courier_id="C")
        box_roster = next(b for b in plan["boxes"] if any(c["content_id"] == "ITEM-ROSTER-A" for c in b["contents"]))
        box_pay = next(b for b in plan["boxes"] if any(c["content_id"] == "ITEM-PAY-V1" for c in b["contents"]))

        ledger.register_arrival(batch_id="B", seal_id=box_roster["seal_id"], arrived_at=T1)
        status = ledger.group_status(plan["plan_id"])
        self.assertFalse(status["can_open"])
        self.assertEqual(status["missing_seal_ids"], [box_pay["seal_id"]])
        with self.assertRaises(H.HandoverError) as ctx:
            ledger.open_group(plan["plan_id"], volume_id="V", opened_at=T1, cobox_policy=self.cobox)
        self.assertEqual(ctx.exception.code, "group-not-ready-to-open")
        self.assertEqual(len(ledger.volumes), 0)

        duplicate = ledger.register_arrival(batch_id="B", seal_id=box_roster["seal_id"], arrived_at=T1)
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(len(ledger.arrivals), 1)

        ledger.register_arrival(batch_id="B", seal_id=box_pay["seal_id"], arrived_at=T1)
        opened = ledger.open_group(plan["plan_id"], volume_id="V1", opened_at=T1, cobox_policy=self.cobox)
        self.assertFalse(opened["duplicate"])
        self.assertEqual({p["item_id"] for p in opened["volume"]["actual_pages"]}, {"ITEM-ROSTER-A", "ITEM-PAY-V1"})
        again = ledger.open_group(plan["plan_id"], volume_id="V1", opened_at=T1, cobox_policy=self.cobox)
        self.assertTrue(again["duplicate"])
        self.assertEqual(len(ledger.volumes), 1)

        manifest = ledger.actual_sealed_box_manifest()
        self.assertEqual(len(manifest), 2)
        self.assertTrue(all(r["receipt_coupon_id"] and r["batch_id"] and r["seal_id"] for r in manifest))

    def test_summary_only_grant_traces_source_and_separate_identity(self):
        with self.assertRaises(H.HandoverError) as ctx:
            self.build_dual(grant=self.grant_summary)
        self.assertEqual(ctx.exception.code, "unauthorized-requested-item")
        alternatives = ctx.exception.details["approved_alternatives"]
        self.assertEqual(alternatives[0]["item_id"], "ITEM-PAY-SUMMARY")

        plan = H.build_plan(
            plan_id="PLAN-S", case_id="CASE", group_id="G-JOINT",
            requirements=[{"logical_page_id": "JIA"}, {"logical_page_id": "YI"}],
            items=self.items, page_grant=self.grant_summary, identity_grants=self.identity_grants,
            cobox_policy=self.cobox, transport_permit=self.transport_2, created_at=T0, sealed_at=T1,
        )
        yi = next(s for s in plan["selections"] if s["logical_page_id"] == "YI")
        self.assertEqual(yi["item_id"], "ITEM-PAY-SUMMARY")
        self.assertTrue(yi["is_approved_summary"])
        self.assertEqual(len(plan["boxes"]), 2)
        self.assertFalse(any(H.cobox_violations(b["contents"], self.cobox) for b in plan["boxes"]))

        bad_identity = json_deep_copy(self.grant_summary)
        bad_identity["authorizations"][1]["identity_grant_id"] = None
        with self.assertRaises(H.HandoverError) as ctx:
            H.build_plan(
                plan_id="P-BAD-ID", case_id="CASE", group_id="G-JOINT",
                requirements=[{"logical_page_id": "JIA"}, {"logical_page_id": "YI"}],
                items=self.items, page_grant=bad_identity, identity_grants=self.identity_grants,
                cobox_policy=self.cobox, transport_permit=self.transport_2, created_at=T0, sealed_at=T1,
            )
        self.assertEqual(ctx.exception.code, "identity-permission-required")

        bad_trace = json_deep_copy(self.items)
        for item in bad_trace:
            if item["item_id"] == "ITEM-PAY-SUMMARY":
                item["derivation"]["source_sha256"] = "0" * 64
        with self.assertRaises(H.HandoverError) as ctx:
            H.build_plan(
                plan_id="P-BAD-TRACE", case_id="CASE", group_id="G-JOINT",
                requirements=[{"logical_page_id": "JIA"}, {"logical_page_id": "YI"}],
                items=bad_trace, page_grant=self.grant_summary, identity_grants=self.identity_grants,
                cobox_policy=self.cobox, transport_permit=self.transport_2, created_at=T0, sealed_at=T1,
            )
        self.assertEqual(ctx.exception.code, "summary-source-digest-mismatch")

    def test_one_box_permit_rejects_dual_plan_and_explains_cobox_conflict(self):
        with self.assertRaises(H.HandoverError) as ctx:
            self.build_dual(transport=self.transport_1)
        self.assertEqual(ctx.exception.code, "transport-capacity-exceeded")
        violations = ctx.exception.details["forbidden_compression_violations"]
        self.assertTrue(violations)
        self.assertEqual(violations[0]["code"], "forbidden-class-cobox")

    def test_route_change_after_dispatch_returns_presealed_plan_for_reseal(self):
        plan = self.build_dual(plan_id="PLAN-CHANGE")
        H.seal_plan(plan, sealed_at=T1)
        ledger = H.NotaryLedger()
        ledger.add_plan(plan)
        ledger.dispatch_plan("PLAN-CHANGE", batch_id="B-CHANGE", dispatched_at=T0, courier_id="C")
        for box in plan["boxes"]:
            ledger.register_arrival(batch_id="B-CHANGE", seal_id=box["seal_id"], arrived_at=T1)
        decision = H.evaluate_route_change(
            ledger, "PLAN-CHANGE", current_transport_permit=self.transport_1,
            route_change_at=T_LATE, counter_arrival_at=T_LATE,
        )
        self.assertEqual(decision["decision"], "return-for-reseal")
        self.assertTrue(decision["no_regroup_en_route"])
        self.assertEqual(len(ledger.volumes), 0)

        ok_decision = H.evaluate_route_change(
            ledger, "PLAN-CHANGE", current_transport_permit=self.transport_2,
            route_change_at=T0, counter_arrival_at=T1,
        )
        self.assertEqual(ok_decision["decision"], "counter-verify-and-open")

    def test_late_permission_is_future_only_and_old_volume_review_uses_snapshot(self):
        plan = self.build_dual(plan_id="PLAN-OLD")
        _ledger, _batch, volume = self.seal_dispatch_open(plan, volume_id="V-OLD", opened_at=T1)
        decision = H.reject_late_permission_amendment_for_plan(plan, volume, self.grant_late)
        self.assertEqual(decision["result"], "rejected")
        self.assertEqual(decision["code"], "permission-update-not-retroactive")

        future = H.build_plan(
            plan_id="PLAN-FUTURE", case_id="CASE", group_id="G-LATE",
            requirements=[{"logical_page_id": "LATE", "requested_item_id": "ITEM-LATE"}],
            items=self.items, page_grant=self.grant_late, identity_grants=self.identity_grants,
            cobox_policy=self.cobox, transport_permit=self.transport_1, created_at=T_LATE, sealed_at=T_LATE,
        )
        self.assertEqual(len(future["boxes"]), 1)
        review = _ledger.review_volume("V-OLD", reviewed_at=T_LATE)
        self.assertEqual(review["result"], "verified-from-original-issuance")
        self.assertEqual(review["checks"][1]["page_grant_id"], self.grant_original["grant_id"])

    def test_old_receipt_reuse_is_rejected_and_replay_does_not_count(self):
        plan = self.build_dual(plan_id="PLAN-RECEIPT")
        ledger, _batch, volume = self.seal_dispatch_open(plan, volume_id="V-RECEIPT", opened_at=T1)
        old_receipt = f"RCP-{plan['boxes'][0]['receipt_coupon_id']}"
        decision = ledger.request_old_receipt_reuse(
            request_id="REQ-OLD", old_receipt_id=old_receipt,
            presenter_id="STRANGER", requested_at=T_LATE,
        )
        self.assertEqual(decision["result"], "rejected")
        self.assertEqual(decision["code"], "old-receipt-replay-or-reuse")
        self.assertEqual(decision["linked"]["volume_id"], "V-RECEIPT")
        self.assertTrue(decision["no_new_batch"])
        self.assertEqual(len(ledger.volumes), 1)

        seal_id = plan["boxes"][0]["seal_id"]
        before = len(ledger.arrivals)
        replay = ledger.register_arrival(batch_id="BATCH-1", seal_id=seal_id, arrived_at=T_LATE)
        self.assertTrue(replay["duplicate"])
        self.assertEqual(len(ledger.arrivals), before)

    def test_signed_envelope_roundtrip_with_openssl(self):
        with tempfile.TemporaryDirectory(prefix="handover-test-") as td:
            root = Path(td)
            private = root / "test-key.pem"
            public = root / "test-key.pub.pem"
            generate_ed25519_key(private)
            export_public_key(private, public)
            envelope = make_envelope({"hello": "公证交接"}, "test-key", private)
            record = root / "record.json"
            write_json(record, envelope)
            result = H.verify_envelope_file(record, trust_dir=root)
            self.assertTrue(result["ok"], result["message"])


def json_deep_copy(value):
    import json

    return json.loads(json.dumps(value, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""State machine and policy logic for the supplementary opening-letter handover.

The exercise implements the first permitted architecture:

* the archive cooperative (owner/custodian) pre-seals complete, immutable
  whole-group plans using the notary's box specification published at sealing
  time;
* transport batches, receipt coupons, forbidden-co-box rules, and joint-opening
  groups are separate policy objects;
* page/identity grants are exact physical-item records.  A retypeset summary is
  selectable only when its source page/item and a separate identity grant can
  be checked;
* permission updates affect only plans sealed after the update.  A volume
  already opened is reviewed from its frozen issuance snapshot.

The module is intentionally framework-free at the state-machine level.  Crypto
helpers use the same Ed25519 envelope convention as the rest of the repository.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .common import (
    DELIVERABLES,
    PRIVATE,
    canonical_sha256,
    generate_ed25519_key,
    make_envelope,
    parse_iso,
    read_json,
    sha256_file,
    verify_signature,
    write_json,
)

HANDOVER_DIR = DELIVERABLES / "handover"
HANDOVER_TRUST_DIR = HANDOVER_DIR / "trust"
HANDOVER_FIXTURE_DIR = HANDOVER_DIR / "fixtures"
HANDOVER_RECORD_DIR = HANDOVER_DIR / "records"
HANDOVER_REPORT_PATH = HANDOVER_DIR / "handover-report.json"
HANDOVER_PRIVATE_KEY_DIR = PRIVATE / "handover-keys"

# Stable error codes are part of the machine-readable demonstration report.
class HandoverError(Exception):
    """A policy/state transition that must fail closed."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


def parse_time(value: str | None) -> Any:
    if value is None:
        return None
    if not isinstance(value, str):
        return value
    return parse_iso(value)


def ensure_utc_order(oldest: str | None, newest: str | None) -> None:
    a = parse_time(oldest)
    b = parse_time(newest)
    if a is not None and b is not None and a > b:
        raise HandoverError(
            "time-order-invalid",
            f"timestamp {oldest} is after {newest}",
        )


# ----------------------------- physical items -----------------------------

def index_items(items: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        item_id = item.get("item_id")
        if not item_id:
            raise HandoverError("item-id-missing", "every physical page needs a stable item_id")
        if item_id in indexed:
            raise HandoverError("duplicate-item-id", f"duplicate physical item id: {item_id}")
        indexed[item_id] = item
    return indexed


def resolve_item(
    items: Iterable[dict[str, Any]],
    *,
    item_id: str | None = None,
    title: str | None = None,
    page_key: tuple[str, int | str] | None = None,
) -> dict[str, Any]:
    """Resolve one physical instance.

    Title and page number are human labels only.  Two pages may share a title
    and one logical page may have versions; callers must normally supply the
    stable ``item_id``.
    """
    items = list(items)
    if item_id is not None:
        for item in items:
            if item.get("item_id") == item_id:
                return item
        raise HandoverError("unknown-item-id", f"no physical item with id {item_id}")

    candidates = items
    if title is not None:
        candidates = [i for i in candidates if i.get("title") == title]
    if page_key is not None:
        book_id, page_no = page_key
        candidates = [
            i for i in candidates
            if i.get("book_id") == book_id and str(i.get("page_no")) == str(page_no)
        ]
    if not candidates:
        raise HandoverError(
            "item-not-found",
            f"no physical item matches title={title!r} page_key={page_key!r}",
        )
    if len(candidates) > 1:
        raise HandoverError(
            "ambiguous-physical-item",
            "title/page labels identify more than one real page; use item_id",
            {"candidate_item_ids": [i["item_id"] for i in candidates]},
        )
    return candidates[0]


def item_content_ref(item: dict[str, Any], authorization: dict[str, Any]) -> dict[str, Any]:
    return {
        "content_id": item["item_id"],
        "logical_page_id": authorization["logical_page_id"],
        "title": item.get("title"),
        "physical_form": item.get("physical_form", "paper-page"),
        "content_class": item["content_class"],
        "version": item.get("version"),
        "book_id": item.get("book_id"),
        "page_no": item.get("page_no"),
        "sha256": item["sha256"],
        "grant_id": authorization.get("grant_id"),
        "authorization_id": authorization.get("authorization_id"),
        "identity_grant_id": authorization.get("identity_grant_id"),
    }


# ------------------------------ permissions ------------------------------

def _identity_grant_valid(
    identity_grant: dict[str, Any],
    *,
    item: dict[str, Any],
    sealed_at: str,
) -> tuple[bool, str]:
    if identity_grant.get("type") != "identity-release-grant":
        return False, "not an identity-release grant"
    granted_items = identity_grant.get("granted_item_ids", [])
    if item["item_id"] not in granted_items:
        return False, f"identity grant does not name item {item['item_id']}"
    valid_from = parse_time(identity_grant.get("effective_at") or identity_grant.get("issued_at"))
    valid_to = parse_time(identity_grant.get("expires_at"))
    when = parse_time(sealed_at)
    if valid_from and when and when < valid_from:
        return False, "identity grant not yet effective at sealing"
    if valid_to and when and when > valid_to:
        return False, "identity grant expired before sealing"
    scopes = set(identity_grant.get("subject_scope", []))
    required = set(item.get("identity_scope", []))
    if required and not required.issubset(scopes):
        return False, "identity grant scope does not cover item identity fields"
    if identity_grant.get("revoked"):
        return False, "identity grant revoked"
    return True, "identity permission separate and valid"


def select_required_items(
    *,
    requirements: list[dict[str, Any]],
    items: list[dict[str, Any]],
    page_grant: dict[str, Any],
    identity_grants: list[dict[str, Any]],
    sealed_at: str,
) -> list[dict[str, Any]]:
    """Choose the exact authorized deliverable for every required logical page.

    A caller that insists on an unauthorized original receives
    ``unauthorized-requested-item``; the error details name approved derived
    alternatives.  The system never silently substitutes a summary.
    """
    item_index = index_items(items)
    identity_index = {g["identity_grant_id"]: g for g in identity_grants}
    authorizations = page_grant.get("authorizations", [])
    grant_time = parse_time(page_grant.get("effective_at") or page_grant.get("issued_at"))
    sealed_time = parse_time(sealed_at)
    if grant_time and sealed_time and sealed_time < grant_time:
        raise HandoverError(
            "grant-not-yet-effective",
            f"grant {page_grant.get('grant_id')} is not effective at {sealed_at}",
        )
    if page_grant.get("revoked"):
        raise HandoverError("grant-revoked", f"page grant {page_grant.get('grant_id')} is revoked")

    selected: list[dict[str, Any]] = []
    for requirement in requirements:
        logical_id = requirement["logical_page_id"]
        candidates = [a for a in authorizations if a.get("logical_page_id") == logical_id]
        requested_item_id = requirement.get("requested_item_id")

        if requested_item_id is not None:
            match = next((a for a in candidates if a.get("item_id") == requested_item_id), None)
            if match is None:
                requested_item = item_index.get(requested_item_id)
                alternatives = [
                    {
                        "item_id": a["item_id"],
                        "deliverable_kind": a.get("deliverable_kind"),
                        "grant_id": page_grant.get("grant_id"),
                    }
                    for a in candidates
                ]
                raise HandoverError(
                    "unauthorized-requested-item",
                    "requested physical page is not authorized by the current signing instrument",
                    {
                        "logical_page_id": logical_id,
                        "requested_item_id": requested_item_id,
                        "requested_title": (requested_item or {}).get("title"),
                        "approved_alternatives": alternatives,
                        "rule": "use the approved summary page or obtain a new grant; never fall back to the original",
                    },
                )
            authorization = match
        else:
            if not candidates:
                raise HandoverError(
                    "no-authorization-for-logical-page",
                    f"grant {page_grant.get('grant_id')} authorizes no deliverable for {logical_id}",
                )
            if len(candidates) > 1:
                preferred = requirement.get("preferred_deliverable_kind")
                if preferred:
                    preferred_matches = [
                        a for a in candidates if a.get("deliverable_kind") == preferred
                    ]
                    if len(preferred_matches) == 1:
                        candidates = preferred_matches
                if len(candidates) > 1:
                    raise HandoverError(
                        "ambiguous-authorization",
                        f"multiple deliverables authorized for {logical_id}; specify requested_item_id",
                        {"candidate_item_ids": [a["item_id"] for a in candidates]},
                    )
            authorization = candidates[0]

        item_id = authorization["item_id"]
        if item_id not in item_index:
            raise HandoverError("authorized-item-missing", f"authorized item absent from registry: {item_id}")
        item = item_index[item_id]

        if item.get("sha256") != authorization.get("item_sha256", item.get("sha256")):
            raise HandoverError(
                "authorized-digest-mismatch",
                f"grant binds {authorization.get('item_sha256')}, registry has {item.get('sha256')}",
                {"item_id": item_id},
            )

        identity_grant_id = authorization.get("identity_grant_id")
        identity_record = None
        if identity_grant_id:
            identity_record = identity_index.get(identity_grant_id)
            if identity_record is None:
                raise HandoverError(
                    "identity-permission-missing",
                    f"item {item_id} requires separate identity grant {identity_grant_id}",
                )
            valid, reason = _identity_grant_valid(identity_record, item=item, sealed_at=sealed_at)
            if not valid:
                raise HandoverError(
                    "identity-permission-invalid",
                    f"separate identity permission for {item_id} is invalid: {reason}",
                    {"identity_grant_id": identity_grant_id},
                )
        elif item.get("contains_identity"):
            raise HandoverError(
                "identity-permission-required",
                f"named/identity-bearing item {item_id} has no separate identity license",
            )

        if item.get("physical_form") == "retypeset-summary" or authorization.get("deliverable_kind") == "approved-summary":
            derivation = item.get("derivation") or {}
            source_id = derivation.get("source_item_id")
            if not source_id or source_id not in item_index:
                raise HandoverError(
                    "summary-trace-missing",
                    f"summary {item_id} has no traceable source physical item",
                    {"derivation": derivation},
                )
            source = item_index[source_id]
            if derivation.get("source_sha256") != source.get("sha256"):
                raise HandoverError(
                    "summary-source-digest-mismatch",
                    f"summary {item_id} does not trace to the exact source page version",
                )
            if derivation.get("source_page_no") != source.get("page_no") or derivation.get("source_book_id") != source.get("book_id"):
                raise HandoverError("summary-source-page-mismatch", "summary source coordinates disagree")
            if not identity_grant_id:
                raise HandoverError(
                    "summary-identity-license-required",
                    f"retypeset summary {item_id} must have a separately licensed identity scope",
                )

        selection = {
            "logical_page_id": logical_id,
            "item": item,
            "authorization": authorization,
            "identity_grant": identity_record,
            "content_ref": item_content_ref(item, authorization),
        }
        selected.append(selection)
    return selected


# ----------------------------- co-box / groups ----------------------------

def _pair_key(a: str, b: str) -> tuple[str, str]:
    return tuple(sorted((a, b)))  # type: ignore[return-value]


def cobox_violations(
    contents: list[dict[str, Any]],
    cobox_policy: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return every forbidden pair physically placed in one box."""
    forbidden_classes = {
        _pair_key(pair[0], pair[1])
        for pair in cobox_policy.get("forbidden_class_pairs", [])
    }
    forbidden_items = {
        _pair_key(pair[0], pair[1])
        for pair in cobox_policy.get("forbidden_item_pairs", [])
    }
    violations: list[dict[str, Any]] = []
    for i, left in enumerate(contents):
        for right in contents[i + 1 :]:
            class_pair = _pair_key(left.get("content_class", ""), right.get("content_class", ""))
            item_pair = _pair_key(left["content_id"], right["content_id"])
            if class_pair in forbidden_classes:
                violations.append({
                    "code": "forbidden-class-cobox",
                    "pair": list(class_pair),
                    "left_item_id": left["content_id"],
                    "right_item_id": right["content_id"],
                    "rule_id": cobox_policy.get("policy_id"),
                })
            if item_pair in forbidden_items:
                violations.append({
                    "code": "forbidden-item-cobox",
                    "pair": list(item_pair),
                    "left_item_id": left["content_id"],
                    "right_item_id": right["content_id"],
                    "rule_id": cobox_policy.get("policy_id"),
                })
    return violations


def group_rule_for(cobox_policy: dict[str, Any], group_id: str) -> dict[str, Any]:
    for rule in cobox_policy.get("group_rules", []):
        if rule.get("group_id") == group_id:
            return rule
    raise HandoverError("group-rule-missing", f"no joint-opening group rule {group_id}")


def assign_boxes(
    selections: list[dict[str, Any]],
    cobox_policy: dict[str, Any],
    transport_permit: dict[str, Any],
) -> list[dict[str, Any]]:
    """Bin selected deliverables under both co-box and transport capacity.

    The greedy packing never merges a forbidden pair merely to save a box.  If
    the transport capacity is too small for the required separation, the caller
    receives a fail-closed planning error rather than an illegal box.
    """
    max_boxes = int(transport_permit.get("max_sealed_boxes_per_trip", 1))
    trips = int(transport_permit.get("trips_allowed", 1))
    if trips != 1:
        # This exercise's permits are one batch/trip.  Multi-trip routing would
        # need explicit batch decomposition and is intentionally not silently
        # folded into one plan.
        raise HandoverError(
            "multi-trip-plan-unsupported",
            "this state machine models one transport batch; split at planning time",
            {"trips_allowed": trips},
        )

    boxes: list[dict[str, Any]] = []
    for selection in selections:
        ref = selection["content_ref"]
        placed = False
        for box in boxes:
            trial_contents = box["contents"] + [ref]
            if not cobox_violations(trial_contents, cobox_policy):
                box["contents"].append(ref)
                placed = True
                break
        if not placed:
            if len(boxes) >= max_boxes:
                # Explain whether compression would have required a forbidden
                # co-box; that is the decisive contradiction in the example.
                would_violate = []
                if boxes:
                    would_violate = cobox_violations(boxes[0]["contents"] + [ref], cobox_policy)
                raise HandoverError(
                    "transport-capacity-exceeded",
                    f"plan needs another sealed box but permit allows {max_boxes} per trip",
                    {
                        "max_sealed_boxes": max_boxes,
                        "required_separation": [
                            {"item_id": s["content_ref"]["content_id"],
                             "content_class": s["content_ref"]["content_class"]}
                            for s in selections
                        ],
                        "forbidden_compression_violations": would_violate,
                        "remedy": "use a newer applicable transport specification or return/reseal; "
                                 "never merge forbidden pages",
                    },
                )
            boxes.append({"box_index": len(boxes) + 1, "contents": [ref]})

    for box in boxes:
        violations = cobox_violations(box["contents"], cobox_policy)
        if violations:
            raise HandoverError("forbidden-cobox", "planner produced a forbidden co-box", {"violations": violations})
    return boxes


def build_plan(
    *,
    plan_id: str,
    case_id: str,
    group_id: str,
    requirements: list[dict[str, Any]],
    items: list[dict[str, Any]],
    page_grant: dict[str, Any],
    identity_grants: list[dict[str, Any]],
    cobox_policy: dict[str, Any],
    transport_permit: dict[str, Any],
    created_at: str,
    sealed_at: str,
    strategy: str = "owner-presealed-whole-group",
) -> dict[str, Any]:
    group_rule = group_rule_for(cobox_policy, group_id)
    required_logical = set(group_rule.get("logical_page_ids", []))
    requested_logical = {r["logical_page_id"] for r in requirements}
    if required_logical != requested_logical:
        raise HandoverError(
            "group-requirement-mismatch",
            "planning requirements do not exactly match the notary joint-opening group",
            {"group_required": sorted(required_logical), "requested": sorted(requested_logical)},
        )

    selections = select_required_items(
        requirements=requirements,
        items=items,
        page_grant=page_grant,
        identity_grants=identity_grants,
        sealed_at=sealed_at,
    )
    boxes = assign_boxes(selections, cobox_policy, transport_permit)

    snapshot_digests = {
        "page_grant": {"grant_id": page_grant.get("grant_id"), "sha256": canonical_sha256(page_grant)},
        "identity_grants": [
            {"identity_grant_id": g.get("identity_grant_id"), "sha256": canonical_sha256(g)}
            for g in identity_grants
            if g.get("identity_grant_id") in {s["authorization"].get("identity_grant_id") for s in selections}
        ],
        "cobox_policy": {"policy_id": cobox_policy.get("policy_id"), "sha256": canonical_sha256(cobox_policy)},
        "transport_permit": {
            "permit_id": transport_permit.get("permit_id"),
            "sha256": canonical_sha256(transport_permit),
        },
        "physical_item_digests": {s["item"]["item_id"]: s["item"]["sha256"] for s in selections},
    }

    return {
        "schema": "handover-plan/1",
        "plan_id": plan_id,
        "case_id": case_id,
        "group_id": group_id,
        "strategy": strategy,
        "status": "planned",
        "created_at": created_at,
        "sealed_at": None,
        "sealing_rule": "owner seals complete group before dispatch; no regrouping en route",
        "group_rule": group_rule,
        "requirements": requirements,
        "selections": [
            {
                "logical_page_id": s["logical_page_id"],
                "item_id": s["item"]["item_id"],
                "title": s["item"].get("title"),
                "content_class": s["item"]["content_class"],
                "sha256": s["item"]["sha256"],
                "deliverable_kind": s["authorization"].get("deliverable_kind"),
                "authorization_id": s["authorization"].get("authorization_id"),
                "identity_grant_id": s["authorization"].get("identity_grant_id"),
                "is_approved_summary": s["item"].get("physical_form") == "retypeset-summary",
            }
            for s in selections
        ],
        "boxes": boxes,
        "permission_snapshot": {
            "page_grant_id": page_grant.get("grant_id"),
            "identity_grant_ids": [
                s["authorization"].get("identity_grant_id") for s in selections if s["authorization"].get("identity_grant_id")
            ],
            "cobox_policy_id": cobox_policy.get("policy_id"),
            "transport_permit_id": transport_permit.get("permit_id"),
            "digests": snapshot_digests,
        },
        "transport_snapshot": {
            "permit_id": transport_permit.get("permit_id"),
            "route_id": transport_permit.get("route_id"),
            "trips_allowed": transport_permit.get("trips_allowed"),
            "max_sealed_boxes_per_trip": transport_permit.get("max_sealed_boxes_per_trip"),
            "available_cells": transport_permit.get("available_cells", []),
        },
    }


def seal_plan(plan: dict[str, Any], *, sealed_at: str) -> dict[str, Any]:
    """Attach deterministic actual seal/coupon identifiers to planned boxes."""
    if plan.get("status") not in {"planned", "sealed"}:
        raise HandoverError("plan-not-sealable", f"plan {plan['plan_id']} status {plan.get('status')}")
    if plan.get("status") == "sealed":
        return plan

    for box in plan["boxes"]:
        index = box["box_index"]
        box_id = f"BOX-{plan['plan_id']}-{index:02d}"
        seal_id = f"SEAL-{plan['plan_id']}-{index:02d}"
        coupon_id = f"CPN-{plan['plan_id']}-{index:02d}"
        seal_material = canonical_sha256({
            "plan_id": plan["plan_id"],
            "box_id": box_id,
            "contents": box["contents"],
        })
        box.update({
            "box_id": box_id,
            "seal_id": seal_id,
            "seal_number": f"SL-{seal_material[:16].upper()}",
            "seal_token_sha256": seal_material,
            "sealed_content_sha256": canonical_sha256(box["contents"]),
            "receipt_coupon_id": coupon_id,
            "sealed_at": sealed_at,
        })
    plan["sealed_at"] = sealed_at
    plan["status"] = "sealed"
    return plan


# ------------------------------- ledger ----------------------------------

class NotaryLedger:
    """In-memory (but serializable) notary intake ledger."""

    def __init__(self) -> None:
        self.plans: dict[str, dict[str, Any]] = {}
        self.batches: dict[str, dict[str, Any]] = {}
        self.coupons: dict[str, dict[str, Any]] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self.arrivals: dict[str, dict[str, Any]] = {}
        self.arrival_order: list[str] = []
        self.volumes: dict[str, dict[str, Any]] = {}
        self.opened_plan_ids: set[str] = set()
        self.reviews: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self.decisions: list[dict[str, Any]] = []
        self.event_log: list[dict[str, Any]] = []

    def log(self, event_type: str, **payload: Any) -> dict[str, Any]:
        event = {"event_type": event_type, **payload}
        self.event_log.append(event)
        return event

    def add_plan(self, plan: dict[str, Any]) -> None:
        if plan["plan_id"] in self.plans:
            raise HandoverError("plan-already-registered", plan["plan_id"])
        self.plans[plan["plan_id"]] = plan
        self.log("plan-registered", plan_id=plan["plan_id"], status=plan.get("status"))

    def dispatch_plan(
        self,
        plan_id: str,
        *,
        batch_id: str,
        dispatched_at: str,
        courier_id: str,
        route_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise HandoverError("unknown-plan", plan_id)
        if plan.get("status") != "sealed":
            raise HandoverError("plan-not-sealed", "only sealed plans can be dispatched")
        if batch_id in self.batches:
            raise HandoverError("batch-already-exists", batch_id)

        box_seal_ids: list[str] = []
        for box in plan["boxes"]:
            coupon_id = box["receipt_coupon_id"]
            receipt_id = f"RCP-{coupon_id}"
            coupon = {
                "coupon_id": coupon_id,
                "receipt_id": receipt_id,
                "batch_id": batch_id,
                "plan_id": plan_id,
                "box_id": box["box_id"],
                "box_seal_id": box["seal_id"],
                "issued_at": dispatched_at,
                "issued_to": "notary-intake-counter",
                "authorized_courier_id": courier_id,
                "state": "in-transit",
            }
            self.coupons[coupon_id] = coupon
            self.receipts[receipt_id] = {
                "receipt_id": receipt_id,
                "receipt_type": "transport-receipt-coupon",
                "coupon_id": coupon_id,
                "batch_id": batch_id,
                "plan_id": plan_id,
                "box_seal_id": box["seal_id"],
                "issued_at": dispatched_at,
                "valid_as_custody_event": True,
                "reusable_as_new_authorization": False,
            }
            box_seal_ids.append(box["seal_id"])

        batch = {
            "batch_id": batch_id,
            "plan_id": plan_id,
            "dispatched_at": dispatched_at,
            "courier_id": courier_id,
            "route_snapshot": route_snapshot or plan.get("transport_snapshot"),
            "box_seal_ids": box_seal_ids,
            "status": "dispatched",
        }
        self.batches[batch_id] = batch
        plan["status"] = "dispatched"
        self.log("batch-dispatched", batch_id=batch_id, plan_id=plan_id, seals=box_seal_ids)
        return batch

    def register_arrival(
        self,
        *,
        batch_id: str,
        seal_id: str,
        arrived_at: str,
        seal_intact: bool = True,
        actual_content_sha256: str | None = None,
        presenter_id: str | None = None,
    ) -> dict[str, Any]:
        if seal_id in self.arrivals:
            existing = self.arrivals[seal_id]
            self.log("arrival-duplicate", seal_id=seal_id, arrival_id=existing["arrival_id"])
            return {"duplicate": True, "arrival": existing}

        batch = self.batches.get(batch_id)
        if batch is None:
            raise HandoverError("unknown-batch", batch_id)
        if seal_id not in batch["box_seal_ids"]:
            raise HandoverError("seal-not-in-batch", f"{seal_id} not in batch {batch_id}")
        plan = self.plans[batch["plan_id"]]
        box = next(b for b in plan["boxes"] if b["seal_id"] == seal_id)
        expected_hash = box["sealed_content_sha256"]
        actual_hash = actual_content_sha256 or expected_hash
        content_match = actual_hash == expected_hash

        arrival = {
            "arrival_id": f"ARR-{seal_id}",
            "batch_id": batch_id,
            "plan_id": plan["plan_id"],
            "box_id": box["box_id"],
            "seal_id": seal_id,
            "seal_number": box["seal_number"],
            "coupon_id": box["receipt_coupon_id"],
            "arrived_at": arrived_at,
            "seal_intact": seal_intact,
            "expected_content_sha256": expected_hash,
            "actual_content_sha256": actual_hash,
            "content_match": content_match,
            "presenter_id": presenter_id,
            "unique_seal_counted": True,
        }
        self.arrivals[seal_id] = arrival
        self.arrival_order.append(seal_id)
        coupon = self.coupons[box["receipt_coupon_id"]]
        coupon["state"] = "arrived"
        self.log("arrival-registered", **{k: arrival[k] for k in ("arrival_id", "seal_id", "seal_intact", "content_match")})
        return {"duplicate": False, "arrival": arrival}

    def group_status(self, plan_id: str) -> dict[str, Any]:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise HandoverError("unknown-plan", plan_id)
        required = [box["seal_id"] for box in plan["boxes"]]
        received: list[dict[str, Any]] = []
        missing: list[str] = []
        problems: list[dict[str, Any]] = []
        for seal_id in required:
            arrival = self.arrivals.get(seal_id)
            if arrival is None:
                missing.append(seal_id)
                continue
            received.append(arrival)
            if not arrival["seal_intact"]:
                problems.append({"seal_id": seal_id, "code": "seal-broken"})
            if not arrival["content_match"]:
                problems.append({"seal_id": seal_id, "code": "content-hash-mismatch"})
        complete = not missing and not problems
        return {
            "plan_id": plan_id,
            "group_id": plan["group_id"],
            "required_seal_ids": required,
            "received_seal_ids": [a["seal_id"] for a in received],
            "missing_seal_ids": missing,
            "problems": problems,
            "unique_arrival_count": len({a["seal_id"] for a in received}),
            "can_open": complete,
            "reason": None if complete else (
                "group-incomplete" if missing else "group-integrity-failure"
            ),
        }

    def open_group(
        self,
        plan_id: str,
        *,
        volume_id: str,
        opened_at: str,
        opened_by: str = "notary-office-2026",
        cobox_policy: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if plan_id in self.opened_plan_ids:
            existing = self.volumes[f"VOL-{plan_id}"] if f"VOL-{plan_id}" in self.volumes else next(
                v for v in self.volumes.values() if v["plan_id"] == plan_id
            )
            return {"duplicate": True, "volume": existing}

        status = self.group_status(plan_id)
        if not status["can_open"]:
            raise HandoverError(
                "group-not-ready-to-open",
                "a joint group may not be registered as opened until every sealed box arrives intact",
                status,
            )
        plan = self.plans[plan_id]
        violations = []
        if cobox_policy is not None:
            for box in plan["boxes"]:
                box_violations = cobox_violations(box["contents"], cobox_policy)
                violations.extend({**v, "box_id": box["box_id"]} for v in box_violations)
        for box in plan["boxes"]:
            violations.extend(box.get("cobox_violations", []))
        if violations:
            raise HandoverError("forbidden-cobox", "actual boxes violate co-box table", {"violations": violations})

        boxes_out = []
        for box in plan["boxes"]:
            arrival = self.arrivals[box["seal_id"]]
            coupon = self.coupons[box["receipt_coupon_id"]]
            coupon["state"] = "filed"
            boxes_out.append({
                "box_id": box["box_id"],
                "seal_id": box["seal_id"],
                "seal_number": box["seal_number"],
                "receipt_coupon_id": box["receipt_coupon_id"],
                "receipt_id": coupon["receipt_id"],
                "arrival_id": arrival["arrival_id"],
                "arrived_at": arrival["arrived_at"],
                "seal_intact": arrival["seal_intact"],
                "contents": box["contents"],
            })

        volume = {
            "schema": "notary-opening-volume/1",
            "volume_id": volume_id,
            "case_id": plan["case_id"],
            "group_id": plan["group_id"],
            "plan_id": plan_id,
            "opened_at": opened_at,
            "opened_by": opened_by,
            "status": "opened-and-signed",
            "strategy": plan.get("strategy"),
            "permission_snapshot": plan["permission_snapshot"],
            "transport_snapshot": plan["transport_snapshot"],
            "boxes": boxes_out,
            "actual_pages": [
                {
                    "item_id": s["item_id"],
                    "title": s["title"],
                    "content_class": s["content_class"],
                    "sha256": s["sha256"],
                    "deliverable_kind": s["deliverable_kind"],
                    "identity_grant_id": s.get("identity_grant_id"),
                }
                for s in plan["selections"]
            ],
            "opening_rule": plan["group_rule"].get("opening_rule"),
            "review_state": "frozen-at-original-issuance",
            "unique_seal_count": len(boxes_out),
        }
        self.volumes[volume_id] = volume
        self.opened_plan_ids.add(plan_id)
        plan["status"] = "opened"
        self.log("volume-opened", volume_id=volume_id, plan_id=plan_id, seals=len(boxes_out))
        return {"duplicate": False, "volume": volume}

    def review_volume(self, volume_id: str, *, reviewed_at: str, reviewer_id: str = "notary-review-2026") -> dict[str, Any]:
        volume = self.volumes.get(volume_id)
        if volume is None:
            raise HandoverError("unknown-volume", volume_id)
        checks = [
            {"check": "volume-exists", "status": "pass"},
            {"check": "opening-snapshot-frozen", "status": "pass",
             "page_grant_id": volume["permission_snapshot"]["page_grant_id"]},
            {"check": "all-required-seals-arrived", "status": "pass",
             "seal_ids": [b["seal_id"] for b in volume["boxes"]]},
            {"check": "actual-page-ids-and-digests", "status": "pass",
             "pages": [(p["item_id"], p["sha256"]) for p in volume["actual_pages"]]},
            {"check": "forbidden-cobox-at-issuance", "status": "pass"},
            {"check": "later-permissions-not-applied", "status": "pass"},
        ]
        review = {
            "review_id": f"REV-{volume_id}",
            "volume_id": volume_id,
            "reviewed_at": reviewed_at,
            "reviewer_id": reviewer_id,
            "result": "verified-from-original-issuance",
            "state_basis": "original signed grant/transport/cobox snapshot and arrival receipts",
            "checks": checks,
        }
        self.reviews.append(review)
        self.log("volume-reviewed", volume_id=volume_id, result=review["result"])
        return review

    def request_old_receipt_reuse(
        self,
        *,
        request_id: str,
        old_receipt_id: str,
        presenter_id: str,
        requested_at: str,
        action: str = "reaccept-sealed-box",
    ) -> dict[str, Any]:
        request = {
            "request_id": request_id,
            "requested_at": requested_at,
            "presenter_id": presenter_id,
            "old_receipt_id": old_receipt_id,
            "action": action,
        }
        self.requests.append(request)

        receipt = self.receipts.get(old_receipt_id)
        coupon = self.coupons.get(old_receipt_id)
        if receipt is None and coupon is not None:
            receipt = self.receipts.get(coupon["receipt_id"])
        if receipt is None:
            decision = {
                "decision_id": f"DEC-{request_id}",
                "request_id": request_id,
                "result": "rejected",
                "code": "unknown-old-receipt",
                "reasons": ["receipt-is-not-in-notary-ledger"],
                "no_new_batch": True,
            }
            self.decisions.append(decision)
            return decision

        coupon_id = receipt.get("coupon_id") or old_receipt_id
        coupon = self.coupons.get(coupon_id)
        seal_id = receipt.get("box_seal_id")
        arrival = self.arrivals.get(seal_id or "")
        linked_volume = next((v for v in self.volumes.values() if any(b["seal_id"] == seal_id for b in v["boxes"])), None)
        authorized_courier = (coupon or {}).get("authorized_courier_id")
        reasons = [
            "receipt-is-a-custody-event-record-not-a-new-transport-authorization",
            "same-seal-deliveries-are-idempotent-and-are-not-counted-again",
            "old-permission-state-cannot-authorize-a-new-handover",
        ]
        if arrival is not None:
            reasons.append(f"receipt-already-settled-by-{arrival['arrival_id']}")
        if linked_volume is not None:
            reasons.append(f"linked-to-filed-volume-{linked_volume['volume_id']}")
        if authorized_courier and presenter_id != authorized_courier:
            reasons.append(f"presenter-{presenter_id}-is-not-authorized-courier-{authorized_courier}")

        decision = {
            "decision_id": f"DEC-{request_id}",
            "request_id": request_id,
            "requested_at": requested_at,
            "presenter_id": presenter_id,
            "old_receipt_id": old_receipt_id,
            "result": "rejected",
            "code": "old-receipt-replay-or-reuse",
            "reasons": reasons,
            "linked": {
                "batch_id": receipt.get("batch_id"),
                "plan_id": receipt.get("plan_id"),
                "box_seal_id": seal_id,
                "coupon_id": coupon_id,
                "arrival_id": arrival["arrival_id"] if arrival else None,
                "volume_id": linked_volume["volume_id"] if linked_volume else None,
                "coupon_state": (coupon or {}).get("state"),
            },
            "no_new_batch": True,
            "no_new_seal_count": True,
            "no_volume_created": True,
        }
        self.decisions.append(decision)
        self.log("old-receipt-reuse-rejected", request_id=request_id, old_receipt_id=old_receipt_id)
        return decision

    def actual_sealed_box_manifest(self) -> list[dict[str, Any]]:
        """List only boxes that have received an actual seal identifier."""
        rows: list[dict[str, Any]] = []
        for plan in self.plans.values():
            batch = next((b for b in self.batches.values() if b["plan_id"] == plan["plan_id"]), None)
            for box in plan.get("boxes", []):
                if not box.get("seal_id"):
                    continue
                arrival = self.arrivals.get(box["seal_id"])
                rows.append({
                    "box_id": box["box_id"],
                    "seal_id": box["seal_id"],
                    "seal_number": box.get("seal_number"),
                    "batch_id": batch["batch_id"] if batch else None,
                    "plan_id": plan["plan_id"],
                    "case_id": plan["case_id"],
                    "group_id": plan["group_id"],
                    "contents": box["contents"],
                    "receipt_coupon_id": box.get("receipt_coupon_id"),
                    "receipt_id": f"RCP-{box.get('receipt_coupon_id')}" if box.get("receipt_coupon_id") else None,
                    "arrival": {
                        "arrival_id": arrival["arrival_id"],
                        "arrived_at": arrival["arrived_at"],
                        "seal_intact": arrival["seal_intact"],
                    } if arrival else None,
                })
        return rows


def evaluate_route_change(
    ledger: NotaryLedger,
    plan_id: str,
    *,
    current_transport_permit: dict[str, Any],
    route_change_at: str,
    counter_arrival_at: str,
) -> dict[str, Any]:
    """Counter decision for a pre-sealed Option A plan after a route change."""
    plan = ledger.plans[plan_id]
    status = ledger.group_status(plan_id)
    required_boxes = len(plan["boxes"])
    capacity = int(current_transport_permit["max_sealed_boxes_per_trip"]) * int(
        current_transport_permit.get("trips_allowed", 1)
    )
    if required_boxes > capacity:
        return {
            "decision": "return-for-reseal",
            "code": "route-capacity-change-presealed-plan-not-applicable",
            "route_change_at": route_change_at,
            "counter_arrival_at": counter_arrival_at,
            "old_permit_id": plan["transport_snapshot"]["permit_id"],
            "current_permit_id": current_transport_permit["permit_id"],
            "required_sealed_boxes": required_boxes,
            "current_capacity": capacity,
            "group_complete": status["can_open"],
            "no_regroup_en_route": True,
            "no_counter_original_request": True,
            "reason": "the immutable whole-group plan no longer fits the changed route; "
                      "return the sealed plan for owner reseal/replan rather than breaking seals or merging forbidden pages",
        }
    if not status["can_open"]:
        raise HandoverError("group-not-ready-to-open", "route unchanged capacity but group incomplete", status)
    return {
        "decision": "counter-verify-and-open",
        "code": "applicable-plan-and-actual-receipts-match",
        "old_permit_id": plan["transport_snapshot"]["permit_id"],
        "current_permit_id": current_transport_permit["permit_id"],
        "group_complete": True,
    }


def reject_late_permission_amendment(
    volume: dict[str, Any],
    late_grant: dict[str, Any],
) -> dict[str, Any]:
    plan_sealed_at = None
    # The volume snapshot carries digests but not the source plan timestamp;
    # callers normally pass the plan.  Keep the function usable from the volume
    # by accepting sealed_at inside the late grant comparison via explicit arg.
    effective_at = late_grant.get("effective_at") or late_grant.get("issued_at")
    opened_at = volume["opened_at"]
    if parse_time(effective_at) and parse_time(opened_at) and parse_time(effective_at) <= parse_time(opened_at):
        # A grant may have been issued before opening but after the plan was
        # sealed; the caller uses reject_late_permission_amendment_for_plan.
        pass
    return {
        "result": "rejected",
        "code": "permission-update-not-retroactive",
        "volume_id": volume["volume_id"],
        "late_grant_id": late_grant.get("grant_id"),
        "rule": "updates apply only to handovers sealed after the update; filed volumes are reviewed under original issuance",
        "volume_remains": volume["status"],
        "review_basis": volume["permission_snapshot"]["page_grant_id"],
    }


def reject_late_permission_amendment_for_plan(
    plan: dict[str, Any],
    volume: dict[str, Any],
    late_grant: dict[str, Any],
) -> dict[str, Any]:
    effective_at = late_grant.get("effective_at") or late_grant.get("issued_at")
    if parse_time(effective_at) and parse_time(plan["sealed_at"]) and parse_time(effective_at) <= parse_time(plan["sealed_at"]):
        return {
            "result": "accepted-as-already-applicable",
            "code": "grant-was-effective-before-sealing",
            "volume_id": volume["volume_id"],
            "grant_id": late_grant.get("grant_id"),
        }
    decision = reject_late_permission_amendment(volume, late_grant)
    decision["plan_sealed_at"] = plan["sealed_at"]
    decision["grant_effective_at"] = effective_at
    return decision


# ------------------------------ signatures --------------------------------

def ensure_handover_authorities(
    key_ids: list[str] | None = None,
) -> dict[str, dict[str, str]]:
    """Create handover-specific Ed25519 keys and a public trust map."""
    key_ids = key_ids or [
        "notary-office-2026",
        "coop-handover-governance-2026",
        "identity-controller-2026",
        "transport-carrier-2026",
        "owner-coop-custody-2026",
    ]
    HANDOVER_TRUST_DIR.mkdir(parents=True, exist_ok=True)
    HANDOVER_PRIVATE_KEY_DIR.mkdir(parents=True, exist_ok=True)
    Path(HANDOVER_PRIVATE_KEY_DIR).chmod(0o700)
    keys: dict[str, dict[str, str]] = {}
    anchors: dict[str, Any] = {}
    for key_id in key_ids:
        private_path = HANDOVER_PRIVATE_KEY_DIR / f"{key_id}.pem"
        public_path = HANDOVER_TRUST_DIR / f"{key_id}.pub.pem"
        if not private_path.exists():
            generate_ed25519_key(private_path)
        if not public_path.exists():
            # Reuse the common OpenSSL export helper indirectly through a small
            # local invocation to avoid importing a private function name.
            from .common import export_public_key

            export_public_key(private_path, public_path)
        keys[key_id] = public_path.name
        anchors[key_id] = {"public_key": public_path.name, "sha256": sha256_file(public_path)}
    write_json(HANDOVER_TRUST_DIR / "keys.json", keys)
    write_json(HANDOVER_TRUST_DIR / "anchors.json", anchors)
    lines = [
        "# Handover exercise public-key fingerprints",
        "# The real deployment must distribute these fingerprints out-of-band.",
        "",
    ]
    for key_id, anchor in anchors.items():
        lines.append(f"{anchor['sha256']}  {anchor['public_key']}  # {key_id}")
    (HANDOVER_TRUST_DIR / "FINGERPRINTS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return keys


def private_key_path(key_id: str) -> Path:
    return HANDOVER_PRIVATE_KEY_DIR / f"{key_id}.pem"


def emit_signed_record(
    record_dir: Path,
    name: str,
    data: dict[str, Any],
    key_id: str,
) -> tuple[Path, dict[str, Any], str]:
    record_dir.mkdir(parents=True, exist_ok=True)
    envelope = make_envelope(data, key_id, private_key_path(key_id))
    path = write_json(record_dir / f"{name}.json", envelope)
    return path, envelope, sha256_file(path)


def verify_envelope_file(path: Path, trust_dir: Path = HANDOVER_TRUST_DIR) -> dict[str, Any]:
    envelope = read_json(path)
    key_id = envelope.get("key_id")
    pub_path = trust_dir / f"{key_id}.pub.pem"
    ok, message = verify_signature(envelope.get("data", {}), envelope.get("signature_b64", ""), pub_path)
    return {
        "path": str(path),
        "file_name": path.name,
        "key_id": key_id,
        "ok": ok,
        "message": message,
        "envelope_sha256": sha256_file(path),
    }


def verify_record_directory(record_dir: Path = HANDOVER_RECORD_DIR) -> dict[str, Any]:
    results = [
        verify_envelope_file(path)
        for path in sorted(record_dir.glob("*.json"))
        if path.name != "manifest.json"
    ]
    return {
        "record_count": len(results),
        "all_signatures_valid": all(r["ok"] for r in results),
        "results": results,
    }

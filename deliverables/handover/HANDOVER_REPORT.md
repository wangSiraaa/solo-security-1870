# 开箱函增补页：公证交接与运输批次核验报告

生成时间（模拟时钟固定场景时间另见记录）：2026-12-02T00:09:51Z

## 选择的完成方案

采用题目允许的**方案 A：档主按公证处当时公布的箱规，预先密封若干不可改组的整组方案**。
到柜只核验适用方案、实际封条、实收页码和收件凭联；途中不拆封、不重组。
方案 B（独立具名封包、到柜组箱）的约束同样被状态机的禁共箱/合件规则覆盖，但本交付不把它作为主流程。

## 结论

- 检查项：28；失败：0；全部通过：`True`
- 签名记录：29 份，全部可用 `trust/` 公钥验签。
- 旧验件入口：
  - `legacy-qixia-self-contained`：`PASS`（报告 `deliverables/handover/legacy-qixia-self-contained-report.json`）
  - `legacy-dengying-original-binding`：`PASS`（报告 `deliverables/handover/legacy-dengying-original-binding-report.json`）
  - `legacy-handover-old-entry`：`PASS`（报告 `deliverables/handover/legacy-handover-old-entry-report.json`）

## 规定例子的执行结果

1. **甲页名册 + 乙页付款原单，两格双箱**：初始签件精确授权 `ITEM-JIA-ROSTER-001` 与 `ITEM-YI-PAY-ORIG-V1`；
   禁共箱表要求 `roster` 不得与 `payment-original` 同箱，规划为 `BOX-PLAN-DUAL-001-01` 与 `BOX-PLAN-DUAL-001-02`。
   甲箱先到而乙箱未到时，`group-not-ready-to-open`，不登记开卷；同封条重复扫描只计一次。两箱齐后开具 `VOL-DUAL-001`。
2. **签件仅准付款摘要**：继续请求原单得到 `unauthorized-requested-item`；系统改选
   `ITEM-YI-PAY-SUMMARY-001`。该摘要记录来源 `ITEM-YI-PAY-ORIG-V1`、来源页 13 和源文件 SHA-256，
   并由 `IDP-PAYEE-SUMMARY-2026-001` 另行许可身份范围；最终开具 `VOL-SUMMARY-001`。
3. **运输许可改为全程一趟、一趟一个封箱**：保持原页许可不变，新规划在容量 1 下必须把名册与付款类放入同一箱，
   触发 `transport-capacity-exceeded` 且附带 `forbidden-class-cobox`；旧双箱方案不能在新许可下签署。
4. **先发后换箱**：`PLAN-CHANGE-DUAL-001` 已按旧两箱规格封发，途中线路改为一箱；到柜评估为
   `return-for-reseal`，不途中改组、不开卷、不把旧方案当作新许可下的方案。
5. **到柜前档主断联**：双箱方案和全部授权快照在封箱时固化，到柜核验不要求联系档主；`VOL-DUAL-001` 正常开卷。
6. **晚到增补许可**：`PG-LATE-ADDENDUM-20261201-1500` 只用于 15:30 后新封的 `PLAN-FUTURE-LATE-003`；
   对 11:00 已开的 `VOL-DUAL-001` 的修改请求被 `permission-update-not-retroactive` 拒绝，复核仍用原签发状态。
7. **借旧收条重新接箱**：`RCP-CPN-PLAN-DUAL-001-01` 已关联到达事件和 `VOL-DUAL-001`；
   `REQ-OLD-RECEIPT-20261201-001` 被判定 `old-receipt-replay-or-reuse`，不新建批次、不增加封条计数、不生成新卷。

## 检查明细

| 检查 ID | 结果 | 说明 |
|---|---|---|
| `legacy-qixia-self-contained` | pass | old verify_independent entry still validates signed synthetic agreement and effective witness chain |
| `legacy-dengying-original-binding` | pass | old verify_independent entry still validates signed synthetic agreement and effective witness chain |
| `s1-dual-box-partition` | pass | A roster and B payment original are assigned to two actual sealed boxes |
| `s1-no-forbidden-cobox` | pass | each planned box passes the independent forbidden-co-box table |
| `s1-owner-disconnect-irrelevant` | pass | Option A can be checked at counter from the sealed plan/receipts while owner is unreachable |
| `s1-half-group-not-open` | pass | only one of two group boxes received: opening registration is blocked |
| `s1-open-half-rejected` | pass | expected fail-closed code group-not-ready-to-open; got group-not-ready-to-open: a joint group may not be registered as opened until every sealed box arrives intact |
| `s1-no-volume-on-half` | pass | no opening volume was registered for half group |
| `s1-duplicate-seal-idempotent` | pass | repeated delivery of same seal does not add a second arrival count |
| `s1-duplicate-b-idempotent` | pass | second scan of B is also idempotent |
| `s1-dual-volume-opened` | pass | complete joint group opens into one notary volume with exact physical page IDs |
| `s1-repeated-open-no-new-volume` | pass | repeated opening request returns existing volume instead of creating another dossier |
| `s1-actual-seal-manifest` | pass | software lists only sealed boxes with contents, batch and owning receipt coupon |
| `s1-later-policy-review-uses-original-state` | pass | already filed volume is rechecked under its original signed issuance state |
| `s2-original-payment-rejected-under-summary-grant` | pass | expected fail-closed code unauthorized-requested-item; got unauthorized-requested-item: requested physical page is not authorized by the current signing instrument |
| `s2-summary-without-separate-identity-license` | pass | expected fail-closed code identity-permission-required; got identity-permission-required: named/identity-bearing item ITEM-YI-PAY-SUMMARY-001 has no separate identity license |
| `s2-uses-approved-summary-page` | pass | summary volume is built from the approved retypeset page with source-page and separate identity trace |
| `s2-summary-and-roster-still-separated` | pass | payment-derived summary remains in the payment class and is not co-boxed with roster |
| `s2-summary-volume-opened` | pass | the alternate instrument produces a valid volume using the approved summary, not the failed original |
| `s3-route-change-return-reseal` | pass | after dispatch the changed one-box route makes the immutable two-box plan inapplicable; no en-route regroup or opening |
| `s3-new-onebox-cannot-sign-old-dual-plan` | pass | expected fail-closed code transport-capacity-exceeded; got transport-capacity-exceeded: plan needs another sealed box but permit allows 1 per trip |
| `s3-onebox-failure-is-cobox-aware` | pass | the one-box failure is not solved by merging roster and payment original |
| `s4-late-grant-works-for-new-seal` | pass | the late supplement permission is usable by a handover newly sealed after it arrives |
| `s4-late-grant-cannot-amend-filed-volume` | pass | a later formal supplement cannot erase or replace the already filed dual volume |
| `s5-old-receipt-reuse-rejected` | pass | a request using the settled old receipt to re-take/re-accept a box is rejected and creates no count |
| `s5-replay-after-reuse-request-no-count` | pass | scanning the old seal again after the reuse request remains idempotent |
| `signatures-all-valid` | pass | every generated handover envelope verifies against the published handover trust keys |
| `old-entry-handover-envelopes` | pass | the original verify_independent.py entry verifies all new handover envelopes against the handover authority policy |

## 复现

```bash
python3 scripts/handover_demo.py
python3 scripts/test_handover.py -v
python3 deliverables/handover/verify_handover.py
python3 deliverables/verify_independent.py deliverables/handover --json
```

所有记录均为模拟证据；私钥只写入 `cabinet/private/handover-keys/`（权限 700），公开公钥在 `deliverables/handover/trust/`。


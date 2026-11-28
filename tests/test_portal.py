"""门户办理引擎的规则测试：续期、核身、提交、事故处置与脱敏。"""
import json
import unittest
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from portal import (
    ACCEPTED,
    ALREADY_RECEIVED,
    CLAIM_EXPIRED,
    CONFIRMATION_EXPIRED,
    CONFIRMATION_REQUIRED,
    CONFLICT_ACTIVE,
    CredentialStatus,
    DELIVERED,
    ChainState,
    FOREIGN_INSTANCE,
    INSTANCE_MISMATCH,
    OUT_OF_SCOPE,
    REDELIVERED,
    RECOVERY_REQUIRED,
    REVISION_DUPLICATE,
    STALE_REVISION,
    UNKNOWN_INTENT,
    UNKNOWN_SESSION,
    UNVERIFIED_INSTANCE,
    Portal,
    handler_for,
    redact,
)
from source_reader import Source

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build():
    return Portal(Source(ROOT / "inputs"))


class RenewalTest(unittest.TestCase):
    def test_renewal_mints_single_successor_and_supersedes_prior(self):
        portal = build()
        decision = portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        self.assertEqual(decision["decision"], DELIVERED)
        self.assertEqual(decision["generation"], 2)
        chain = portal.chains["cloud-81"]
        self.assertEqual(chain.credentials[0].status, CredentialStatus.SUPERSEDED)
        self.assertEqual(chain.credentials[1].status, CredentialStatus.ACTIVE)
        self.assertEqual(chain.active_generation, 2)

    def test_same_intent_redelivers_original_result_within_window(self):
        portal = build()
        first = portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        second = portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=12
        )
        self.assertEqual(second["decision"], REDELIVERED)
        self.assertEqual(second["generation"], first["generation"])
        self.assertEqual(len(portal.chains["cloud-81"].credentials), 2)
        # 显式补领取得同一份交付
        claim = portal.claim("cloud-81", "intent-37", "desk-4", at=15)
        self.assertEqual(claim["decision"], REDELIVERED)
        self.assertEqual(claim["generation"], 2)

    def test_claim_window_expires_after_policy_seconds(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        # 补领时限 14s：at=10 交付，at=24 刚好超期
        decision = portal.claim("cloud-81", "intent-37", "desk-4", at=25)
        self.assertEqual(decision["decision"], CLAIM_EXPIRED)
        self.assertEqual(decision["claim_deadline"], 24)

    def test_parallel_distinct_intents_only_one_advances(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        other = portal.renew(
            "cloud-81", "intent-38", "desk-4", "verified", "ref-104", at=12
        )
        self.assertEqual(other["decision"], CONFLICT_ACTIVE)
        self.assertEqual(other["active_generation"], 2)
        # 没有铸造第三条后继
        self.assertEqual(portal.chains["cloud-81"].active_generation, 2)
        # 另一项知道如何取回已存在的后继
        self.assertIn("claim:intent-37", other["next"])

    def test_holder_of_successor_continues_while_lagging_tab_conflicts(self):
        portal = build()
        # 标签页 A 拿到第二代
        portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        # 已持有合法后继的一方可凭第二代继续再续
        continuation = portal.renew(
            "cloud-81",
            "intent-39",
            "desk-4",
            "verified",
            portal.chains["cloud-81"].credentials[1].ref,
            at=13,
        )
        self.assertEqual(continuation["decision"], DELIVERED)
        self.assertEqual(continuation["generation"], 3)
        # 缺少后继、仍出示第一代的一方不能再生成后继
        stuck = portal.renew(
            "cloud-81", "intent-40", "desk-4", "verified", "ref-104", at=14
        )
        self.assertEqual(stuck["decision"], CONFLICT_ACTIVE)
        self.assertEqual(portal.chains["cloud-81"].active_generation, 3)

    def test_unverified_evidence_gets_no_credential_and_freezes_nobody(self):
        portal = build()
        decision = portal.renew(
            "cloud-81", "intent-51", None, "unverified", "ref-104", at=25
        )
        self.assertEqual(decision["decision"], UNVERIFIED_INSTANCE)
        self.assertEqual(decision["instance_verified"], False)
        # 原登录链保持活跃，字段登录仍可正常办理
        self.assertEqual(portal.chains["cloud-81"].state, ChainState.ACTIVE)
        normal = portal.renew(
            "cloud-82", "intent-70", "table-8", "verified", "ref-203", at=26
        )
        self.assertEqual(normal["decision"], DELIVERED)

    def test_verified_foreign_instance_presentation_flags_chain_review(self):
        portal = build()
        decision = portal.renew(
            "cloud-81", "intent-60", "desk-9", "verified", "ref-104", at=30
        )
        self.assertEqual(decision["decision"], FOREIGN_INSTANCE)
        self.assertEqual(decision["bound_instance"], "desk-4")
        chain = portal.chains["cloud-81"]
        self.assertEqual(chain.state, ChainState.REVIEW)
        self.assertEqual(chain.incident_at, 30)
        self.assertTrue(
            all(c.status == CredentialStatus.REVIEW for c in chain.credentials)
        )
        # 待复核链上的后续续期一律被挡，只能走独立重新核身
        from portal import CHAIN_REVIEW
        follow = portal.renew(
            "cloud-81", "intent-61", "desk-4", "verified", "ref-104", at=31
        )
        self.assertEqual(follow["decision"], CHAIN_REVIEW)
        self.assertEqual(follow["next"], ["reauthenticate:recovery"])

    def test_independent_login_on_other_device_keeps_own_state(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-60", "desk-9", "verified", "ref-104", at=30
        )
        # 同一人员的另一台设备、另一次登录不受处置影响
        field = portal.chains["cloud-82"]
        self.assertEqual(field.state, ChainState.ACTIVE)
        decision = portal.renew(
            "cloud-82", "intent-71", "table-8", "verified", "ref-203", at=32
        )
        self.assertEqual(decision["decision"], DELIVERED)

    def test_claim_requires_original_instance_and_known_intent(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        self.assertEqual(
            portal.claim("cloud-81", "intent-37", "desk-9", at=12)["decision"],
            INSTANCE_MISMATCH,
        )
        self.assertEqual(
            portal.claim("cloud-81", "intent-999", "desk-4", at=12)["decision"],
            UNKNOWN_INTENT,
        )
        self.assertEqual(
            portal.claim("cloud-missing", "intent-37", "desk-4", at=12)[
                "decision"
            ],
            UNKNOWN_SESSION,
        )


class ConfirmationTest(unittest.TestCase):
    def _routine_submit(self, portal, at, revision=5, submission="intake-40"):
        return portal.submit(
            submission, "cloud-81", "form-19", revision, at=at
        )

    def test_routine_confirmation_carries_onto_successor_generation(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        # 核身（verified_at=9）在 30s 窗口内，且会话已续到第二代
        decision = self._routine_submit(portal, at=20)
        self.assertEqual(decision["decision"], ACCEPTED)
        self.assertEqual(decision["receipt"]["sid"], "cloud-81")
        self.assertEqual(decision["receipt"]["channel"], "routine")

    def test_refresh_does_not_push_confirmation_age_backward(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-37", "desk-4", "verified", "ref-104", at=10
        )
        # verified_at=9 + 30s = 39；at=40 已超核身窗口，续期不刷新它
        decision = self._routine_submit(portal, at=40)
        self.assertEqual(decision["decision"], CONFIRMATION_EXPIRED)
        self.assertEqual(decision["verified_at"], 9)
        self.assertEqual(decision["expires_at"], 39)

    def test_submission_requires_confirmation(self):
        portal = build()
        # cloud-82 没有任何核身记录
        decision = portal.submit(
            "intake-41", "cloud-82", "form-19", 5, at=20
        )
        self.assertEqual(decision["decision"], CONFIRMATION_REQUIRED)

    def test_confirmation_bound_to_revision_does_not_fit_old_draft(self):
        portal = build()
        # pending-confirmation 绑定 revision 5；旧修订 4 不能使用它
        decision = portal.submit(
            "intake-42", "cloud-81", "form-19", 4, at=20
        )
        self.assertEqual(decision["decision"], STALE_REVISION)

    def test_old_recovery_receipt_cannot_patch_current_revision(self):
        portal = build()
        # old-recovery 是 revision 4 的恢复核身，不能补成 revision 5 的新核身
        self.assertNotIn("cloud-81", [
            c.sid for c in portal.recovery_verifications.values()
        ])
        old = next(
            c for c in portal.chains["cloud-81"].confirmations
            if c.record == "old-recovery"
        )
        self.assertEqual(old.revision, 4)
        current = next(
            c for c in portal.chains["cloud-81"].confirmations
            if c.record == "pending-confirmation"
        )
        self.assertEqual(current.revision, 5)

    def test_recovery_channel_completes_draft_after_incident(self):
        portal = build()
        portal.renew(
            "cloud-81", "intent-60", "desk-9", "verified", "ref-104", at=30
        )
        # 事故后原登录链立即停用提交
        blocked = self._routine_submit(portal, at=41)
        self.assertEqual(blocked["decision"], RECOVERY_REQUIRED)
        # 独立可信入口 recovery-41（verified_at=40，窗口 45s）接续同一草稿
        recovered = portal.submit(
            "intake-43", "recovery-41", "form-19", 5, at=42
        )
        self.assertEqual(recovered["decision"], ACCEPTED)
        self.assertEqual(recovered["receipt"]["channel"], "recovery")

    def test_recovery_window_is_45_seconds_and_scoped_to_seen_revision(self):
        portal = build()
        # verified_at=40，至 85 有效
        inside = portal.submit(
            "intake-44", "recovery-41", "form-19", 5, at=85
        )
        self.assertEqual(inside["decision"], ACCEPTED)
        # 新门户重现：超窗请求
        portal2 = build()
        expired = portal2.submit(
            "intake-45", "recovery-41", "form-19", 5, at=86
        )
        self.assertEqual(expired["decision"], CONFIRMATION_EXPIRED)
        # 恢复核身只覆盖它证实的草稿修订
        wrong = portal2.submit(
            "intake-46", "recovery-41", "form-19", 4, at=42
        )
        self.assertIn(
            wrong["decision"], (CONFIRMATION_REQUIRED, STALE_REVISION)
        )


class SubmissionTest(unittest.TestCase):
    def test_each_draft_revision_formally_submitted_at_most_once(self):
        portal = build()
        first = portal.submit(
            "intake-40", "cloud-81", "form-19", 5, at=20
        )
        self.assertEqual(first["decision"], ACCEPTED)
        second = portal.submit(
            "intake-47", "cloud-81", "form-19", 5, at=21
        )
        self.assertEqual(second["decision"], REVISION_DUPLICATE)
        # 没有产生第二份受理
        self.assertEqual(
            [r.submission for r in portal.receipts if r.form == "form-19"],
            ["intake-40"],
        )

    def test_lost_submission_reply_is_resolved_by_same_submission_id(self):
        portal = build()
        portal.submit("intake-28", "cloud-81", "form-18", 5, at=20)
        # 首页只丢了响应：重放同一提交编号，核对已受理而非再造记录
        retry = portal.submit("intake-28", "cloud-81", "form-18", 5, at=22)
        self.assertEqual(retry["decision"], ALREADY_RECEIVED)
        self.assertEqual(retry["receipt"]["submission"], "intake-28")
        receipts = [r for r in portal.receipts if r.submission == "intake-28"]
        self.assertEqual(len(receipts), 1)

    def test_working_group_scope_governs_access(self):
        portal = build()
        # neighbor-form 属 org-amber，超出 op-50 的 org-blue/bench-A 范围
        self.assertTrue(portal.can_read("op-50", "form-19"))
        self.assertFalse(portal.can_read("op-50", "form-82"))
        denied = portal.submit(
            "intake-48", "cloud-81", "form-82", 5, at=20
        )
        self.assertEqual(denied["decision"], OUT_OF_SCOPE)

    def test_pre_incident_receipt_remains_distinguishable(self):
        portal = build()
        # form-18 在 at=20 已受理（资料中的 earlier-receipt）
        portal.renew(
            "cloud-81", "intent-60", "desk-9", "verified", "ref-104", at=30
        )
        overview = portal.operator_view()
        chain = next(c for c in overview["chains"] if c["sid"] == "cloud-81")
        self.assertFalse(chain["submission_enabled"])
        receipt = next(
            r for r in overview["receipts"] if r["submission"] == "intake-28"
        )
        self.assertTrue(receipt["before_incident"])
        unaffected = next(
            c for c in overview["chains"] if c["sid"] == "cloud-82"
        )
        self.assertTrue(unaffected["submission_enabled"])


class ReplayTest(unittest.TestCase):
    def test_traffic_replay_matches_expected_decisions(self):
        portal = build()
        decisions = {
            row["traffic_record"]: row["decision"] for row in portal.replay()
        }
        self.assertEqual(decisions["initial-attempt"], DELIVERED)
        self.assertEqual(decisions["same-intent"], REDELIVERED)
        self.assertEqual(decisions["other-tab"], CONFLICT_ACTIVE)
        self.assertEqual(decisions["unknown"], UNVERIFIED_INSTANCE)
        self.assertEqual(decisions["separate-instance-observation"], FOREIGN_INSTANCE)
        self.assertEqual(decisions["business-result"], ALREADY_RECEIVED)
        # 重放结束后 cloud-81 已在待复核，cloud-82 仍活跃
        self.assertEqual(
            portal.chains["cloud-81"].state, ChainState.REVIEW
        )
        self.assertEqual(
            portal.chains["cloud-82"].state, ChainState.ACTIVE
        )


class RedactionTest(unittest.TestCase):
    def test_views_never_expose_credential_material(self):
        portal = build()
        portal.replay()
        leaked = json.dumps(
            [portal.operator_view(), portal.chain_view("cloud-81")],
            ensure_ascii=False,
        )
        self.assertNotIn("ref-104", leaked)
        self.assertNotIn("ref-203", leaked)
        self.assertNotIn("issued:", leaked)
        self.assertNotIn('"ref"', leaked)
        self.assertNotIn("observed_ref", leaked)
        # 代次与核身依据仍可追溯
        view = portal.chain_view("cloud-81")
        self.assertEqual(view["generations"][0]["generation"], 1)
        records = {c["record"] for c in view["confirmations"]}
        self.assertEqual(
            records, {"pending-confirmation", "old-recovery"}
        )

    def test_redact_helper_masks_nested_secrets_and_keys(self):
        cleaned = redact(
            {
                "ref": "ref-104",
                "nested": {"observed_ref": "ref-104", "ok": "visible"},
                "list": [{"proof": "x", "v": 1}],
            },
            frozenset({"ref-104"}),
        )
        text = json.dumps(cleaned, ensure_ascii=False)
        self.assertNotIn("ref-104", text)
        self.assertNotIn("observed_ref", text)
        self.assertNotIn("proof", text)
        self.assertEqual(cleaned["nested"]["ok"], "visible")
        self.assertEqual(cleaned["list"][0]["v"], 1)


class HttpTest(unittest.TestCase):
    def test_loopback_endpoints_redact_and_validate(self):
        portal = build()
        with ThreadingHTTPServer(
            ("127.0.0.1", 0), handler_for(portal)
        ) as server:
            thread = Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.01},
                daemon=True,
            )
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                with urlopen(base + "/chains", timeout=3) as response:
                    overview = json.load(response)
                self.assertNotIn("ref-104", json.dumps(overview))
                body = json.dumps(
                    {
                        "sid": "cloud-81",
                        "intent": "intent-37",
                        "device": "desk-4",
                        "evidence": "verified",
                        "ref": "ref-104",
                        "at": 10,
                    }
                ).encode("utf-8")
                request = Request(
                    base + "/renew", data=body, method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urlopen(request, timeout=3) as response:
                    decision = json.load(response)
                self.assertEqual(decision["decision"], DELIVERED)
                self.assertNotIn("ref-104", json.dumps(decision))
                bad = Request(
                    base + "/renew",
                    data=b"{",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(HTTPError) as caught:
                    urlopen(bad, timeout=3)
                self.assertEqual(caught.exception.code, 400)
                with self.assertRaises(HTTPError) as missing:
                    urlopen(base + "/chains/nope", timeout=3)
                self.assertEqual(missing.exception.code, 404)
            finally:
                server.shutdown()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()

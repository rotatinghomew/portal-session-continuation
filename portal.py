"""测量门户：会话续期、重新核身与测量单提交的办理引擎。

引擎只依据本机演练观测（``source_reader.Source``）推进状态，不向外发放或
展示任何可用凭据：凭据引用与核身证明原文只保存在内部对象里，所有对外视图
统一经过 :func:`redact` 脱敏。

核心规则
========

* 登录以 issuer/subject/sid 区分，机构与客户端随登录绑定；浏览器实例只能来自
  已核验的持有事实（evidence=verified 的 device），调用者自报无效。
* 续期意图幂等：同一意图在补领时限内由原实例重复送达，只取回原交付结果；
  同一实例并行的不同意图最多一项推进会话，后继已存在时另一项只得到回到活跃
  登录的指引，不再铸造第二条后继凭据。
* 已核验的异实例出示本登录链上的凭据，构成可信异常：整条登录链置为待复核并
  停用提交；无法核验实例的请求既领不到凭据，也不能冻结任何人的会话。
* 提交所需的本人核身绑定会话与草稿修订，刷新不推后核身时间；核身在同会话链的
  合法后继上接续。事故后只能经独立可信入口（recovery）新核身接续草稿。
* 任一草稿修订最多正式提交一次；提交响应丢失时按原提交编号幂等取回回执。
"""
from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from source_reader import Source


# 对外界面永远不得出现的字段名与材料类型
SENSITIVE_KEYS = frozenset({"ref", "observed_ref", "proof", "evidence_raw", "secret"})


class ChainState(str, Enum):
    ACTIVE = "active"
    REVIEW = "review_pending"


class CredentialStatus(str, Enum):
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    REVIEW = "review_pending"


# 决策码（稳定的机器可读标识）
DELIVERED = "delivered"                       # 新后继已铸造并交付
REDELIVERED = "redelivered"                   # 原意图补领，交付原结果
CONFLICT_ACTIVE = "conflict_active_successor"  # 并行意图，后继已存在
UNVERIFIED_INSTANCE = "unverified_instance"   # 实例无法核验
FOREIGN_INSTANCE = "foreign_instance_detected"  # 异实例核验出示，转待复核
CHAIN_REVIEW = "chain_under_review"           # 登录链待复核，拒绝办理
CLAIM_EXPIRED = "claim_expired"               # 补领超过时限
UNKNOWN_INTENT = "unknown_intent"
INSTANCE_MISMATCH = "instance_mismatch"       # 非原实例请求补领
UNKNOWN_SESSION = "unknown_session"
ACCEPTED = "accepted"
ALREADY_RECEIVED = "already_received"         # 提交编号已受理，幂等返回
REVISION_DUPLICATE = "revision_already_submitted"
STALE_REVISION = "stale_revision"
CONFIRMATION_REQUIRED = "confirmation_required"
CONFIRMATION_EXPIRED = "confirmation_expired"
OUT_OF_SCOPE = "out_of_scope"
RECOVERY_REQUIRED = "recovery_required"
UNKNOWN_FORM = "unknown_form"


@dataclass
class Credential:
    """一条已发放凭据的内部记录；ref 属授权材料，绝不外泄。"""

    generation: int
    ref: str
    status: CredentialStatus
    issued_at: int
    issued_by_intent: str | None = None


@dataclass
class Confirmation:
    """一次本人核身依据，绑定会话（或独立恢复入口）与草稿修订。"""

    record: str
    sid: str
    subject: str
    org: str
    device: str | None
    form: str
    revision: int
    verified_at: int
    channel: str  # routine | recovery
    window_s: int

    def expires_at(self) -> int:
        return self.verified_at + self.window_s

    def valid_at(self, at: int) -> bool:
        return self.verified_at <= at <= self.expires_at()


@dataclass
class RenewalResult:
    """续期意图的首次交付结果，供原实例在补领期内取回。"""

    intent: str
    sid: str
    instance: str
    at: int
    generation: int
    claim_deadline: int


@dataclass
class Receipt:
    submission: str
    form: str
    revision: int
    sid: str
    at: int
    channel: str


@dataclass
class LoginChain:
    """一次登录的凭据链：代次可追，状态独立于该人员的其他登录。"""

    sid: str
    issuer: str
    subject: str
    org: str
    client: str
    instance: str
    credentials: list[Credential] = field(default_factory=list)
    state: ChainState = ChainState.ACTIVE
    incident_at: int | None = None
    confirmations: list[Confirmation] = field(default_factory=list)
    renewals: dict[str, RenewalResult] = field(default_factory=dict)

    @property
    def active_generation(self) -> int:
        return max(c.generation for c in self.credentials)

    def credential_refs(self) -> set[str]:
        return {c.ref for c in self.credentials}

    def has_ref(self, ref: str | None) -> bool:
        return ref is not None and ref in self.credential_refs()


def redact(value, secrets: frozenset[str] = frozenset()):
    """递归剥离敏感键，并掩码任何已知凭据原文，作为对外序列化边界。"""

    if isinstance(value, dict):
        return {
            key: redact(item, secrets)
            for key, item in value.items()
            if key not in SENSITIVE_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, secrets) for item in value]
    if isinstance(value, str) and value in secrets:
        return "***redacted***"
    if isinstance(value, Enum):
        return value.value
    return value


class Portal:
    """从本机演练资料构建的门户办理状态机。"""

    def __init__(self, source: Source):
        self.source = source
        policy = source.fetch("policy")
        timers = policy["time"]
        self.refresh_window_s = int(timers["refresh_delivery_window_s"])
        self.confirmation_window_s = int(timers["confirmation_window_s"])
        self.recovery_window_s = int(timers["recovery_window_s"])
        scope = policy["working-group"]
        self.scopes: dict[str, tuple[str, str]] = {
            scope["subject"]: (scope["org"], scope["working_group"])
        }
        self.chains: dict[str, LoginChain] = {}
        self.recovery_verifications: dict[str, Confirmation] = {}
        self.forms: dict[str, dict] = {}
        self.drafts: dict[tuple[str, int], dict] = {}
        self.receipts: list[Receipt] = []
        self._load_authentication(source.fetch("authentication"))
        self._load_measures(source.fetch("measures"))
        self._secrets = frozenset(
            ref for chain in self.chains.values() for ref in chain.credential_refs()
        )

    # ------------------------------------------------------------------ 装载

    def _load_authentication(self, rows: dict) -> None:
        for record_id, row in rows.items():
            if "issuer" in row:  # 已核验登录
                chain = LoginChain(
                    sid=row["sid"],
                    issuer=row["issuer"],
                    subject=row["subject"],
                    org=row["org"],
                    client=row["client"],
                    instance=row["device"],
                    credentials=[
                        Credential(
                            generation=1,
                            ref=row["ref"],
                            status=CredentialStatus.ACTIVE,
                            issued_at=0,
                        )
                    ],
                )
                self.chains[chain.sid] = chain
        for record_id, row in rows.items():
            if "issuer" in row:
                continue
            window = (
                self.recovery_window_s
                if row["channel"] == "recovery"
                else self.confirmation_window_s
            )
            confirmation = Confirmation(
                record=record_id,
                sid=row["sid"],
                subject=row["subject"],
                org=row["org"],
                device=row.get("device"),
                form=row["form"],
                revision=int(row["revision"]),
                verified_at=int(row["verified_at"]),
                channel=row["channel"],
                window_s=window,
            )
            if row["channel"] == "recovery" and row["sid"] not in self.chains:
                # 独立可信入口的恢复核身，自成核验会话，不挂靠任何登录链
                self.recovery_verifications[row["sid"]] = confirmation
            elif row["sid"] in self.chains:
                self.chains[row["sid"]].confirmations.append(confirmation)

    def _load_measures(self, rows: dict) -> None:
        for record_id, row in rows.items():
            if record_id.endswith("-form"):
                self.forms[row["form"]] = dict(row)
            elif record_id == "draft-content":
                self.drafts[(row["form"], int(row["revision"]))] = dict(row)
            elif "submission" in row:
                self.receipts.append(
                    Receipt(
                        submission=row["submission"],
                        form=row["form"],
                        revision=int(row["revision"]),
                        sid=row["sid"],
                        at=int(row["at"]),
                        channel="routine",
                    )
                )

    def _current_revision(self, form_id: str) -> int | None:
        revisions = [rev for (form, rev) in self.drafts if form == form_id]
        revisions += [
            int(row["revision"])
            for row in self.forms.values()
            if row["form"] == form_id
        ]
        return max(revisions) if revisions else None

    def _receipt_by_submission(self, submission_id: str) -> Receipt | None:
        return next(
            (r for r in self.receipts if r.submission == submission_id), None
        )

    def _receipt_for_revision(self, form_id: str, revision: int) -> Receipt | None:
        return next(
            (
                r
                for r in self.receipts
                if r.form == form_id and r.revision == revision
            ),
            None,
        )

    # ------------------------------------------------------------------ 续期

    def renew(
        self,
        sid: str,
        intent: str,
        device: str | None,
        evidence: str,
        ref: str | None,
        at: int,
    ) -> dict:
        """办理一次续期意图（含网络重发）。返回脱敏决策。"""

        # 实例归属只采信已核验持有事实，不采信调用者自报
        if evidence != "verified" or not device:
            return self._decide(
                UNVERIFIED_INSTANCE,
                sid=sid,
                intent=intent,
                at=at,
                instance_verified=False,
                next=["reauthenticate:independent"],
            )
        chain = self.chains.get(sid)
        if chain is None:
            return self._decide(UNKNOWN_SESSION, sid=sid, intent=intent, at=at)

        # 可信证据：另一个经核验的实例出示本登录链上的凭据
        if device != chain.instance and chain.has_ref(ref):
            self._flag_review(chain, at)
            return self._decide(
                FOREIGN_INSTANCE,
                sid=sid,
                intent=intent,
                at=at,
                instance=device,
                bound_instance=chain.instance,
                incident_at=chain.incident_at,
                next=["reauthenticate:recovery"],
            )

        if chain.state is ChainState.REVIEW:
            return self._decide(
                CHAIN_REVIEW,
                sid=sid,
                intent=intent,
                at=at,
                incident_at=chain.incident_at,
                next=["reauthenticate:recovery"],
            )

        existing = chain.renewals.get(intent)
        if existing is not None:
            if device != existing.instance:
                return self._decide(
                    INSTANCE_MISMATCH,
                    sid=sid,
                    intent=intent,
                    at=at,
                    next=["reauthenticate:independent"],
                )
            if at <= existing.claim_deadline:
                # 补领时限内的重复送达：原交付结果只发一次、可重复取回
                return self._decide(
                    REDELIVERED,
                    sid=sid,
                    intent=intent,
                    at=at,
                    generation=existing.generation,
                    claim_deadline=existing.claim_deadline,
                )
            return self._decide(
                CLAIM_EXPIRED,
                sid=sid,
                intent=intent,
                at=at,
                claim_deadline=existing.claim_deadline,
                next=["reauthenticate:independent"],
            )

        presented = next(
            (c for c in chain.credentials if c.ref == ref), None
        )
        if presented is None:
            return self._decide(UNKNOWN_SESSION, sid=sid, intent=intent, at=at)

        # 已有合法后继：本意图不得再铸造后继，只指引回到活跃登录
        if chain.active_generation > presented.generation:
            return self._decide(
                CONFLICT_ACTIVE,
                sid=sid,
                intent=intent,
                at=at,
                active_generation=chain.active_generation,
                next=[
                    f"claim:{self._intent_for_generation(chain, chain.active_generation)}",
                    "reauthenticate:independent",
                ],
            )

        generation = chain.active_generation + 1
        presented.status = CredentialStatus.SUPERSEDED
        chain.credentials.append(
            Credential(
                generation=generation,
                ref=f"issued:{sid}:gen{generation}",
                status=CredentialStatus.ACTIVE,
                issued_at=at,
                issued_by_intent=intent,
            )
        )
        result = RenewalResult(
            intent=intent,
            sid=sid,
            instance=device,
            at=at,
            generation=generation,
            claim_deadline=at + self.refresh_window_s,
        )
        chain.renewals[intent] = result
        return self._decide(
            DELIVERED,
            sid=sid,
            intent=intent,
            at=at,
            generation=generation,
            claim_deadline=result.claim_deadline,
        )

    def claim(self, sid: str, intent: str, device: str | None, at: int) -> dict:
        """原实例显式补领某次续期意图的交付结果。"""

        chain = self.chains.get(sid)
        if chain is None:
            return self._decide(UNKNOWN_SESSION, sid=sid, intent=intent, at=at)
        result = chain.renewals.get(intent)
        if result is None:
            return self._decide(UNKNOWN_INTENT, sid=sid, intent=intent, at=at)
        if device != result.instance:
            # 补领只认原实例，不向任何其他实例交付
            return self._decide(
                INSTANCE_MISMATCH,
                sid=sid,
                intent=intent,
                at=at,
                next=["reauthenticate:independent"],
            )
        if at > result.claim_deadline:
            return self._decide(
                CLAIM_EXPIRED,
                sid=sid,
                intent=intent,
                at=at,
                claim_deadline=result.claim_deadline,
                next=["reauthenticate:independent"],
            )
        return self._decide(
            REDELIVERED,
            sid=sid,
            intent=intent,
            at=at,
            generation=result.generation,
            claim_deadline=result.claim_deadline,
        )

    def _flag_review(self, chain: LoginChain, at: int) -> None:
        chain.state = ChainState.REVIEW
        chain.incident_at = at
        for credential in chain.credentials:
            credential.status = CredentialStatus.REVIEW

    @staticmethod
    def _intent_for_generation(chain: LoginChain, generation: int) -> str | None:
        for result in chain.renewals.values():
            if result.generation == generation:
                return result.intent
        return None

    # ------------------------------------------------------------------ 查阅

    def can_read(self, subject: str, form_id: str) -> bool:
        """查询与排程查阅按实际身份的机构/工作组范围办理。"""

        form = self.forms.get(form_id)
        scope = self.scopes.get(subject)
        if form is None or scope is None:
            return False
        org, working_group = scope
        return form["org"] == org and form["working_group"] == working_group

    # ------------------------------------------------------------------ 提交

    def submit(
        self,
        submission_id: str,
        sid: str | None,
        form_id: str,
        revision: int,
        at: int,
    ) -> dict:
        """正式提交一份草稿修订；对重复交付与事故状态给出确定性裁决。"""

        # 1. 提交编号幂等：响应丢失后的重复交付不制造第二份受理
        existing = self._receipt_by_submission(submission_id)
        if existing is not None:
            if existing.form == form_id and existing.revision == revision:
                return self._decide(
                    ALREADY_RECEIVED,
                    at=at,
                    receipt=self._receipt_view(existing),
                )
            return self._decide(
                REVISION_DUPLICATE,
                at=at,
                reason="submission_id_bound_to_other_revision",
                receipt=self._receipt_view(existing),
            )

        form = self.forms.get(form_id)
        if form is None:
            return self._decide(UNKNOWN_FORM, at=at, form=form_id, revision=revision)

        chain = self.chains.get(sid) if sid is not None else None
        recovery = (
            self.recovery_verifications.get(sid) if sid is not None else None
        )
        if chain is None and recovery is None:
            return self._decide(UNKNOWN_SESSION, at=at, sid=sid)
        subject = chain.subject if chain is not None else recovery.subject

        # 2. 工作范围与草稿归属
        if not self.can_read(subject, form_id):
            return self._decide(
                OUT_OF_SCOPE, at=at, sid=sid, form=form_id, revision=revision
            )
        draft = self.drafts.get((form_id, revision))
        if draft is not None and draft.get("owner") != subject:
            return self._decide(
                OUT_OF_SCOPE, at=at, sid=sid, form=form_id, revision=revision
            )
        if form.get("signed_in_as") != subject:
            return self._decide(
                OUT_OF_SCOPE, at=at, sid=sid, form=form_id, revision=revision
            )

        # 3. 版本顺序：只受理当前修订
        current = self._current_revision(form_id)
        if current is not None and revision < current:
            return self._decide(
                STALE_REVISION,
                at=at,
                sid=sid,
                form=form_id,
                revision=revision,
                current_revision=current,
            )

        # 4. 同一草稿修订最多正式提交一次
        prior = self._receipt_for_revision(form_id, revision)
        if prior is not None:
            return self._decide(
                REVISION_DUPLICATE,
                at=at,
                sid=sid,
                form=form_id,
                revision=revision,
                receipt=self._receipt_view(prior),
            )

        # 5. 核身裁决
        if chain is not None:
            decision = self._routine_confirmation(
                chain, form_id, revision, at
            )
            if decision is not None:
                return decision
            channel = "routine"
        else:
            decision = self._recovery_confirmation(
                recovery, form_id, revision, subject, at
            )
            if decision is not None:
                return decision
            channel = "recovery"

        receipt = Receipt(
            submission=submission_id,
            form=form_id,
            revision=revision,
            sid=sid,
            at=at,
            channel=channel,
        )
        self.receipts.append(receipt)
        return self._decide(ACCEPTED, at=at, receipt=self._receipt_view(receipt))

    def _routine_confirmation(
        self, chain: LoginChain, form_id: str, revision: int, at: int
    ) -> dict | None:
        """返回阻断决策；核身通过则返回 None。"""

        if chain.state is ChainState.REVIEW:
            return self._decide(
                RECOVERY_REQUIRED,
                at=at,
                sid=chain.sid,
                form=form_id,
                revision=revision,
                incident_at=chain.incident_at,
                next=["reauthenticate:recovery"],
            )
        confirmation = next(
            (
                c
                for c in chain.confirmations
                if c.channel == "routine"
                and c.form == form_id
                and c.revision == revision
            ),
            None,
        )
        if confirmation is None:
            return self._decide(
                CONFIRMATION_REQUIRED,
                at=at,
                sid=chain.sid,
                form=form_id,
                revision=revision,
            )
        # 刷新不推后 verified_at：年龄始终按首次核身计算
        if not confirmation.valid_at(at):
            return self._decide(
                CONFIRMATION_EXPIRED,
                at=at,
                sid=chain.sid,
                form=form_id,
                revision=revision,
                verified_at=confirmation.verified_at,
                expires_at=confirmation.expires_at(),
                next=["reauthenticate:routine"],
            )
        return None

    def _recovery_confirmation(
        self,
        confirmation: Confirmation,
        form_id: str,
        revision: int,
        subject: str,
        at: int,
    ) -> dict | None:
        if (
            confirmation.subject != subject
            or confirmation.form != form_id
            or confirmation.revision != revision
        ):
            return self._decide(
                CONFIRMATION_REQUIRED,
                at=at,
                form=form_id,
                revision=revision,
                reason="recovery_target_mismatch",
            )
        if not confirmation.valid_at(at):
            return self._decide(
                CONFIRMATION_EXPIRED,
                at=at,
                form=form_id,
                revision=revision,
                verified_at=confirmation.verified_at,
                expires_at=confirmation.expires_at(),
                next=["reauthenticate:recovery"],
            )
        return None

    # ------------------------------------------------------------------ 视图

    def _receipt_view(self, receipt: Receipt) -> dict:
        return {
            "submission": receipt.submission,
            "form": receipt.form,
            "revision": receipt.revision,
            "sid": receipt.sid,
            "at": receipt.at,
            "channel": receipt.channel,
        }

    def chain_view(self, sid: str) -> dict:
        chain = self.chains[sid]
        incident = chain.incident_at
        return {
            "sid": chain.sid,
            "subject": chain.subject,
            "org": chain.org,
            "client": chain.client,
            "instance": chain.instance,
            "state": chain.state,
            "incident_at": incident,
            "submission_enabled": chain.state is ChainState.ACTIVE,
            "generations": [
                {
                    "generation": c.generation,
                    "status": c.status,
                    "issued_at": c.issued_at,
                    "issued_by_intent": c.issued_by_intent,
                }
                for c in chain.credentials
            ],
            "confirmations": [
                {
                    "record": c.record,
                    "form": c.form,
                    "revision": c.revision,
                    "channel": c.channel,
                    "verified_at": c.verified_at,
                    "expires_at": c.expires_at(),
                }
                for c in chain.confirmations
            ],
            "read_access": {
                form_id: self.can_read(chain.subject, form_id)
                for form_id in sorted(self.forms)
            },
        }

    def operator_view(self) -> dict:
        """值班端总览：划清处置链、其他登录查阅权与事故前后的提交。"""

        return {
            "chains": [self.chain_view(sid) for sid in sorted(self.chains)],
            "recovery_verifications": [
                {
                    "sid": c.sid,
                    "subject": c.subject,
                    "form": c.form,
                    "revision": c.revision,
                    "verified_at": c.verified_at,
                    "expires_at": c.expires_at(),
                    "channel": c.channel,
                }
                for c in sorted(
                    self.recovery_verifications.values(),
                    key=lambda item: item.record,
                )
            ],
            "receipts": [
                {
                    **self._receipt_view(receipt),
                    "before_incident": self._is_before_incident(receipt),
                }
                for receipt in sorted(self.receipts, key=lambda item: item.at)
            ],
        }

    def _is_before_incident(self, receipt: Receipt) -> bool | None:
        chain = self.chains.get(receipt.sid)
        if chain is None or chain.incident_at is None:
            return None
        return receipt.at < chain.incident_at

    def replay(self) -> list[dict]:
        """按演练时钟重放受控流量，返回每一步的脱敏裁决。"""

        decisions: list[dict] = []
        rows = sorted(
            self.source.fetch("traffic").items(),
            key=lambda item: item[1]["at"],
        )
        for record_id, row in rows:
            if "intent" in row:
                decision = self.renew(
                    sid=row["sid"],
                    intent=row["intent"],
                    device=row.get("device"),
                    evidence=row["evidence"],
                    ref=row.get("observed_ref"),
                    at=int(row["at"]),
                )
            else:
                decision = self.submit(
                    submission_id=row["request"],
                    sid=None,
                    form_id=row["form"],
                    revision=int(row["revision"]),
                    at=int(row["at"]),
                )
            decision["traffic_record"] = record_id
            decisions.append(decision)
        return decisions

    def _decide(self, code: str, **fields) -> dict:
        decision = {"decision": code}
        decision.update(fields)
        return redact(decision, self._secrets)

    def public(self, value) -> dict:
        return redact(value, self._secrets)


# ---------------------------------------------------------------------- HTTP

def handler_for(portal: Portal):
    class PortalHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, value) -> None:
            payload = json.dumps(
                portal.public(value), ensure_ascii=False
            ).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length", 0))
            if not length:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self):
            path = urlsplit(self.path).path
            try:
                if path == "/chains":
                    self._send(200, portal.operator_view())
                elif path.startswith("/chains/"):
                    sid = unquote(path[len("/chains/"):])
                    self._send(200, portal.chain_view(sid))
                elif path == "/healthz":
                    self._send(200, {"status": "ok"})
                else:
                    self._send(404, {"error": "找不到此资源"})
            except KeyError:
                self._send(404, {"error": "找不到此会话"})

        def do_POST(self):
            path = urlsplit(self.path).path
            try:
                body = self._body()
                if path == "/renew":
                    decision = portal.renew(
                        sid=body["sid"],
                        intent=body["intent"],
                        device=body.get("device"),
                        evidence=body["evidence"],
                        ref=body.get("ref"),
                        at=int(body["at"]),
                    )
                elif path == "/claim":
                    decision = portal.claim(
                        sid=body["sid"],
                        intent=body["intent"],
                        device=body.get("device"),
                        at=int(body["at"]),
                    )
                elif path == "/submit":
                    decision = portal.submit(
                        submission_id=body["submission"],
                        sid=body.get("sid"),
                        form_id=body["form"],
                        revision=int(body["revision"]),
                        at=int(body["at"]),
                    )
                else:
                    self._send(404, {"error": "找不到此资源"})
                    return
                self._send(200, decision)
            except (KeyError, TypeError, ValueError):
                self._send(400, {"error": "请求字段不完整或格式不正确"})

        def log_message(self, *args):  # 静默标准访问日志
            pass

    return PortalHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="测量门户办理引擎")
    parser.add_argument(
        "--inputs",
        type=Path,
        default=Path(__file__).with_name("inputs"),
        help="合成来源所在目录",
    )
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("replay", help="按演练时钟重放流量并输出裁决")
    chain_cmd = commands.add_parser("chain", help="查看一条登录链（脱敏）")
    chain_cmd.add_argument("sid")
    serve = commands.add_parser("serve", help="在回环地址提供门户办理接口")
    serve.add_argument("--port", type=int, default=8173)
    args = parser.parse_args()

    portal = Portal(Source(args.inputs))
    if args.operation == "replay":
        print(
            json.dumps(
                {"decisions": portal.replay(), "overview": portal.operator_view()},
                ensure_ascii=False,
                indent=2,
            )
        )
    elif args.operation == "chain":
        try:
            print(json.dumps(portal.chain_view(args.sid), ensure_ascii=False, indent=2))
        except KeyError:
            parser.error(f"找不到会话 {args.sid}")
    else:
        with ThreadingHTTPServer(
            ("127.0.0.1", args.port), handler_for(portal)
        ) as server:
            print(
                f"门户办理接口已就绪 http://127.0.0.1:{server.server_port}/chains",
                flush=True,
            )
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                return


if __name__ == "__main__":
    main()

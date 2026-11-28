# 测量门户的会话续期与核身接续

测量门户使用本地认证端的登录与实例证明。工作记录已经采用独立的机构号、主记录号和修订号。这里是认证及业务端的合成联调记录。

## 联调资料

`inputs/` 中每份 JSON 以该来源自己的记录编号为键。记录编号作用于对应来源，检测时可同时查询原始编号与业务引用。相关内容均为合成，回环只读来源用于本机开发。

- `authentication.json`。已核验的登录以 issuer、subject 和 sid 区分，org 代表本次机构上下文，client 指门户客户端。浏览器实例来自已核验持有事实而非调用者自报。evidence=unverified 时不提供实例归属。
- `traffic.json`。续期意图号在原会话内由使用者入口产生，observed_ref 属于受控日志中的凭据引用，引用不是授权材料。at 为演练时钟秒数，网络可在一次成功处理后丢失响应。
- `measures.json`。一份草稿以工作单编号识别，revision 满足版本顺序，signed_in_as 为当前业务主体。已经发生的受理回执与草稿分别保存，来自同一次提交编号的网络重复交付不表示新的受理。
- `policy.json`。单位 working_group 限定工作单访问。秒数从本地演练时钟计。独立可信核身标注 recovery 通道，证实的是本人及所见的草稿修订。

## 运行

使用 CPython 3.11。查看来源或读取一项观测。

```bash
python3 source_reader.py show
python3 source_reader.py show authentication studio
python3 source_reader.py serve --port 8172
```

读取端只监听回环地址。使用 `GET /observations` 列出来源，`GET /observations/{source}` 读一份原始资料，`GET /observations/{source}/{record}` 取一项记录。未登记的来源或记录返回 404。通过 `--inputs` 可以连接另一组相同格式的本地资料。

执行资料与联调入口检查。

```bash
python3 -m unittest discover -s tests -v
```

## 门户办理引擎（`portal.py`）

在只读观测之上实现可持续办理的会话状态机，全部规则取自 `policy.json` 的时限与
工作范围，不向外发放或展示可用凭据（`ref`、`observed_ref` 等授权材料只在内部
对象中保存，所有视图经统一脱敏边界）。

- 会话续期 `renew`：实例只采信 `evidence=verified` 的持有事实。同一意图重复
  送达时在补领时限（`refresh_delivery_window_s`）内由原实例取回原交付结果
  （`redelivered`），不重复铸造后继；同实例并行的不同意图最多一项推进会话，
  另一项得到回到活跃登录的补领指引（`conflict_active_successor`）。已持有合法
  后继的标签页可继续续期，落后一方不得再生成第二条后继。`claim` 供原实例显式
  补领，异实例请求返回 `instance_mismatch`，超期返回 `claim_expired`。
- 异常处置：经核验的异实例出示本登录链凭据时，整条登录链（含各代次凭据）置为
  `review_pending` 并停用提交；无法核验实例的请求拿不到凭据，也不会冻结任何
  人的会话。同一人员在另一台设备的独立登录（另一 sid）保持自己的状态。
- 重新核身与提交 `submit`：核身绑定会话与草稿修订，核身年龄始终按首次
  `verified_at` 计算，续期不推后；核身在同会话链的合法后继上接续，草稿不丢失。
  事故链的提交要求独立可信入口（`channel=recovery`）的新核身，恢复核身只覆盖
  它证实的本人与草稿修订，时限取 `recovery_window_s`。旧续期响应、旧核身回执
  和失效会话不能补成新核身。
- 幂等受理：提交编号重复交付返回原回执（`already_received`），同一草稿修订的
  第二份提交被拒（`revision_already_submitted`）；查阅与排程按人员的机构/工作组
  范围裁决（`out_of_scope`）。值班视图区分受处置会话链、其他登录的查阅权以及
  事故前后的受理（`before_incident`）。

运行方式（同样只监听回环地址）：

```bash
python3 portal.py replay                    # 按演练时钟重放 traffic 并输出裁决
python3 portal.py chain cloud-81            # 查看单条登录链（脱敏）
python3 portal.py serve --port 8173         # POST /renew /claim /submit，GET /chains
```

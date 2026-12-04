# 档案续签证据结构分析报告：时间戳续签、摘要算法迁移与证据层级

- 分析对象：`asn1crypto` 工作区（版本 `1.5.1`，`asn1crypto/version.py`；HEAD `a767d2d` “Fix quadratic re-encoding bug identified in #256”，分支 `task/785`）
- 分析日期：2026-12-04
- 分析范围：`asn1crypto/tsp.py`（RFC 3161 TSP、RFC 4998 ERS、RFC 5544 TimeStampedData）、`asn1crypto/cms.py`（CMS/PKCS#7 与时间戳属性）、`asn1crypto/algos.py`（摘要算法 OID）、`asn1crypto/core.py`（DER 编解码与字节保持）、`tests/test_tsp.py` 与夹具
- 参考规范：RFC 3161（TSP）、RFC 4998（Evidence Record Syntax, ERS）、RFC 5544（TimeStampedData）、RFC 5652（CMS）
- 验证方式：全量测试 `815 passed`；针对结构互操作性编写探针（真实夹具令牌 + 规范镜像类型）；编写带真实 RSA 签名的端到端参考链并执行 **45/45 项校验全部通过**（含篡改阴性对照）。文中所有关于本仓库行为的关键结论均由这些实验复现。

---

## 1. 结论速览

1. **“结构里出现了更新的令牌”不等于“整份档案重新获证”。** 一个时间戳令牌的证据范围由其 `TSTInfo.messageImprint`（算法 + 摘要值）实际覆盖的字节决定，与它在容器中的位置、签发时间无关。续签的本质是让新令牌的摘要**指向旧证据层的确定编码字节**，从而把证据链向上延长；原件的哈希锚点始终留在最底层，不会因为新增令牌而被“重签”。

2. 标准档案续签有两条不同的路径，对应不同的证据层级操作：
   - **时间戳续签（Timestamp Renewal）**：在同一条 `ArchiveTimeStampChain` 内追加新的 `ArchiveTimeStamp`，新令牌覆盖旧 `ArchiveTimeStamp` 中 `timeStamp` 字段（RFC 3161 `TimeStampToken`）的 DER；**同一条链内所有哈希树必须使用同一摘要算法**（RFC 4998 §5.1）。它解决的是 TSA 证书/签名算法老化与令牌到期问题。
   - **哈希树续签（Hash-Tree Renewal）**：用新摘要算法对原件重新计算叶子，并把“新原件哈希 ‖ 旧链 DER 的哈希”组合成新叶子、构建新哈希树，然后**另起一条新的 `ArchiveTimeStampChain`** 追加到 `ArchiveTimeStampSequence`。它解决的是底层摘要算法（如 SHA-1）失效问题，同时用跨链绑定把新旧链焊在一起。

3. 本仓库**完整、可测地支持 RFC 3161 时间戳令牌及其 CMS 承载**（请求/响应/TSTInfo/MessageImprint、`SignedData`/`SignerInfo`、`signature_time_stamp_token` 未签名属性），但对 RFC 4998 与 RFC 5544 的档案层建模存在两处**结构性偏差**，且库本身是纯编解码库——不做哈希、不建哈希树、不验签、不校验链：
   - `asn1crypto/tsp.py:211-212` 把 RFC 4998 的两级结构 `ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain`（`ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp`，RFC 4998 §5.1/Appendix B）**压平成了 `SEQUENCE OF ArchiveTimeStamp`**，且没有 `ArchiveTimeStampChain` 类型。实测：用本库 `tsp.EvidenceRecord.load()` 解析规范的两级 ERS 时外层不报错但语义错配，沿类型化访问器导航到 `time_stamp` 即抛错；反过来用本库的扁平模型编码也不是规范的两级线格式。**“续签链 vs 哈希树新链”的边界在现有类型中无法原生表达。**
   - `asn1crypto/tsp.py:172-176` 把 RFC 5544 `TimeStampAndCRL.timeStamp`（规范类型是 RFC 3161 `TimeStampToken ::= ContentInfo`，RFC 5544 Appendix A）声明为 `cms.EncapsulatedContentInfo`。实测：用本库 API 以真实 `ContentInfo` 令牌构造 `TimeStampAndCRL` 会被类型检查拒绝（`TypeError: ... must be asn1crypto.cms.EncapsulatedContentInfo, not ... ContentInfo`）；解析规范线格式时虽能读出 `content_type=signed_data`，但访问 `content.parsed` 会因 `[0]` 内是构造的 `SignedData` 而非原始 `OCTET STRING` 而失败。**RFC 5544 `tstEvidence` 线性续签链无法直接走类型化 API。**

4. 因此，对审阅人员的核心判据是：**沿 `EvidenceRecord → ArchiveTimeStampSequence →（Chain）→ ArchiveTimeStamp → timeStamp(ContentInfo) → TSTInfo.messageImprint` 逐跳核对“摘要覆盖的字节跨度”和算法一致性**，而不是看到最新 `gen_time` 的令牌就认定全档获证。链的字节跨度约定、原件与记录的关联、TSA 信任与吊销状态、多链身份关联等，**全部需要调用方在库之外维持**（见第 7 节）。

5. 接入取舍建议：
   - 已有 CMS 签名、只需要给**签名层**加时间戳续签：直接用 `SignerInfo.unsigned_attrs` 的 `signature_time_stamp_token`（`cms.py:109`、`cms.py:1002`），本库支持最完整，但须知该令牌按 RFC 3161 Appendix A **只覆盖 `SignerInfo.signature` 的值**，不覆盖档案内容。
   - 需要“单文件档案 + 线性时间戳续签”的 RFC 5544 信封：可用本库的 `TimeStampedData`/`Evidence` 外壳，但 `TimeStampAndCRL` 必须用**调用方自定义的正确镜像类型**（把 `time_stamp` 声明为 `cms.ContentInfo`）做构造与解析（第 8.2 节给出模式，本报告的实验脚本已验证该适配可行）。
   - 需要批量哈希树、算法迁移、双链/多链长期存证：应按 RFC 4998 两级语法使用**镜像 ERS 类型**（或在上游修正后升级），并由调用方实现哈希树与链验证；本库可继续承担其中 RFC 3161 令牌与 CMS 的编解码。
   - 多条独立证据链并存（不同 TSA、不同哈希/签名算法的冗余存证）在结构上是**彼此独立的 `EvidenceRecord`/令牌集合**；它们可以各自独立验证到同一原件哈希，但除非用 RFC 4998 哈希树续签的跨链绑定，否则链之间没有密码学上下位关系——接入方必须自己维护“这些链证明的是同一份原件”的身份关联。

---

## 2. 档案证据的层级模型

长期存证中的“证据”不是一个令牌，而是一条**从原件字节到 TSA 签名的多层锚定结构**。下表与下图给出 RFC 4998/RFC 5544 与本仓库类型的对应关系。

### 2.1 证据层级一览

| 层 | 含义 | 被谁的摘要覆盖 | 规范位置 | 本仓库类型 |
|---|---|---|---|---|
| L0 原件位流 | 档案原始字节（任意格式），保真锚点 | —— | RFC 5544 `TimeStampedData.content` 或外部 `dataUri`；CMS `EncapsulatedContentInfo.content`；ERS 数据对象 | 调用方持有字节；`TimeStampedData.content` 为 `OctetString`（`tsp.py:245`） |
| L1 数据摘要叶 | `H(d_i)`，每个数据对象/文档的摘要 | L0 | RFC 4998 §4.2 步骤 2 | 无独立类型，`OctetString` 承载于 `PartialHashtree` |
| L2 哈希树/根 | 有序 Merkle 树；根 `R` 代表整组对象 | L1/L2 子节点（排序拼接后再哈希） | RFC 4998 §4.2、`PartialHashtree ::= SEQUENCE OF OCTET STRING` | `PartialHashtree`/`PartialHashtrees`（`tsp.py:194-199`） |
| L3 单个档案时间戳 | `ArchiveTimeStamp` = 树算法声明 + 精简哈希树 + 一个 RFC 3161 令牌 | 令牌 `TSTInfo.messageImprint.hashedMessage` = 树根 `R`（或无树时的单个数据摘要） | RFC 4998 §4.1 | `tsp.ArchiveTimeStamp`（`tsp.py:202-208`）；令牌为 `cms.ContentInfo`（`tsp.py:207`） |
| L4 续签链 | 同一数据组的一串 `ArchiveTimeStamp`；后一个覆盖前一个令牌 | 新令牌 imprint = `H(旧 timeStamp 字段 DER)`；链内同算法 | RFC 4998 §5.1 `ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp` | **缺失 Chain 层**；被压平进 `ArchiveTimeStampSequence`（`tsp.py:211-212`） |
| L5 链序列 | 多条 Chain；首链为初始证据，后续链来自哈希树续签（新算法）或不同数据组 | 新链首 ATS 的叶子 = `H_new(H_new(d_i) ‖ H_new(DER(旧链拼接)))` | RFC 4998 §5.1/§5.2 | `tsp.ArchiveTimeStampSequence`（扁平 `SequenceOf[ArchiveTimeStamp]`） |
| L6 证据记录信封 | 版本、全周期算法清单、cryptoInfos、加密信息、链序列 | 信封字段本身**不被时间戳覆盖**；其完整性依赖内部链接 | RFC 4998 §3.1 | `tsp.EvidenceRecord`（`tsp.py:215-222`） |
| 旁路基线 | RFC 5544 信封把文件与 `Evidence` 绑定；`tstEvidence` 是 `TimeStampAndCRL` 线性序列 | 首令牌覆盖 content（或 `DER(metaData)+content`）；其后每个覆盖前一个 `TimeStampAndCRL` | RFC 5544 §2 | `tsp.TimeStampedData`/`Evidence`/`TimeStampTokenEvidence`（`tsp.py:179-247`），元素类型有偏差（§3.2） |
| CMS 签名层时间戳 | 挂在 `SignerInfo.unsigned_attrs` 的令牌 | imprint = `H(SignerInfo.signature)`，**仅签名值** | RFC 3161 Appendix A | `CMSAttributeType.signature_time_stamp_token` → `SetOfContentInfo`（`cms.py:109`、`cms.py:1002`） |

### 2.2 标准两级 ERS 的嵌套形状

```
EvidenceRecord
├─ version INTEGER = v1
├─ digestAlgorithms SEQUENCE OF AlgorithmIdentifier   # 全周期算法并集（清单，非链接）
├─ cryptoInfos [0] Attributes OPTIONAL                 # 信任锚/证书/算法适用性说明（不受时间戳保护）
├─ encryptionInfo [1] EncryptionInfo OPTIONAL
└─ archiveTimeStampSequence  SEQUENCE OF ArchiveTimeStampChain   ← L5：多条链
   ├─ ArchiveTimeStampChain #0（时间戳续签链，链内同一 H0，如 SHA-1）
   │  ├─ ArchiveTimeStamp #0（初始）
   │  │   ├─ digestAlgorithm [0] = H0（可省略，省略则取令牌 imprint 算法）
   │  │   ├─ attributes [1] OPTIONAL
   │  │   ├─ reducedHashtree [2] = SEQUENCE OF PartialHashtree（精简 Merkle 路径）
   │  │   └─ timeStamp ContentInfo = RFC3161 TimeStampToken
   │  │        └─ SignedData ─ SignerInfo（TSA 签名）
   │  │             └─ encapContentInfo(eContentType=tst_info)
   │  │                  └─ TSTInfo.messageImprint = { H0, root0 }   ← 覆盖 L2 根
   │  └─ ArchiveTimeStamp #1（续签）
   │       └─ timeStamp T1.TSTInfo.messageImprint = { H0, H0(DER(T0 ContentInfo)) }
   │
   └─ ArchiveTimeStampChain #1（哈希树续签链，新算法 H1，如 SHA-256）
      └─ ArchiveTimeStamp #2
           ├─ digestAlgorithm [0] = H1
           ├─ reducedHashtree [2]（叶子已含跨链绑定 ha）
           └─ timeStamp T2.TSTInfo.messageImprint = { H1, root1' }
```

本仓库 `tsp.ArchiveTimeStampSequence` 的实际形状是把中间的 `ArchiveTimeStampChain` 层去掉：

```
tsp.EvidenceRecord.archive_time_stamp_sequence : SequenceOf[ tsp.ArchiveTimeStamp ]
```

这一差异的工程后果在第 3.2 节用实测数据说明。

### 2.3 RFC 5544 的平行线性链

RFC 5544 不使用 Merkle 树，而是把一个文件与一串令牌直接绑在 `TimeStampedData` 中：

```
ContentInfo { contentType = id-ct-timestampedData (1.2.840.113549.1.9.16.1.31)
              content [0] = TimeStampedData }
TimeStampedData
├─ version = v1
├─ dataUri IA5String OPTIONAL        # content 缺省时必须存在，指向外部原件
├─ metaData MetaData OPTIONAL        # hashProtected 决定元数据是否进入首令牌摘要
├─ content OCTET STRING OPTIONAL     # 原件原始字节（自包含）
└─ temporalEvidence Evidence CHOICE
   ├─ tstEvidence [0] = SEQUENCE OF TimeStampAndCRL
   │     ├─ TimeStampAndCRL #0 { timeStamp: TimeStampToken(ContentInfo), crl? }
   │     ├─ TimeStampAndCRL #1 { timeStamp: T1，其 imprint 覆盖整个 #0 元素, crl? }
   │     └─ ... 每个后续令牌覆盖前一个 TimeStampAndCRL（RFC 5544 §2 规则）
   ├─ ersEvidence [1] = EvidenceRecord（RFC 4998 两级结构）
   └─ otherEvidence [2] = { oeType OID, oeValue ANY }
```

注意 RFC 5544 §2 规定的链接粒度是**前一个 `TimeStampAndCRL` 元素**（含其 `crl`），而 RFC 4998 时间戳续签规定的链接跨度是**旧 `ArchiveTimeStamp.timeStamp` 字段的内容（即旧 TimeStampToken 的 DER）**。两者字节跨度不同，调用方不能混用。

---

## 3. 当前编码实现分析

### 3.1 实现完整且经测试覆盖的部分

**RFC 3161 核心模型完整。** `tsp.py` 定义了 `MessageImprint`（`hash_algorithm: DigestAlgorithm` + `hashed_message: OctetString`，`tsp.py:67-71`）、`TSTInfo`（version/policy/message_imprint/serial_number/gen_time/accuracy/ordering/nonce/tsa/extensions，`tsp.py:94-106`）、`TimeStampReq`（`tsp.py:109-117`）、`PKIStatusInfo`/`PKIFailureInfo`（`tsp.py:120-153`）、`TimeStampResp`（`status` + `time_stamp_token: cms.ContentInfo`，`tsp.py:156-160`）。

测试夹具 `tests/fixtures/tsp_response`（真实 GeoTrust/Thawte 2015 年令牌）可被完整导航（`tests/test_tsp.py:44-245`）：从 `TimeStampResp.time_stamp_token` → `cms.SignedData` → `encap_content_info.content.parsed` 得到 `TSTInfo`，并断言了 SHA-1 imprint（20 字节）、`gen_time=2015-06-01T18:39:55Z`、nonce 回环、`SignerInfo` 的 SHA-1 摘要算法、4 个签名属性（content_type=tst_info、signing_time、message_digest、signing_certificate）及 ESSCertID。`tests/test_tsp.py` 同时覆盖 `tsp_request`。

**CMS 承载与时间戳属性槽位完整。**

- `SignerInfo` 具有 `signed_attrs [0]` 与 `unsigned_attrs [1]`（`cms.py:605-614`）；时间戳令牌按 RFC 3161 Appendix A 放在**未签名属性**中，因此追加续签令牌不会破坏原签名的签名值与 signedAttrs 编码。
- OID `1.2.840.113549.1.9.16.2.14` 命名为 `signature_time_stamp_token`，值类型注册为 `SetOfContentInfo`（`cms.py:108-109`、`cms.py:1002`）；另有 PKCS#7 `counter_signature`（`1.2.840.113549.1.9.6` → `SignerInfos`，`cms.py:103`、`cms.py:1001`）、微软 `microsoft_time_stamp_token`（`1.3.6.1.4.1.311.3.3.1`，`cms.py:119`、`cms.py:1005`）与 `microsoft_nested_signature`（`1.3.6.1.4.1.311.2.4.1`，`cms.py:113`、`cms.py:1004`）。
- `tsp.py:302-306` 把 `tst_info`（`1.2.840.113549.1.9.16.1.4`）注册为 `EncapsulatedContentInfo` 的 `TSTInfo` 解析规格，并把 `timestamped_data`（`1.2.840.113549.1.9.16.1.31`）同时注册到 `ContentInfo` 与 `EncapsulatedContentInfo` 的 OID 规格表；`ContentType._map` 因此在 `import asn1crypto.tsp` 后具备这两个名称。

**算法注册表覆盖迁移所需的主流摘要。** `DigestAlgorithmId._map`（`algos.py:131-150`）含 md2/md5/sha1/sha224/sha256/sha384/sha512/sha512-224/sha512-256 与 SHA-3/SHAKE 家族；`DigestAlgorithm` 对 SHA-1/SHA-2 等 OID 自动补 `NULL` 参数（`algos.py:61-72`、`algos.py:153-157`）。未登记的 OID（实测国密 SM3 `1.2.156.10197.1.401`）仍可作为点分 OID 无损解析与重编码，只是没有友好名——编解码层对算法敏捷，**是否支持该哈希完全由调用方的 `hashlib`/密码库决定**（本机 `hashlib` 含 `sm3`）。

**编码保持字节稳定，适合做链链接。** 解析得到的对象保留原始 `_header`/`contents`，`dump()` 默认原样返回 `_header + contents + trailer`（`core.py:632-663`），只有修改字段或遇到不定长编码才重编码；`ParsableOctetString` 可在原始字节与解析对象间缓存（`core.py:2729-2904`）。本报告的端到端实验实测：从规范 ERS 中解析出旧令牌后重新 `dump()`，与构造时用于计算续签链接的 `T0.dump()` **逐字节相同**（45 项检查之一）。HEAD 提交修复的“二次编码平方级性能问题”正是结构化对象编码后未把 `_mutated` 复位为 `False` 导致重复脏编码（修复点见 `core.py:3705` 的 `self._mutated = False`）；对反复追加续签层再整体重编码的调用方，该修复直接相关。

**测试基线绿。** `python3 -m pytest tests/ -q` → `815 passed`。但注意：`tests/` 中没有任何 `EvidenceRecord`/`ArchiveTimeStamp`/`TimeStampedData`/`TimeStampAndCRL` 的用例（全仓 grep 仅命中 `tsp.py` 定义与 changelog 一条 `TimeStampAndCRL` 基类修正记录）；README 也只把 `asn1crypto.tsp` 标注为 RFC 3161（`readme.md:57`、`readme.md:172`）。档案层类型属于“已定义但几乎无测试、无验证逻辑”的状态。

### 3.2 两处结构性偏差的实测证据

以下实验使用仓库自带真实夹具 `tests/fixtures/tsp_response` 中的 702 字节真实 `TimeStampToken`（GeoTrust 签发，SHA-1 TSTInfo），探针脚本为分析过程临时编写，结论可按第 9 节判据复现。

#### 偏差 A：RFC 4998 的 Chain 层被压平

规范语法（RFC 4998 §5.1 与 Appendix B ASN.1 模块）：

```asn.1
ArchiveTimeStampChain    ::= SEQUENCE OF ArchiveTimeStamp
ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain
```

本仓库（`tsp.py:211-222`）：

```python
class ArchiveTimeStampSequence(SequenceOf):
    _child_spec = ArchiveTimeStamp          # 少了 Chain 这一层

class EvidenceRecord(Sequence):
    _fields = [
        ('version', Version),
        ('digest_algorithms', DigestAlgorithms),
        ('crypto_infos', Attributes, {'implicit': 0, 'optional': True}),
        ('encryption_info', EncryptionInfo, {'implicit': 1, 'optional': True}),
        ('archive_time_stamp_sequence', ArchiveTimeStampSequence),
    ]
```

实验 1（规范两级线格式 → 本库解析）：用与 RFC 语法一致的镜像类（`CanonicalChain(SequenceOf[ArchiveTimeStamp])`、`CanonicalATSS(SequenceOf[CanonicalChain])`）构造含两条链（链 0 = 2 个 ATS 的续签对，链 1 = 1 个带 SHA-512 `digestAlgorithm` 的哈希树续签 ATS）的规范 ERS（2195 字节，DER 遍历可见外层 `SEQUENCE` 下是两个 Chain `SEQUENCE`，长度 1412/721）。调用 `tsp.EvidenceRecord.load()`：

- 加载本身不抛错（所有层级都是 `SEQUENCE` 标签，ASN.1 标签层面宽容），返回的 `archive_time_stamp_sequence` 长度为 2——但这两个元素被当成了两个 `ArchiveTimeStamp`，**Chain 包装层被误吸为 ATS 字段**；
- 访问 `seq[0]["time_stamp"]["content_type"]` 抛：
  `ValueError: Error parsing asn1crypto.cms.ContentType - method should have been primitive, but constructed was found while parsing asn1crypto.cms.ContentInfo`；
- 访问 `seq[1]`（含显式 `[0] digestAlgorithm` 的链）抛：
  `... ContentType - class should have been universal, but context was found ...`。

原因与第 2.2 节形状对应：解析器把第一个 Chain 的第一个子 ATS 误当作该“伪 ATS”的 `timeStamp ContentInfo`，于是 ATS 内部的 `SEQUENCE`/`[0]` 标签被当成 `ContentInfo.content_type`（应为通用 OID `0x06`）。

实验 2（本库扁平编码 → 规范解析器）：用 `tsp.EvidenceRecord` 构造 3 个 ATS 的扁平记录（2161 字节，外层序列直接含 3 个 ATS `SEQUENCE`，长度 702/702/717），再用规范两级镜像解析：不发生硬错误，但分组被解释成“3 条 Chain、长度 `[1,1,2]`”——即每个 ATS 被当成一条 Chain，其内部字段被当成 Chain 内的 ATS，语义完全错位；任何按 RFC 4998 §5.3 进行的链接校验都会失败。

实验 3（端到端演示中的同样观察）：45 项校验全部通过的规范两级 ERS（4754 字节，含真实签名令牌与完整续签/迁移绑定），用本库 `tsp.EvidenceRecord.load()` 后沿类型化 API 导航得到同一类 `ContentType ... context was found` 错误。

**含义**：本库的 `EvidenceRecord` 类型只能可靠处理“恰好是一层 `SEQUENCE OF ArchiveTimeStamp`”的私有/简化形状；它无法区分 RFC 4998 的“链内续签（同算法）”与“跨链哈希树续签（新算法）”。而这一区分正是审阅者判断“新令牌延续了哪层证据”的结构依据。

> 公平地说：`ArchiveTimeStamp` 自身的字段建模（`digestAlgorithm [0]`、`attributes [1]`、`reducedHashtree [2]`、`timeStamp ContentInfo`，`tsp.py:202-208`）与 RFC 4998 §4.1 一致；`EvidenceRecord` 其余字段（含 `cryptoInfos [0]` 用 `x509.Attributes` 即 `SEQUENCE OF Attribute`，与 RFC 的 `CryptoInfos ::= SEQUENCE OF Attribute` 吻合）也正确。问题集中在序列的嵌套层级。

#### 偏差 B：RFC 5544 的 `TimeStampAndCRL.timeStamp` 类型错误

规范（RFC 5544 §2 与 Appendix A）：

```asn.1
TimeStampAndCRL ::= SEQUENCE {
    timeStamp   TimeStampToken,          -- 来自 RFC 3161：TimeStampToken ::= ContentInfo
    crl         CertificateList OPTIONAL
}
```

本仓库（`tsp.py:172-176`）：

```python
class TimeStampAndCRL(Sequence):
    _fields = [
        ('time_stamp', EncapsulatedContentInfo),   # 应为 cms.ContentInfo
        ('crl', CertificateList, {'optional': True}),
    ]
```

实验 1：用规范镜像（`time_stamp: cms.ContentInfo`）把夹具真实令牌包成 `TimeStampAndCRL`（706 字节，DER 显示 `SEQUENCE { OID signed_data(1.2.840.113549.1.7.2), [0] { SEQUENCE SignedData } }`），再用 `tsp.TimeStampAndCRL.load()` 解析：外层与 `content_type` 可读（=`signed_data`，因为 `ContentInfo` 与 `EncapsulatedContentInfo` 首字段都是 `ContentType` OID），但访问 `time_stamp["content"].parsed` 抛：

`ValueError: Error parsing asn1crypto.core.ParsableOctetString - method should have been primitive, but constructed was found`

因为 `EncapsulatedContentInfo.content` 是 `[0] EXPLICIT OCTET STRING`（内部应为原始 `0x04` 串，承载 TSTInfo DER），而 `ContentInfo.content` 的 `[0]` 内直接是构造的 `SignedData SEQUENCE`（`0x30`）。

实验 2：走本库构造 API，`tsp.TimeStampAndCRL({"time_stamp": <ContentInfo 实例>})` 直接抛：

`TypeError: time_stamp value must be asn1crypto.cms.EncapsulatedContentInfo, not asn1crypto.cms.ContentInfo`

即**无法用公开类型 API 生成或读取符合 RFC 5544 的 `tstEvidence` 续签链**。模块文档字符串（`tsp.py:10-13`）声称向 `cms.CMSAttribute` 增加了若干 OID/解析器，但没有任何测试覆盖该路径；1.5.0 changelog 中 “Fix `tsp.TimeStampAndCRL` to be a `core.Sequence` instead of a `core.SequenceOf`” 说明该类此前连基类都不正确。

#### 偏差 C：库不提供任何证据语义逻辑

全库不含哈希树构建/归约、链校验、imprint 比对、签名验证、证书/CRL/OCSP 校验、时间序检查（`grep` 与阅读确认）。`asn1crypto` 的定位是 “parsing and serializing ASN.1 structures”（`readme.md:3`），测试也 “require no third-party packages”。因此：

- 它能把 `ArchiveTimeStamp`/`EvidenceRecord` 的字节拆成可导航对象，也能把调用方给出的对象编码成 DER；
- 但“这个根是否等于 imprint”“这条链接的字节跨度对不对”“链内算法是否一致”“TSA 签名是否有效、证书是否可信/未吊销”“时间是否单调且续签及时”——全部是调用方责任。本报告第 9 节给出可直接落地的判据。

### 3.3 其他实现细节（审阅时需知）

- `ArchiveTimeStamp.attributes` 声明为 `x509.Attributes`（`SEQUENCE OF Attribute`，`x509.py:434-436`）加 `{'implicit': 1}`，而 RFC 4998 的 `Attributes ::= SET SIZE (1..MAX) OF Attribute`。由于 `[1]` 是隐式标签，线上外层标签统一为 context `[1] constructed (0xA1)`，SET/SEQUENCE 的内层集合标签被标签替换覆盖，**线格式兼容**；且 `SequenceOf` 保持插入顺序，恰好符合 RFC “ordering is relevant, which is why a SET is used”（RFC 4998 §4.1）对顺序保留的要求。调用方仍应按签发顺序维护这些属性。
- `Evidence` 是三分支 `Choice`，`tst_evidence/ers_evidence/other_evidence` 分别用 `implicit 0/1/2`（`tsp.py:232-237`），与 RFC 5544 `Evidence ::= CHOICE { tstEvidence [0] ..., ersEvidence [1] EvidenceRecord, otherEvidence [2] ... }` 在 IMPLICIT TAGS 模块下的编码一致。
- `CMSAttribute.values` 无固定规格，按 OID 回调解析（`cms.py:172-185`）；未知属性回退 `SetOfAny`，因此遇到库未登记的证据属性（如 RFC 4998 Appendix A 的 `id-aa-er-internal=1.2.840.113549.1.9.16.2.49`、`id-aa-er-external=...2.50`）时不会解析失败，而是保留 `Any` 原始值——这两个 OID **未在 `cms.CMSAttributeType._map` 中登记**，调用方需要自行按 OID 识别并取出 `EvidenceRecord` 字节。
- `TimeStampResp.time_stamp_token` 是**必填** `ContentInfo`（`tsp.py:159`，无 optional），与 RFC 3161 “status 为 rejection 时不得存在 token” 的语义约束不同；库不做状态条件校验，调用方需先检查 `status.status.native == 'granted'/'granted_with_mods'`（测试即如此，`test_tsp.py:57-62`）。

---

## 4. 时间戳续签如何改变证据层级与覆盖范围

### 4.1 三种“新令牌”的覆盖范围（审阅首要区分）

| 场景 | 新令牌 `messageImprint` 覆盖的字节 | 证据层级效果 | 是否延长“整份档案”的证明 |
|---|---|---|---|
| ERS 时间戳续签（同链追加 ATS） | 旧 `ArchiveTimeStamp.timeStamp`（旧 TST Token `ContentInfo`）的 DER | L3→L4 向上延长；L0–L2 原样不动；链内算法不变 | **间接但完整**：旧 ATS 已锚定原件树，新令牌担保旧令牌在新时间仍存在；沿链可回到原件 |
| RFC 5544 `tstEvidence` 追加 `TimeStampAndCRL` | 前一个 `TimeStampAndCRL` 的 DER（含其 CRL） | 平行线性链延长；首令牌仍直接覆盖 content/metadata+content | 是（首跳直接锚定原件字节，后续跳逐环回溯） |
| ERS 哈希树续签（新链） | 新树根 `root1'`，其叶子 `h'_i = H1(sort(H1(d_i), ha))`，`ha = H1(DER(所有旧 Chain 拼接))` | 新增 L5 链；用新算法重锚原件，并密码学绑定全部旧链 | 是，且完成算法迁移；旧链继续有效直到其算法/证书失效 |
| CMS `signature_time_stamp_token` 属性 | **`SignerInfo.signature` 字段的 OCTET STRING 值**（RFC 3161 App. A 明文规定） | 只延长 L-签名层（签名创建时间/抗吊销） | **否**：它不包含档案内容哈希；若要证明档案，必须另有覆盖 content/encap 整体的时间戳或 ERS |
| 并列的独立时间戳/独立 EvidenceRecord | 各自 imprint（可能是同一原件哈希，也可能是别的对象） | 互不链接的独立证据链 | 仅在调用方建立“指向同一原件”的关联后才形成冗余证明；结构本身不表达关系 |
| 无链接地往容器里塞新令牌 | 任意 | 不产生链关系；可能只是附着数据 | 否——这正是任务警告的“因结构中出现更新令牌就认定整档重新获证”的错误 |

端到端实验对 CMS 情形给出了直接证据：构造的 CMS 档案中，作者对 `signedAttrs` 的 RSA 签名有效、`messageDigest` 属性等于 `SHA256(artifact)`；而 2025 年附加的 RFC 3161 属性令牌经校验其 imprint 恰为 `SHA256(SignerInfo.signature)`，且 `!= SHA256(artifact)`，令牌自身的 TSA 签名也有效。**一个真实、有效、时间更新的令牌，覆盖的仍然只是签名字节。**

### 4.2 时间戳续签（Timestamp Renewal）的精确语义

RFC 4998 §5 指出，首个 ATS 可能因哈希算法/公钥算法变弱、TSA 证书过期或被吊销而失效；在失效前必须重新担保。时间戳续签的生成规则（§5.2）：

1. 新 `ArchiveTimeStamp` 的 `timeStamp` 中，令牌摘要必须是**旧 `ArchiveTimeStamp` 的 `timeStamp` 字段内容的哈希**；新 ATS 可以不带 `reducedHashtree`（“if the timestamp only simply covers the previous timestamp”）。
2. 新 ATS **必须追加到同一条 `ArchiveTimeStampChain`**。
3. 该链哈希树（若有）**必须沿用旧算法**，即 `ArchiveTimeStamp.digestAlgorithm` 或令牌 `TSTInfo.messageImprint.hashAlgorithm` 所指定的 H；§5.1 强制“Within an ArchiveTimeStampChain, all reducedHashtrees ... MUST use the same Hash-Algorithm”。
4. 链与序列均按时间升序排列；续签必须**及时**——RFC 5544 §5 强调每个新令牌要在前一个令牌过期/被吊销之前加入，并适时捕获 CRL（过期证书会被移出 CRL，事后无法证明未吊销）。

实验中的链 0 严格按此构造与验证：

- ATS0：`digestAlgorithm` 省略 → 算法取 TSTInfo 的 SHA-1；`reducedHashtree` 给出 4 对象树中原件叶子的精简路径；T0（2024-01-15）imprint = SHA-1 Merkle 根 `root0`，TSA 用 SHA-1/RSA 对 signedAttrs 签名（实测 `sha1_rsa` 验签通过）。
- ATS1：无哈希树；T1（2024-07-15）imprint = `SHA1(T0 ContentInfo DER)`；T1 的 CMS `SignerInfo` 摘要/签名算法已可用 SHA-256（实测 `sha256_rsa` 验签通过）——**证据树算法（SHA-1）与 TSA 签名算法（SHA-256）是两个独立槽位，可以不同代迁移**，这本身就是“算法逐渐失效”时的第一层应对：先换签名侧算法，哈希树侧仍受同链一致性约束。
- 验证端从解析后的记录重算 `SHA1(ats0["time_stamp"].dump())` 与 T1 imprint 一致，并校验 `T0.gen_time <= T1.gen_time`、旧令牌重编码字节稳定。

### 4.3 哈希树续签（Hash-Tree Renewal）与算法迁移

当**哈希树算法本身**（如 SHA-1 碰撞风险）变弱时，同链续签收不到效果（链内强制同 H），必须启动新链（RFC 4998 §5.2 步骤 1–6）：

1. 选定新安全算法 `H1`（实验为 SHA-256；独立链 B 用 SHA-512）。
2. 对仍存在的数据对象重新计算 `h(i) = H1(d(i))`。
3. 计算 `atsc(i)`：**所有旧 `ArchiveTimeStampChain` 按时间顺序的 DER 拼接**（规范特别注明 “The ArchiveTimeStampChains used are DER encoded, i.e., they contain sequence and length tags”）；令 `ha(i) = H1(atsc(i))`。实验中旧序列只有链 0，故 `ha = SHA256(DER(Chain0))`；`Chain0` 含 ATS0+ATS1 两个完整令牌，其 DER 为 3066 字节。
4. 每个对象生成新叶子 `h(i)' = H1(二进制排序拼接(h(i), ha(i)))`（单文档组即 `H1(sort(H1(d_i), ha))`）。
5. 用 `h(i)'` 作为新树的文档哈希构建新 Merkle 树并归约；新链首 ATS 的第一个哈希列表应只含 `h(i)'`。
6. 创建只含新 ATS 的新 `ArchiveTimeStampChain`，追加到 `ArchiveTimeStampSequence`。

验证判据（RFC 4998 §5.3 第 3 条）对应为：新链首 ATS 的首个 `PartialHashtree` 必须包含 `H1(sort(H1(d_i), H1(DER(所有更旧链))))`；且新 ATS 的时间必须早于旧链最后一个 ATS 失效的时点。实验中全部重建成功（`ha_re == ha`、`l0_re == leaves1_renewed[0]`、新树折叠根等于 T2 imprint、时间序 `2024-07-15 <= 2025-02-15`）。

**迁移对覆盖范围的影响**：

- 原件字节 `d_i` 从未被修改，L0 保真锚点不变；变化的是“用什么算法表达对原件的摘要”以及“新链如何证明自己继承了旧链”。
- 新链的摘要覆盖**新树根**，而新树叶子在数学上把三件事绑定：原件新哈希 `H1(d_i)`、旧链整体的新算法哈希 `ha`、以及排序拼接规则。因此一次哈希树续签同时完成了算法升级与历史链封存。
- `EvidenceRecord.digestAlgorithms` 是“档案周期内用过的全部哈希算法的并集”（RFC 4998 §3.1：“the union of all digestAlgorithm values from the ArchiveTimestamps”），与顺序无关；实验记录为 `['sha1','sha256']`。它是**清单/声明**，不是链接结构；真正的算法约束在各 ATS 的 `digestAlgorithm` 与各令牌 imprint 中。

### 4.4 RFC 5544 信封的续签规则（另一条平行路线）

RFC 5544 §2 为 `tstEvidence` 规定了更简单的线性链接（本仓库类型外壳存在但元素类型有偏差，§3.2-B）：

- 无 `metaData` 或 `hashProtected=FALSE`：**第一个**令牌覆盖 `content` 的值字节；`content` 缺省时覆盖经 `dataUri` 取回的文件字节（“computed as though the content field were present”）。
- `metaData` 存在且 `hashProtected=TRUE`：首令牌覆盖 `DER(metaData) ‖ content 值字节` 的拼接——元数据因此也受完整性保护（但 RFC §5 提醒：哈希保护只证明元数据未被篡改，不证明其内容在创建时正确）。
- **第二个**令牌覆盖**第一个 `TimeStampAndCRL` 元素**；其后每个覆盖前一个元素。
- §4.3 的续签操作：先完整验证现有结构 → 取最后一个 `TimeStampAndCRL` 中令牌对应 TSA 证书的最新 CRL 存入该元素（必要时等待更新的 CRL）→ 新建元素，令新令牌覆盖**前一个令牌/元素** → 追加到序列末尾。
- §5 明确：可通过反复“给时间戳再加时间戳”无限延长首个令牌的有效期，但每次追加必须及时；CRL 要在追加时（或更晚以覆盖最后一刻吊销）捕获保存。

这条路线与 ERS 链的关键差异：它没有哈希树、没有算法迁移专用的新链概念——算法迁移只能体现为“新一代令牌选用更强哈希”，但由于每个新链接只覆盖前一个 `TimeStampAndCRL` 的 DER，而旧元素内部仍含旧算法令牌，迁移后的验证仍需逐环使用各环自己的算法；结构上无法像 ERS 那样用新树一次性重锚全部原件对象并绑定全部旧链。

### 4.5 CMS 签名时间戳属性的覆盖范围（最容易被误读的路径）

RFC 3161 Appendix A（`rfc3161.txt:1063-1100`）定义 `id-aa-timeStampToken (1.2.840.113549.1.9.16.2.14)` 时明确：

> The value of messageImprint field within TimeStampToken shall be a hash of the value of signature field within SignerInfo for the signedData being time-stamped.

即该属性令牌的 imprint 是 `SignerInfo.signature`（签名字节串，不是 signedAttrs、不是 TSTInfo、更不是档案 content）的哈希。它的用途是证明“签名在某时刻已存在”，服务于签名证书吊销前后的责任判定（RFC 3161 Appendix B）。在本仓库中这条路径的编解码与构造均被实验证明可用（演示第 5/8 节），但审阅时必须把它标注为**签名层证据**；若档案本身是未签名文件或需要证明整份档案（含所有签名、附件）的存在，应使用 ERS/RFC 5544 或对整个 CMS 对象（按 RFC 4998 Appendix A 的选择方法）另建证据记录。

---

## 5. 哈希树与摘要覆盖范围的验证模型

### 5.1 三个不可混淆的算法槽位

一个档案时间戳令牌内部同时存在三个独立的算法选择，迁移分析必须分别追踪：

| 槽位 | 位置 | 覆盖对象 | 老化后果 |
|---|---|---|---|
| 树/数据摘要算法 H | `ArchiveTimeStamp.digestAlgorithm [0]`；省略时必须等于 `TSTInfo.messageImprint.hashAlgorithm`（RFC 4998 §4.1、§4.2 步骤 5） | 数据对象叶子、Merkle 节点、根 | 变弱 → 必须哈希树续签、开新链 |
| CMS 摘要算法 | `SignerInfo.digest_algorithm`（`cms.py:609`）；其 `message_digest` 属性 = `H_cms(DER(TSTInfo))` | TSTInfo eContent 的 DER | 可在不影响证据树的情况下随新令牌升级（实验 T1：树 SHA-1、CMS 摘要 SHA-256） |
| TSA 签名算法 | `SignerInfo.signature_algorithm`（如 `sha1_rsa`/`sha256_rsa`/`sha512_rsa`）+ TSA 证书密钥 | 重编码为 SET 的 `signedAttrs`（含 content_type/message_digest/signing_time/ESSCertID） | 变弱或证书到期/吊销 → 时间戳续签（新令牌用新签名算法/新 TSA） |

外加 `EvidenceRecord.digestAlgorithms` 仅为 H 的全周期并集清单；`ESSCertIDv2.hash_algorithm` 默认 SHA-256（`tsp.py:279-284`）是 TSA 签名证书标识的摘要，又是第四个独立用途。

一致性硬判据（RFC 4998 §4.3 步骤 4）：树根值必须等于 `TSTInfo.messageImprint.hashedMessage`，且树算法必须与 `messageImprint.hashAlgorithm` 一致；若 `ArchiveTimeStamp.digestAlgorithm` 显式出现，它必须同时是建树算法并与 imprint 算法对应。实验中 ATS0 省略该字段时按 imprint=SHA-1 验证，ATS2 显式声明 SHA-256 并与 imprint 一致。

### 5.2 精简哈希树（reducedHashtree）的折叠验证

RFC 4998 的 `reducedHashtree` 是 `SEQUENCE OF PartialHashtree`，每个 `PartialHashtree` 是 `SEQUENCE OF OCTET STRING`。按 §4.2/§4.3 与 Figure 2/3 的示例，沿某个数据对象的验证折叠规则为（本报告参考实现已验证）：

1. 用 ATS 声明的 H 计算目标数据对象摘要 `h = H(d)`，在**第一个** `PartialHashtree`（叶子层同父亲的全部兄弟哈希，含目标叶子本身，按二进制升序排列）中查找 `h`；找不到即失败。
2. 将第一个列表的哈希按二进制升序拼接后哈希，得到父节点 `P1`。
3. 对后续每个 `PartialHashtree`：该列表只包含**上一级父节点的兄弟集合**（父节点本身不存储，“The father nodes themselves are not saved in the hash lists -- they are computable”）；将 `P_k` 与该列表合并、二进制排序、拼接、哈希得 `P_{k+1}`。
4. 折叠到最后得到根 `R`，必须等于令牌 imprint；算法必须与 imprint 算法一致。
5. 若 `reducedHashtree` 整个省略，则该 ATS 只是普通时间戳，直接覆盖单个对象（或前一层令牌），不存在树折叠。

实验用 4 叶子平衡二叉树（RFC 的有序 Merkle 树允许成对分组；规范示例含 2/3 子节点混合分组）验证了上述折叠，并做了篡改对照：改动原件 1 个字节后重算叶子与路径，折叠根与锚定根不同，校验失败。

审阅实操含义：验证器不能只比对“叶子在第一个列表里”，必须完成整链折叠；也不能假设每个 `PartialHashtree` 都含路径节点本身——只有第一个列表含目标叶子。

### 5.3 链接字节跨度与 DER 稳定性

所有续签链接都是对**确定编码字节**取摘要，因此调用方必须固定并跨签发/验证两侧一致地使用以下跨度之一（本报告将其列为调用方契约，库不强制）：

- ERS 时间戳续签：`DER(旧 ArchiveTimeStamp.timeStamp)`——即旧 `cms.ContentInfo`（TimeStampToken）的完整 DER（含其外层 SEQUENCE 与 `[0]`）。实验采用此跨度并验证解析后重 dump 字节稳定。
- ERS 哈希树续签跨链绑定：`concat_{j<ci}(DER(ArchiveTimeStampChain_j))`（各旧 Chain 的 DER 拼接；规范措辞为 “encoded ArchiveTimeStampSequence, the concatenation of all previous Archive Timestamp Chains”，并强调 Chain 是含 sequence/length tags 的 DER）。
- RFC 5544 链：`DER(前一个 TimeStampAndCRL)`（含可选 CRL 字段）；首跳为 content 值字节或 `DER(metaData) ‖ content`。
- CMS 签名属性：`SignerInfo.signature` 的 OCTET STRING 值（RFC 3161 App. A）。

`asn1crypto` 解析-重编码在输入为 DER 且未修改时保持原字节（§3.1），但调用方仍应：优先保存原始线格式文件并在验证时对**原始切片**取哈希；若必须经对象重编码，使用 `.dump()`（不要 `force=True`）并先验证重编码与原字节一致；对 BER/不定长输入先规范化；注意修改任何字段（如追加 unsigned 属性、替换 CRL）都会改变外层编码，RFC 4998 Appendix A 对 CMS 内嵌 EvidenceRecord 场景规定了特殊的“移除属性后再算 CMS 整体哈希”规则（§7.4）。

---

## 6. 现有结构能表达哪些存证链：能力判定

| 存证链形态 | 本快照是否可表达/可互操作 | 依据与限制 |
|---|---|---|
| 对任意摘要的单层 RFC 3161 时间戳（请求/响应/令牌解析与构造） | ✅ 完整 | `tsp.py` 全部 TSP 类型 + 真实夹具测试；端到端自建真实签名令牌 45 项校验通过 |
| 单个 `ArchiveTimeStamp` + Merkle 精简树 + RFC3161 令牌 | ✅ 类型可表达；树构造/折叠需调用方实现 | `ArchiveTimeStamp`/`PartialHashtree(s)` 字段与 RFC 4998 §4 一致；演示已用库类型构造并解析 |
| CMS 签名 + `signature_time_stamp_token` 给**签名层**续签 | ✅ 类型与编解码完整、实测通过 | `cms.py:109/1002`；演示验证了属性令牌 imprint=签名值且 TSA 签名有效 |
| CMS `counter_signature` / 微软时间戳/嵌套签名属性链 | ✅ 槽位类型已注册（`cms.py:1001/1004/1005`） | 库只编解码；计数器签名语义与验证由调用方/上层库完成 |
| RFC 5544 `TimeStampedData` 外壳 + `tstEvidence` 线性续签链 | ⚠️ 外壳与 Choice 可编解码，但元素类型错误导致**真实令牌无法走 API 构造/导航** | `TimeStampAndCRL.time_stamp` 误为 `EncapsulatedContentInfo`（§3.2-B）；需自定义正确镜像类型或字节级适配 |
| RFC 4998 标准两级链：同链时间戳续签（同 H） | ❌ 原生类型不支持 Chain 层；规范记录被本库误解析，本库扁平输出不符合两级线格式 | `tsp.py:211-212`（§3.2-A，三组实验）；可用镜像类型完整实现（演示即范本） |
| RFC 4998 哈希树续签 + 摘要算法迁移（新链 + 跨链绑定） | ❌ 同上；但全部密码学/树语义可在库外实现并与库的 ATS/令牌类型组合 | 演示用镜像 `CanonicalChain/CanonicalATSS/CanonicalEvidenceRecord` + 库的 `tsp.ArchiveTimeStamp`/`tsp.TSTInfo`/CMS 完成全链路 |
| 多条独立证据链并存（多 TSA/多算法冗余） | ✅ 结构上可放多个独立 `EvidenceRecord`/令牌；关联需调用方维护 | 演示构建了 TSA-A 的 sha1→sha256 迁移记录与 TSA-B 的 sha512 独立记录，各自验签/折叠通过、TSA 公钥不同 |
| ERS 扩展：`cryptoInfos`/`encryptionInfo`/`attributes`/`OtherEvidence` | ✅ 类型存在（`tsp.py:163-191、225-229`） | `cryptoInfos` 内容不受时间戳保护，其信任与算法适用性需独立验证（RFC 4998 §3.1） |
| CMS 内嵌 ERS 属性（`id-aa-er-internal/external` OID 49/50） | ⚠️ 可作为未知属性以 `Any` 保留字节，但 OID 未登记、无移除/重算逻辑 | 需调用方识别 OID、提取 `EvidenceRecord`、按 RFC 4998 Appendix A 处理属性移除 |
| 国密 SM3 等未登记摘要 | ✅ OID 透传编解码；哈希计算靠调用方 | `algos.py:131-150` 无 SM3 名；实测 OID 往返无损，`hashlib` 支持 sm3 |

**总判断**：当前代码是一个**合格的 RFC 3161/CMS 编解码层**和一个**“半个” ERS/RFC 5544 类型骨架**。它足以支撑“单令牌 + CMS 签名时间戳”的常见续签；对于任务描述的“长期存证、原算法失效后续签、审阅者需辨认新令牌延续哪层证据”的完整场景，**链层级的表达与互操作必须由调用方补齐**（自定义 Chain/正确 TimeStampToken 镜像、链管理与验证器），或者推动上游修正 `tsp.py` 的两处类型模型并补充测试。

---

## 7. 仍需由调用方维持的关联与不变量

以下关系在 ASN.1 类型中部分有位置、但**没有任何代码强制或验证**，是接入方的责任清单：

1. **原件 ↔ 证据记录的身份与字节关联**
   - 自包含：`TimeStampedData.content` 或 CMS encap content 持有原件字节时，仍需确认内容未被剥离/替换（验证时对取出的字节重算叶子）。
   - 外部引用：`dataUri`/外部归档路径必须稳定或有迁移台账；URI 可检索性、访问控制、迁移后旧 URI 与新位置的映射需调用方维护。RFC 5544 允许“content 缺省时按 content 存在同样计算摘要”，即外部文件的字节必须与首令牌 imprint 锚定的字节完全一致。
   - 数据对象组的“选择方法”（selection method，RFC 4998 Appendix A）：到底哈希的是整个 CMS 对象（含/不含 ER 属性）、CMS 与内容分离的多个对象、还是档案包内的一组文件——必须在签发策略中固定并在验证时复现同一选择。

2. **每一跳链接的字节跨度约定**（§5.3）：用旧 Token DER、旧 `TimeStampAndCRL` DER、还是旧 Chain 拼接 DER；是否包含 CRL/属性；排序与拼接规则。签发器与验证器必须是同一约定；建议在档案元数据/策略中记录该约定版本。

3. **链顺序与时间不变量**：链内/序列内按 `TSTInfo.gen_time` 升序（注意 `accuracy` 给出的时间误差带）；续签发生在前层证书到期/吊销之前；跨链时新链首 ATS 时间早于旧链最后 ATS 失效时点。库不比较时间。

4. **哈希树参数一致性**：叶子定义（对哪些字节、用哪个 H）、分组方式、二进制排序方向、拼接方式、内节点是否补数据、精简路径的列表边界；验证器必须与签发器同构（本报告 §5.2 的折叠规则可作参考实现基线）。

5. **算法策略与敏捷性台账**：维护各算法在各时点的安全性判定（RFC 4998 `cryptoInfos` 可放“RSA-1024 有效至 2008、SHA-1 有效至 2010”之类说明，但明确“not protected within any timestamp”，需独立来源验证）；执行“同链同 H”约束；在算法失效前完成哈希树续签；优先选择不同哈希算法与不同 TSA 的冗余链（RFC 4998 §7 建议至少两条带不同哈希算法、不同 TSA、不同签名算法的冗余 EvidenceRecord，并由集中 LTA 管理）。

6. **TSA 信任与证据状态**：TSA 签名证书链、`extendedKeyUsage=timeStamping (1.3.6.1.5.5.7.3.8)`、证书有效期与信任锚；令牌内嵌证书（`SignedData.certificates`）与 CRL（`SignedData.crls` 或 `TimeStampAndCRL.crl`）/OCSP（可作 unsigned 属性，RFC 3126）的保存；**CRL 必须在续签时点附近捕获存档**，因为过期证书会从当前 CRL 移除。库只解析这些字段，不做路径验证与吊销检查。

7. **CMS 内嵌 ERS 的重算规则**（RFC 4998 Appendix A）：若 ER 放在首个签名的 unsigned 属性 `id-aa-er-internal/external`：
   - 验证唯一 ER 时，对**移除该 ER 属性后**的 CMS 对象整体算哈希，且“长度字段相应调整，除此之外现有编码不得修改”；
   - 多个 ER 按时间顺序出现时，验证第 1 个需移除**所有** ER；验证第 n 个时保留前 n-1 个属性——第 n 个 ER 证明“含前 n 个属性的 CMS 在该时点已存在”，第 n+1 个再证明这一状态。本仓库没有属性移除/重编码辅助，调用方需自行在 DER 层操作并保证除属性移除外字节不变。

8. **多条独立链的同一身份关联**：多个 EvidenceRecord/TSA 链可能覆盖同一原件组，也可能覆盖不同子集；调用方需要档案级标识（如档案号 + 内容哈希清单）把链与原件绑定，并在审阅界面呈现“哪条链覆盖哪层、各自的最新有效令牌是什么”。

9. **存储与完整性**：EvidenceRecord 可与原件分开存储（RFC 4998 §3），分离存储时记录的存放位置、备份、防篡改与访问审计由调用方负责；证据记录自身的长期保存也需要续签（“After the renewal, always only the last ArchiveTimeStamp and the algorithms and timestamps used by it must be watched”，RFC 4998 §5）。

10. **编码卫生**：优先 DER；跨系统交换时确认对端是否按 RFC 4998 两级语法/ RFC 5544 正确类型编码；对本快照的两处类型偏差，若直接用库类型产出“扁平 ERS”或“EncapsulatedContentInfo 形态的 TimeStampAndCRL”，需评估与严格标准实现的互操作风险（第 8 节）。

---

## 8. 接入取舍

### 8.1 路线 A：CMS 签名时间戳属性（改动最小，覆盖签名层）

- 适用：档案本身是 CMS SignedData（或可封装为 CMS），需求是证明签名时间、支撑证书吊销判定；续签表现为在 `SignerInfo.unsigned_attrs` 追加新的 `signature_time_stamp_token`（可多个，形成对签名值的多代时间戳）。
- 本库支持度：**最高**。类型注册、OID、`SetOfContentInfo` 解析、与 signedAttrs 隔离（追加 unsigned 属性不影响作者签名）均可用；实验已验证构造→编码→解析→验签全路径，且全量测试绿。
- 代价/边界：令牌 imprint 只覆盖 `SignerInfo.signature`；**不能据此声称整份档案内容被时间戳证明**（尽管 CMS 的 `messageDigest` 属性覆盖内容且作者签名有效时，签名层证据可间接绑定内容——但这依赖作者签名验证与签名策略，不是时间戳属性本身的覆盖范围）。多代续签的链关系（新令牌是否覆盖旧时间戳属性）在 CMS 属性模型中没有标准链语义，需调用方自行管理顺序与关联；微软系 `1.3.6.1.4.1.311.3.3.1` 与 RFC OID 并存时注意对端识别差异（`cms.py:112-119` 注释记录了该 OID 的历史歧义）。

### 8.2 路线 B：RFC 5544 TimeStampedData（单文件绑定 + 线性续签，需小适配）

- 适用：档案是任意格式文件（未必签名），希望用一个标准信封把原件与一串时间戳绑在一起，并按 RFC 5544 §4.3 追加续签。
- 接入要点：保留库的 `TimeStampedData`/`MetaData`/`Evidence`/`TimeStampTokenEvidence` 外壳与 OID 注册，但**用镜像类型替换有偏差的元素类型**。最小适配模式（本报告探针已验证）：

  ```python
  from asn1crypto import core, tsp, cms
  from asn1crypto.crl import CertificateList

  class TimeStampAndCRL2(core.Sequence):   # 规范类型：timeStamp 是 ContentInfo
      _fields = [
          ('time_stamp', cms.ContentInfo),
          ('crl', CertificateList, {'optional': True}),
      ]

  # 解析存量 RFC5544：
  #   outer = cms.ContentInfo.load(blob)          # contentType = timestamped_data
  #   tsd   = outer['content']                    # 库已注册 -> tsp.TimeStampedData
  #   但 tst_evidence 内的元素仍按 tsp.TimeStampAndCRL 误类型解析；
  #   稳妥做法是对 temporalEvidence 的 [0] 线格式用自定义镜像整段解析，
  #   或直接用 TimeStampAndCRL2.load(每个元素的 DER)。
  ```

  若要**构造**完全规范的 RFC 5544 信封，建议连 `Evidence`/`TimeStampTokenEvidence` 一起用镜像类声明（`SequenceOf[TimeStampAndCRL2]` + 与 `tsp.Evidence` 相同的隐式标签 Choice），再把整个 `TimeStampedData2` 作为 `cms.ContentInfo(content_type='timestamped_data')` 的 content；库的 OID 注册保证外层识别。实验中镜像 `CanonicalTSACRL` 成功解析真实令牌并取回 `cms.SignedData`。
- 原件保真取舍：优先 `content` 内嵌原件（自包含、无 URI 失效问题，代价是体积与每次重编码；续签只追加证据不重写 content）；大文件用 `dataUri` 外部引用 + 哈希锚定，并把 URI 迁移纳入运维。`metaData.hashProtected=TRUE` 可把文件名/媒体类型等元数据纳入首跳摘要，但需知其不证明元数据真实性。
- 算法迁移：线性链各环可用不同算法；验证器按每环 `TSTInfo` 自带算法计算链接。与 ERS 相比缺少批量树与跨链重锚能力。

### 8.3 路线 C：RFC 4998 ERS 完整模型（长期归档、哈希树、算法迁移、多链冗余，推荐用于题述场景）

- 适用：长期存证（数十年）、批量/分组档案、需要在 SHA-1 等算法失效后做哈希树续签、需要多 TSA 冗余、审阅者必须能区分续签层级。
- 接入要点：
  1. **用带 Chain 层的镜像 ERS 类型**（本报告演示的 `CanonicalChain/CanonicalATSS/CanonicalEvidenceRecord` 即经实测的最小范本；其 ATS 直接复用 `tsp.ArchiveTimeStamp`，令牌复用 `cms.ContentInfo`），或在本仓库上游修复 `ArchiveTimeStampSequence` 为 `SequenceOf[ArchiveTimeStampChain]` 后升级依赖；不要用当前 `tsp.EvidenceRecord` 的扁平输出与严格 ERS 对端互通。
  2. 签发侧实现：数据对象收集 → 建树/归约（§5.2 规则）→ 向 TSA 请求根摘要（请求中哈希算法与树算法一致，或用 ATS `digestAlgorithm` 显式声明）→ 组装 ATS/Chain；续签时区分时间戳续签（同链同 H，覆盖旧 Token DER）与哈希树续签（新链新 H + `ha` 绑定）。
  3. 验证侧实现第 9 节判据清单；TSA 验签与证书状态可用 `cryptography`/`oscrypto` 等库完成（asn1crypto 只提供结构）。
  4. 证据存储：建议同时保存 ERS DER、各 TSA 证书与当时 CRL/OCSP、原件或其可信存储位置；RFC 4998 §7 建议至少两条独立冗余记录（不同 H、不同 TSA、不同签名算法）。
- 代价：集成复杂度最高；需要自行维护链状态机与算法生命周期策略。收益是标准语义完整、互操作面最广（ETSI CAdES/ERS 生态、LTA 服务均基于 RFC 4998/ETSI EN 319 122 系列）。

### 8.4 路线 D：库仅作 TSP 编解码，链关联放在调用方自有证据模型

- 适用：已有档案管理系统/区块链/自定义证据库，希望证据关系在自有模型中显式表达（例如数据库中维护 `archive_id → artifact_hash → timestamp_token_id → renewal_of_token_id` 的边）。
- 做法：只用 `tsp.TimeStampReq/Resp/TSTInfo` 与 `cms.ContentInfo/SignedData` 的编解码（这是本库测试最充分的部分）；每个续签令牌作为独立对象存储，链接关系由调用方在外部计算并校验（甚至把链接摘要写入自有链）。
- 取舍：最灵活、不受本库 ERS 类型偏差影响；但证据自描述性弱——脱离调用方系统后，外部审阅者无法仅靠文件还原链关系，需要附带关系说明或采用标准容器。

### 8.5 多条独立证据链并存的接入取舍

- **并存的两种含义**：(a) 同一标准记录内的多条 `ArchiveTimeStampChain`（RFC 4998 序列，其中哈希树续签链与旧链有密码学绑定）；(b) 多个**互相独立**的 EvidenceRecord/TimeStampedData/CMS 时间戳（不同 TSA、不同密钥、不同算法），彼此无结构链接。
- 推荐策略（与 RFC 4998 §7 一致）：对高价值档案维护 (b) 类冗余——例如链 A 用 TSA-A + SHA-256 树 + RSA-PSS/ECDSA，链 B 用 TSA-B + SHA-512/SHA-3 + 另一签名算法；两条链都锚定同一组原件哈希。接入时：
  - 每条链**独立执行完整验证**（各自的树折叠、链接、TSA 信任与吊销）；
  - 在调用方档案台账中用统一的 `artifact_fingerprint`（建议同时记录多种算法的原件哈希，如 SHA-256 与 SHA-512）把多条链关联到同一档案；
  - 不要把多条独立链误建模为一条续签链——它们之间没有“后令牌覆盖前层”的关系，时间上的先后不构成密码学链接；
  - 若希望独立链之间也有防篡改绑定，可在后续哈希树续签中把其他链的 DER 纳入 `ha`（即把它们当作“旧链”处理），但这会把“独立冗余”转化为“同一 ERS 序列内的链”，需权衡故障隔离（一个 TSA/记录损坏不应拖垮全部证据）。
- 审阅呈现建议：以“证据树/链视图”展示每个令牌的覆盖对象与算法，而不是只列时间戳列表；对每个新令牌标注其 `messageImprint` 对应的字节跨度与上一跳。

### 8.6 原件保真的接入判据

- 保真的最低要求：验证时取得的原件字节与首跳（或 ERS 首链首 ATS）叶子所哈希的字节**逐字节一致**；任何格式转换、压缩、重编码都改变字节，若必须转换，应把转换后的规范形态作为新数据对象重新入链（哈希树续签或新证据记录），并保留原始字节与转换说明。
- 内嵌 content 路径：从容器取出的 `content` OCTET STRING 值即原件（注意 `TimeStampedData.content` 是直接 `OctetString`，而 CMS encap content 经过 `ParsableOctetString`，取原始字节用 `.__bytes__()`/`contents`，不要用已解析对象的 `.native`）。
- 外部 URI 路径：解析 URI 取回字节后先算哈希比对；URI 重定向、镜像替换需通过台账与多副本哈希核对。
- 元数据：`hashProtected=TRUE` 时元数据 DER 也在首跳覆盖内，元数据变更会导致首令牌验证失败；`hashProtected=FALSE` 时元数据只是辅助信息。

---

## 9. 审阅与验证判据清单（可直接执行）

以下判据按验证顺序组织；本报告的参考实现（临时探针脚本，运行结果 45/45 通过）覆盖了其中带 ★ 的计算项。

**A. 容器与语法层**

1. 外层 `ContentInfo.contentType` 符合预期（`signed_data` / `timestamped_data`）；`TimeStampResp.status.status` 为 granted 类且成功时存在 `time_stamp_token`。
2. 用**与线格式匹配的类型**解析：RFC 4998 记录必须按两级 `SEQUENCE OF Chain → SEQUENCE OF ATS` 解析（本快照需镜像类型，§3.2-A）；RFC 5544 `tstEvidence` 的 `TimeStampAndCRL.timeStamp` 必须按 `ContentInfo` 解析（本快照需镜像类型，§3.2-B）。
3. DER 基本合法性：长度、标签、无尾随数据（`load(..., strict=True)` 可辅助）；记录中各 OID 可识别，未登记 OID 不代表无效。

**B. 单令牌有效性层（每个 TimeStampToken 都要做）** ★

4. 令牌是 CMS `SignedData`，`encap_content_info.content_type == tst_info`，其 eContent 可解析为 `TSTInfo`。
5. `TSTInfo.messageImprint.hashAlgorithm` 与 `hashedMessage` 长度/算法自洽；记录 `gen_time`、`serial_number`、`policy`、`nonce`（请求-响应 nonce 回环核对，夹具测试示范）。
6. CMS `SignerInfo`：用 `digest_algorithm` 对 eContent 原始 DER 重算，与 signedAttrs 的 `message_digest` 属性一致；`content_type` 属性值为 `tst_info`。
7. 用 TSA 证书公钥验证 `SignerInfo.signature`：签名输入是 signedAttrs 的 **SET DER**（把隐式 `[0]` 字段内容按 `0x31` + DER 长度重包；直接对 `si['signed_attrs'].dump()` 在已解析对象上可能带上下文标签，需按内容重包——演示验证器即如此实现并通过 SHA-1/SHA-256/SHA-512 三种 `sha*_rsa` 验签）。
8. 校验 TSA 证书链/有效期/EKU timeStamping/密钥用途；检查签发时点的 CRL/OCSP 状态及存档证据（`TimeStampAndCRL.crl`、`SignedData.crls`、OCSP 属性）。

**C. 覆盖范围与哈希树层** ★

9. 对每个被证明的数据对象 `d_i`，用 ATS 实际树算法 H（`digestAlgorithm` 缺省取 imprint 算法）计算 `h_i = H(d_i)`。
10. 若有 `reducedHashtree`：确认 `h_i` 在第一个 `PartialHashtree` 中；按 §5.2 折叠至根 `R`；要求 `R == TSTInfo.messageImprint.hashedMessage` 且 H 与 `messageImprint.hashAlgorithm` 一致（ATS 显式 `digestAlgorithm` 还须三者一致）。
11. 无 `reducedHashtree` 的 ATS：其 imprint 必须等于其声明覆盖对象的摘要（单个数据对象、前一令牌 DER、或前一 `TimeStampAndCRL` DER——按该层的续签类型确定，见 D）。
12. 篡改/替换任一原件字节应使步骤 9–10 失败（阴性对照，演示已验证）。

**D. 链链接与续签层级层** ★

13. **时间戳续签链内**（同一 Chain 的相邻 ATS）：后一个 ATS 令牌 imprint == `H_chain(DER(前一个 ATS.timeStamp))`（采用 §5.3 约定时）；链内所有 ATS 的树算法相同（RFC MUST）；`gen_time` 单调递增且续签在前层证书/算法失效前。
14. **哈希树续签**（新 Chain 的首 ATS）：用新 H 重算所有数据对象叶子；`ha = H_new(concat(DER(所有更旧 Chain)))`；新叶子 `h'_i = H_new(sort_concat(H_new(d_i), ha))`；新链精简树折叠根等于新令牌 imprint；新 ATS 时间早于旧链最后 ATS 失效时点。
15. 跨链绑定的字节跨度必须能从**解析后的记录**重新生成且与签发时一致（优先对原始线格式切片；本库解析重 dump 字节稳定性已实测）。
16. RFC 5544 `tstEvidence`：首元素按 §4.4 规则核对 content/metaData 拼接；第 k≥2 个令牌 imprint == `H(DER(第 k-1 个 TimeStampAndCRL))`；每个元素的 CRL 与该环 TSA 证书状态匹配。
17. CMS 签名时间戳属性：`imprint == H(SignerInfo.signature)`（仅签名层）；若审阅目标是整档，继续检查 CMS `messageDigest`/作者签名或外层 ERS 是否另有覆盖 content 的证据。

**E. 记录级与多链层**

18. `EvidenceRecord.digestAlgorithms` 等于各 ATS 实际使用算法的并集（演示记录 `{sha1, sha256}` 核对通过）。
19. `cryptoInfos`/`attributes` 中的策略与算法适用性声明需独立核验，不能因其在记录内而被当作受保护事实。
20. 多条独立证据链：对每条链分别执行 B–D；用档案指纹台账确认它们锚定同一原件集合；核对各链 TSA/算法/密钥的独立性（演示中两条链 TSA 公钥不同、算法分别为 sha1→sha256 迁移与 sha512）。
21. CMS 内嵌 ERS 属性场景：按 RFC 4998 Appendix A 的“移除属性后重算 CMS 整体哈希、调整长度、其余编码不变”规则验证；多个 ER 的保留/移除次序正确。
22. 最终有效性：验证执行时点上，**最后一个（最近）ATS 的令牌与 TSA 证书仍有效**（RFC 4998 §5.3：“the last Archive Timestamp has to be valid at the time the verification is performed”）；历史层的有效性由后续链与存档 CRL 支撑。

**F. 审阅结论的表述纪律**

23. 报告证据结论时必须写明：某个新令牌**具体覆盖哪一字节跨度、使用什么算法、属于哪条链的哪一跳**；不得仅凭“结构中存在 2025 年的有效时间戳”表述“档案于 2025 年重新获证”。正确表述是例如：“2025-02-15 的 ATS2 以 SHA-256 新树根为 imprint，其叶子通过 `ha=SHA256(DER(Chain0))` 绑定 2024 年的 SHA-1 续签链，而 Chain0 的 ATS0 锚定原件的 SHA-1 Merkle 根；因此原件存在性可回溯至 2024-01-15，且算法迁移链完整。”

---

## 10. 实证验证摘要

分析过程中在工作区 `.analysis/` 下使用临时脚本完成了三类实验（脚本与下载的 RFC 文本为分析脚手架，不属库代码；结论已全部固化于本报告）：

1. **全量回归**：`python3 -m pytest tests/ -q` → `815 passed in 4.91s`。
2. **结构互操作探针**（真实 `tests/fixtures/tsp_response` 令牌）：
   - 规范两级 ERS（2195 B）经 `tsp.EvidenceRecord.load()` 后类型化导航失败，异常为 `ContentType ... constructed/context was found`；
   - 本库扁平 ERS（2161 B）经规范两级镜像解析被错分为 `[1,1,2]` 条链；
   - 规范 RFC 5544 `TimeStampAndCRL`（706 B）经 `tsp.TimeStampAndCRL.load()` 后访问 `content.parsed` 抛 `ParsableOctetString ... constructed was found`；
   - 本库 API 以 `ContentInfo` 构造 `TimeStampAndCRL` 被类型检查拒绝（`TypeError`）；
   - SM3 OID `1.2.156.10197.1.401` 可往返编解码但无友好名；`import asn1crypto.tsp` 后两个时间戳内容 OID 名称注册生效。
3. **端到端参考链**（`cryptography` 50.0.2 生成真实 RSA-2048 TSA/作者密钥与自签证书，`hashlib` 提供 SHA-1/256/512）：
   - 4 对象档案组（含 42 字节原件）；TSA-A 链 0：SHA-1 四叶 Merkle 树 + 精简路径，T0（2024-01-15，`sha1_rsa` 签名）锚定根；ATS1（2024-07-15）以 `SHA1(DER(T0))` 为 imprint，T1 用 `sha256_rsa` 签名——同链算法一致而签名侧迁移；
   - 链 1：SHA-256 哈希树续签，`ha=SHA256(DER(Chain0))`（Chain0 DER 3066 B），新叶子 `H256(sort(H256(d_i),ha))`，T2（2025-02-15）锚定新根，ATS 显式 `digestAlgorithm=sha256`；
   - 独立链 B：TSA-B（不同密钥）+ SHA-512 树 + `sha512_rsa` 令牌（2025-03-01）；
   - CMS 档案：作者 SHA-256 签名 + 2025-06-01 的 `signature_time_stamp_token`（T3），实测 T3 imprint=`SHA256(SignerInfo.signature)` 且 `!=SHA256(artifact)`；
   - 验证器按第 9 节规则执行，输出 **`CHECKS: 45/45 passed`**，含全部令牌 imprint/messageDigest/RSA 签名、树折叠、跨链绑定、时间序、重编码字节稳定性、算法并集、独立 TSA 公钥差异；阴性对照（篡改原件、无关新令牌）均按预期失败/不满足链接；
   - 同一规范 ERS 用本库 `tsp.EvidenceRecord` 导航复现 §3.2-A 的解析限制。

---

## 附录 A：关键 OID 与代码位置速查

| OID | 名称 | 含义 | 位置 |
|---|---|---|---|
| `1.2.840.113549.1.9.16.1.4` | `tst_info` | CMS eContentType：TSTInfo | `tsp.py:305`；`cms.py:116-118` 注释（微软歧义） |
| `1.2.840.113549.1.9.16.1.31` | `timestamped_data` | RFC 5544 TimeStampedData | `tsp.py:306` |
| `1.2.840.113549.1.9.16.2.14` | `signature_time_stamp_token` | RFC 3161 App. A 签名时间戳属性 | `cms.py:108-109` |
| `1.2.840.113549.1.9.16.2.12` | `signing_certificate` | ESSCertID（RFC 2634） | `tsp.py:307-308` |
| `1.2.840.113549.1.9.16.2.47` | `signing_certificate_v2` | ESSCertIDv2（默认 SHA-256） | `tsp.py:309-310`、`tsp.py:279-284` |
| `1.2.840.113549.1.9.6` | `counter_signature` | PKCS#7/CMS 计数器签名 | `cms.py:103`、`cms.py:1001` |
| `1.3.6.1.4.1.311.3.3.1` | `microsoft_time_stamp_token` | 微软时间戳（历史歧义 OID） | `cms.py:119`、`cms.py:1005` |
| `1.3.6.1.4.1.311.2.4.1` | `microsoft_nested_signature` | 微软嵌套签名 | `cms.py:113`、`cms.py:1004` |
| `1.2.840.113549.1.9.16.2.49` | `id-aa-er-internal` | ERS 内部证据记录属性（**未登记**） | RFC 4998 App. A |
| `1.2.840.113549.1.9.16.2.50` | `id-aa-er-external` | ERS 外部证据记录属性（**未登记**） | RFC 4998 App. A |
| `2.16.840.1.101.3.4.2.1/.2/.3` | sha256/384/512 | 摘要算法 | `algos.py:137-139` |
| `1.3.14.3.2.26` | sha1 | 摘要算法（含 NULL 参数） | `algos.py:135`、`algos.py:67` |
| `1.2.156.10197.1.401` | （未命名，SM3） | 国密摘要，OID 透传 | 不在 `algos.py` 映射 |
| `1.3.6.1.5.5.7.3.8` | `timeStamping` EKU | TSA 证书扩展 | 外部规范 |

## 附录 B：给后续实现者的最小改造建议（非本报告必须执行）

若要让本仓库原生支持题述完整续签场景，最小改动面为：

1. 在 `tsp.py` 增加 `class ArchiveTimeStampChain(SequenceOf): _child_spec = ArchiveTimeStamp`，并把 `ArchiveTimeStampSequence._child_spec` 改为 `ArchiveTimeStampChain`（与 RFC 4998 Appendix B 对齐）；为兼容当前扁平输出/旧数据，可在加载层做“单级序列自动包一层 Chain”的容错（类似 `CertificateChoices.validate` 处理坏标签的既有模式，`cms.py:491-515`）。
2. 把 `TimeStampAndCRL.time_stamp` 改为 `cms.ContentInfo`（RFC 5544/RFC 3161 规范类型）；如担心历史错误编码，可参考 `SignedData._encap_content_info_spec`（`cms.py:631-647`）的版本/形态回调做兼容解析。
3. 为 `cms.CMSAttributeType._map` 增补 `id-aa-er-internal/external` 并注册值规格（`SetOf`/单值 `EvidenceRecord`，注意 RFC 中属性值为单个 EvidenceRecord 还是 SET——属性值本身是 `SET OF AttributeValue`，ER 作为唯一值）。
4. 补充 `tests/test_tsp.py` 级别的 ERS 两级往返、RFC 5544 `TimeStampAndCRL` 真实令牌往返用例（可复用 `tests/fixtures/tsp_response`），并考虑在 `dev/` 任务或文档中给出链验证示例。
5. 库保持“只编解码”定位是合理的；哈希树/链验证宜作为上层库或调用方组件，但应在 `docs/` 中明确文档化上述字节跨度契约与本报告第 9 节判据。

---

*本报告基于工作区代码与规范文本的静态分析及可复现实验；实验中使用的密钥/证书均为本地临时生成，不构成任何真实信任链。*

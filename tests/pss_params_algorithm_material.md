# RSASSA-PSS 参数解释 — 离线算法材料与测试预期依据

本文件是 `tests/test_pss_params.py` 的离线算法材料：所有测试预期值均来自下列
算法规范与 ASN.1/DER 编码规则，测试运行时不需要网络。测试内自带一个独立于
`asn1crypto` 实现的最小 DER 解析/构造 Oracle（`read_tlv` /
`parse_pss_evidence` / `encode_oid` 等），因此预期不是从被测实现复制的。

- 被测代码：`asn1crypto/algos.py` 中的 `RSASSAPSSParams`、`DigestAlgorithm`、
  `MaskGenAlgorithm`、`TrailerField`、`SignedDigestAlgorithm`，以及
  `asn1crypto/core.py` 的 Sequence 解析/默认值/重编码机制。
- 测试文件：`tests/test_pss_params.py`（`PSSParamsTests`，25 个测试方法）。
- 运行：
  - `python3 -m pytest tests/test_pss_params.py -v`
  - `python3 -m unittest tests.test_pss_params -v`
  - 全量：`python3 -m pytest tests/ -q`（当前预期：836 passed，
    另有 4 个 `test_audit_gap_*` 为**刻意保留的失败**，见文末清单）。

---

## 1. 规范结构（RFC 4055 §3.1；RFC 8017 §A.2.3）

```asn.1
id-RSASSA-PSS  OBJECT IDENTIFIER  ::=  { pkcs-1 10 }
-- DER OID bytes: 06 09 2A 86 48 86 F7 0D 01 01 0A  (1.2.840.113549.1.1.10)

RSASSA-PSS-params  ::=  SEQUENCE  {
    hashAlgorithm      [0] HashAlgorithm      DEFAULT sha1Identifier,
    maskGenAlgorithm   [1] MaskGenAlgorithm   DEFAULT mgf1SHA1Identifier,
    saltLength         [2] INTEGER           DEFAULT 20,
    trailerField       [3] INTEGER           DEFAULT 1   -- trailerFieldBC
}

TrailerField ::= INTEGER { trailerFieldBC(1) }
```

四个字段全部是**带上下文显式标签的可选/默认字段**，标签字节分别为
`A0`、`A1`、`A2`、`A3`（context-specific + constructed + 标签号 0..3）。

### 1.1 语义默认值（生效参数）

| 字段 | ASN.1 DEFAULT | 规范常量（RFC 4055 Appendix A） | 含义 |
|---|---|---|---|
| `hashAlgorithm [0]` | `sha1Identifier` | `{ id-sha1, parameters NULL }` | PSS 消息摘要哈希，默认 SHA-1 |
| `maskGenAlgorithm [1]` | `mgf1SHA1Identifier` | `{ id-mgf1, parameters sha1Identifier }` | 掩码生成函数，默认 MGF1 + SHA-1；MGF1 的哈希在其自身 `parameters` 中 |
| `saltLength [2]` | `20` | 整数 20（= SHA-1 摘要长度） | 盐的字节数 |
| `trailerField [3]` | `1` (`trailerFieldBC`) | `INTEGER 1` | 尾部字段，固定表示 `0xBC` |

关键审计语义：

1. **摘要算法与 MGF 参数中的哈希是两个独立参数。** `hashAlgorithm` 决定
   EMSA-PSS 的消息哈希；`maskGenAlgorithm.parameters` 决定 MGF1 使用的哈希。
   ASN.1 的默认组合是「PSS 哈希 = SHA-1，MGF1 哈希 = SHA-1」。当原件只声明
   `hashAlgorithm = SHA-256`、省略 `[1]` 时，生效的 MGF 仍是规范默认的
   **MGF1-SHA1**，`saltLength` 仍是 ASN.1 DEFAULT **20**——不会因为外层哈希
   变成 SHA-256 而自动改成 MGF1-SHA256 或 salt=32。RFC 8017 §9.1 Note 2
   「RECOMMENDED that the EMSA-PSS mask generation function be based on the
   same hash function」是安全建议，不是 ASN.1 DEFAULT；RFC 8017 §A.2.3 中
   「the default value of saltLength is the octet length of the hash value」
   是对常规取值的描述，而 `DEFAULT 20` 字面上绑定 SHA-1 长度。真实证书
   `tests/fixtures/keys/test-rsapss.crt` 显式使用 SHA-256/SHA-256 且
   `saltLength = 222`（2048 位模数：`256 - 32 - 2 = 222`，OpenSSL 风格的
   最大恢复盐），证明 salt 可与哈希长度不同。

2. **省略字段 ≠ 显式声明默认值，二者是不同证据。** RFC 4055 §3.1 原文：

   > Implementations that perform signature generation MUST omit the
   > hashAlgorithm field when SHA-1 is used, indicating that the default
   > algorithm was used. Implementations that perform signature validation
   > MUST recognize both the sha1Identifier algorithm identifier and an
   > absent hashAlgorithm field as an indication that SHA-1 was used.

   > Although mfg1SHA1Identifier is defined as the default value for this
   > field, implementations MUST accept both the default value encoding
   > (i.e., an absent field) and mfg1SHA1Identifier to be explicitly
   > present in the encoding.

   > Implementations that perform signature generation MUST omit the
   > trailerField field ... Implementations that perform signature
   > validation MUST recognize both a present trailerField field with
   > value 1 and an absent trailerField field.

   即：语义解释结果相同（都是 SHA-1/MGF1-SHA1/20/1），但审计证据不同：
   `30 00` 表示四个字段均由 DEFAULT 补全；显式 `A0 ..`/`A1 ..`/`A2 ..`/
   `A3 ..` 表示签名原件逐项作出了声明。审计工具必须同时保留「生效值」与
   「原件声明了什么」。

3. **哈希 AlgorithmIdentifier 的 parameters 可有可无。** RFC 4055 §2.1：

   > There are two possible encodings for the AlgorithmIdentifier
   > parameters field associated with these object identifiers ... The
   > correct encoding is to omit the parameters field; however, when
   > RSASSA-PSS and RSAES-OAEP were defined, it was done using the NULL
   > parameters rather than absent parameters. All implementations MUST
   > accept both NULL and absent parameters as legal and equivalent
   > encodings.

   因此同一个「显式声明 SHA-1」可以出现两种字节：`30 09 06 05 2B 0E 03 02 1A
   05 00`（带 NULL，Appendix A 常量形状）与 `30 07 06 05 2B 0E 03 02 1A`
   （省略 parameters，规范推荐形状）。

4. **签名算法标识符中 parameters 必须存在；密钥算法标识符中可省略。**
   RFC 4055 §3.1：「The parameters MUST be present when used in the
   algorithm identifier associated with a signature value.」而 §1 与 §3.1
   关于 subjectPublicKeyInfo：「the id-RSASSA-PSS object identifier MUST be
   used ... and, if present, the parameters field MUST contain
   RSASSA-PSS-params」「The parameters may be either absent or present when
   used as subject public key information.」仓库 fixture
   `tests/fixtures/keys/test-rsapss-der.key` 与
   `test-public-rsapss-der.key` 的算法标识符恰为 `30 0B 06 09 2A 86 48 86
   F7 0D 01 01 0A`（无 parameters 元素），属密钥上下文的合法形态。

5. **未知/不支持的声明值也要原样保留供审计。** RFC 4055 §3.1 规定
   `trailerField` 的值 MUST 为 1，其他 trailer 不支持；但解析器不应因
   `trailerField = 2` 之类的声明抛错或静默替换——审计需要看到原件的真实
   声明（测试向量 `30 05 A3 03 02 01 02` 覆盖此点）。

---

## 2. OID 与 DER 字节表

| 名称 | dotted OID | OID TLV（hex） |
|---|---|---|
| id-sha1 | `1.3.14.3.2.26` | `06052B0E03021A` |
| id-sha224 | `2.16.840.1.101.3.4.2.4` | `0609608648016503040204` |
| id-sha256 | `2.16.840.1.101.3.4.2.1` | `0609608648016503040201` |
| id-sha384 | `2.16.840.1.101.3.4.2.2` | `0609608648016503040202` |
| id-sha512 | `2.16.840.1.101.3.4.2.3` | `0609608648016503040203` |
| id-sha3-256 | `2.16.840.1.101.3.4.2.8` | `0609608648016503040208` |
| id-mgf1 | `1.2.840.113549.1.1.8` | `06092A864886F70D010108` |
| id-RSASSA-PSS | `1.2.840.113549.1.1.10` | `06092A864886F70D01010A` |

其他用到的 DER 原子：NULL = `05 00`；INTEGER 最小编码：20=`02 01 14`、
32=`02 01 20`、0=`02 01 00`、1=`02 01 01`、222=`02 02 00 DE`（222 的
最高位为 1，需前导 `00` 保证正数）。

### 2.1 测试向量清单（hex 即测试中的常量，逐字节可由上表推导）

| 测试常量 | hex | 原件显式声明的字段 | 生效参数 |
|---|---|---|---|
| `EMPTY_PARAMS_HEX` | `3000` | 无（四个 DEFAULT 全部触发） | sha1 / mgf1(sha1) / salt 20 / trailer 1 |
| `DEFAULTS_EXPLICIT_NULL_HEX` | `3031A00B300906052B0E03021A0500 A118301606092A864886F70D010108300906052B0E03021A0500 A203020114 A303020101` | `[0][1][2][3]` 全显式；哈希 AI 带 NULL（Appendix A 常量形状） | 同默认值 |
| `DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX` | `302DA009300706052B0E03021A A116301406092A864886F70D010108300706052B0E03021A A203020114 A303020101` | `[0][1][2][3]` 全显式；哈希 AI 省略 parameters（§2.1 推荐形状） | 同默认值 |
| `SHA256_FULL_HEX` | `3035A00D300B0609608648016503040201 A11A301806092A864886F70D010108300B0609608648016503040201 A203020120 A303020101` | `[0]`=sha256，`[1]`=mgf1(sha256)，`[2]`=32，`[3]`=1 | sha256 / mgf1(sha256) / 32 / bc |
| `SHA256_HASH_ONLY_HEX` | `300FA00D300B0609608648016503040201` | 仅 `[0]`=sha256 | sha256 / **mgf1(sha1)（默认）** / **20（DEFAULT）** / bc |
| `HASH_SHA256_MGF_SHA384_HEX` | `302BA00D300B0609608648016503040201 A11A301806092A864886F70D010108300B0609608648016503040202` | `[0]`=sha256，`[1]`=mgf1(sha384) | 两个哈希互不相同且各自保留 |
| `SALT_ZERO_HEX` | `3005A203020100` | 仅 `[2]`=0 | salt=0，其余默认 |
| `TRAILER_VALUE_TWO_HEX` | `3005A303020102` | 仅 `[3]`=2 | trailer 原始整数 2（未映射） |
| `CERT_PSS_PARAMS_HEX` | `3031A00D300B0609608648016503040201 A11A301806092A864886F70D010108300B0609608648016503040201 A204020200DE` | `[0]`=sha256，`[1]`=mgf1(sha256)，`[2]`=222；`[3]` 省略 | sha256 / mgf1(sha256) / 222 / bc |
| `CERT_PSS_ALGORITHM_ID_HEX` | `303E06092A864886F70D01010A` + 上一行 | 证书 `signatureAlgorithm` 的完整 AlgorithmIdentifier | — |

`CERT_PSS_*` 两个常量由 `tests/fixtures/keys/test-rsapss.crt`（PEM）经
`asn1crypto.pem.unarmor` + `x509.Certificate` 解析后逐字节核对，并由独立
Oracle 重新解析确认；测试 `test_real_rsapss_certificate_signature_chain`
同时断言库读出的 `signature_algorithm.dump()` 等于该常量。

---

## 3. 测试如何贯通「签名算法解析 ↔ DER 重读」

- 所有合成向量先以 hex 常量固定预期，再分别走两条独立路径：
  1. **库路径**：`algos.RSASSAPSSParams.load(der)` 与
     `algos.SignedDigestAlgorithm.load(AlgorithmIdentifier(oid-RSASSA-PSS,
     params))`，断言 `.native`、`.hash_algo`、`.signature_algo`、
     `['...']['algorithm'].dotted`、`int(...)` 等解释结果；
  2. **Oracle 路径**：测试自带的 `parse_pss_evidence` 直接按 X.690 TLV
     规则遍历，给出「原件实际声明的字段集合 + 原始值」。
- **DER 重读链**：对每个向量断言
  `load(der).dump() == der`（未变异解析保留原始字节）；
  再 `SignedDigestAlgorithm.load(sda.dump())` 二次重读，断言
  `.native` 与 `hash_algo` 稳定、再 dump 字节一致。
- **解释后字节存活**：先访问 `.native` / `hash_algo`（审计的常规动作），
  再断言 `dump()` 仍等于原件——证明非强制重编码路径不会用规范化结果覆盖
  原始字节；`dump(force=True)` / 经 `.native` 重建则是显式规范化路径，
  测试专门区分二者，断言规范化产物**不**等于显式默认原件
  （`test_normalized_defaults_are_canonical_empty_sequence`）。

---

## 4. 与现有实现不一致、被刻意保留的失败（可定位清单）

交付范围仅含测试与本材料，**不修改 `asn1crypto/` 实现**。以下 4 个测试在
当前快照（asn1crypto 1.5.1 + `a767d2d`）上稳定失败，名称即定位入口，
失败消息含实际字节与根因区域；修复实现后这些测试应转为通过（届时可移除
本清单的「保留失败」标注）。

| # | pytest node id | 规范/任务要求 | 当前实际行为 | 根因位置 |
|---|---|---|---|---|
| A | `PSSParamsTests.test_audit_gap_default_constructor_encodes_all_defaults` | 四个字段均有 DEFAULT，默认构造的 `RSASSAPSSParams()` 代表全默认值，应编码为 `30 00`（RFC 4055 §3.1 生成端 MUST 省略默认字段） | `RSASSAPSSParams().dump()` 抛 `TypeError: object of type 'NoneType' has no len()` | `asn1crypto/core.py:654`（`_dump_header` 收到 `contents=None`）；默认值仅在经 `__setitem__`/解析路径初始化 children，见 `asn1crypto/algos.py:192-229` 与 `core.py:3895-3905` |
| B | `PSSParamsTests.test_audit_gap_native_roundtrip_does_not_promote_defaults` | 对 `3000`（原件零声明）做 `load → .native → RSASSAPSSParams(native) → dump` 的审计规范化，结果仍应为全省略 `3000`；默认补全不得被提升为显式声明 | 得到 `3023A009300706052B0E03021AA116301406092A864886F70D010108300706052B0E03021A`：把补全的 sha1/MGF1-sha1 重新编码成显式 `[0]`/`[1]`（且哈希 AI 无 NULL），与原件 `3000` 不同 | 解析缺省字段时合成默认对象 `core.py:3943/3999`；`_ForceNullParameters.__setitem__` 为 sha1 注入 NULL（`algos.py:95-104`），而 `.native` 中 `parameters=None` 重建又去掉 NULL；默认抑制按**字节相等**比较（`core.py:3698-3702`），两种默认形状互不相等 |
| C | `PSSParamsTests.test_audit_gap_equivalent_default_encodings_normalize_identically` | RFC 4055 §2.1：NULL 与 absent 哈希参数等价；§3.1：默认字段生成时 MUST 省略。`DEFAULTS_EXPLICIT_NULL_HEX` 与 `DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX` 两个语义等价向量 force 规范化应同为 `3000` | NULL 形向量规范化为 `3000`（通过）；省略参数形向量规范化为 `3023...`（保留了 `[0]`/`[1]`），二者不一致 | `core.py:3698-3702` 默认值抑制用 `info[1](**info[2]).dump()`（恒为带 NULL 的默认编码）做字节比较，未按语义默认值（含 NULL/absent 等价）判定 |
| D | `PSSParamsTests.test_audit_gap_provenance_survives_standard_interpretation` | 审计在执行 `.native` 等标准解释后，仍需回答「四个字段中哪些是原件显式编码的」；`'hash_algorithm' in params` 不能作为存在性判断 | `.native` 后所有子字段都被构建为值对象，解析期原始 tuple 标记消失，且 `RSASSAPSSParams` 无公开 presence/provenance API；`Sequence` 未定义 `__contains__`，`in` 回退到 `Sequence.__iter__` 遍历字段名（`core.py:3664-3671`），对 `3000` 也返回 `True` | `core.py:3518-3562`（`__getitem__` 对默认字段直接返回补全对象）、`core.py:4056-4088`（`native` 递归构建并替换 tuple）；`algos.py:192-229` 未声明任何存在性跟踪 |

说明：

- 21 个非缺口测试方法（含 36 个 `subTest` 断言组）在当前实现上全部通过，
  覆盖：规范默认值解释、显式默认常量、NULL/absent 等价、哈希与 MGF 哈希
  独立性、salt/trailer 取值保留、SHA-3 OID、真实证书端到端链、PSS 密钥
  标识符省略参数形态、原始字节保真与 DER 重读稳定性。
- 4 个缺口测试是**需求的可执行规格**，不是测试本身的错误；按任务约束
  不修改实现去消除它们。若后续在 `asn1crypto` 中增加声明来源跟踪或语义级
  默认规范化，应让这 4 个测试转绿，并可据此删除本清单。
- 仓库自有测试入口 `tests/__init__.py::test_classes()` 已登记
  `PSSParamsTests`；在 `warnings.filterwarnings("error")` 的 CI 模式下
  21 个非缺口测试同样全部通过。

---

## 5. 参考材料（离线留存的规范出处）

- RFC 4055 *Additional RSA Algorithms and Identifier* (2005-06)：
  §1（SPKI 中 id-RSASSA-PSS 参数可省略）、§2.1（哈希 OID 与 NULL/absent
  等价编码、sha1Identifier 等常量）、§2.2（id-mgf1 与 mgf1SHA1Identifier）、
  §3.1（RSASSA-PSS-params 定义与各字段 MUST/SHOULD）、Appendix A
  ASN.1 模块（`rSASSA-PSS-Default-Params` 等）。
- RFC 8017 *PKCS #1: RSA Cryptography Specifications Version 2.2* (2016-11)：
  §9.1 EMSA-PSS（参数化哈希/MGF/saltLength；Note 2 建议 MGF 与消息哈希
  相同但非安全证明必要条件）、§A.2.3 RSASSA-PSS（同一结构与
  `TrailerField ::= INTEGER { trailerFieldBC(1) }`）、§B.2.1 MGF1。
- ITU-T X.690（ASN.1 BER/DER）：TLV 编码、显式上下文标签
  （`[0]`..`[3]` → `A0`..`A3`）、DER 最小长度/最小整数编码、SEQUENCE
  字段顺序与 DEFAULT 语义。
- 仓库内真实材料：`tests/fixtures/keys/test-rsapss.crt`（PEM 证书，
  2048 位 RSA + RSASSA-PSS/SHA-256，saltLength=222）、
  `tests/fixtures/keys/test-rsapss-der.key`、
  `tests/fixtures/keys/test-public-rsapss-der.key`（无 parameters 的
  id-RSASSA-PSS 密钥算法标识符）。

# CMS 签名属性字节取证分析报告

**主题**：语义相同的 SignedAttributes 集合为何会出现不同的线上编码；CMS 签名究竟覆盖哪些字节；能否用已解析对象重编码替代原件；以及不改变现有读取行为的取证接入方案与可信性边界。

**分析对象**：`asn1crypto` 工作树（版本 `1.5.1`，HEAD `a767d2d` *Fix quadratic re-encoding bug identified in #256*，分支 `task/769`）中的 `asn1crypto/cms.py`、`asn1crypto/core.py`、`asn1crypto/parser.py`，以及 `tests/fixtures/` 下的真实/夹具 CMS 样本。

**分析环境**：Python 3.12.3、`cryptography` 50.0.2、OpenSSL 3.0.13；仓库全量测试 `815 passed`。

**方法**：通读实际解析与编码代码 → 用仓库自带夹具做字节级实证（切片定位、摘要比对、公钥验签、私钥重签名对照、篡改对照、跨 7 个样本矩阵）→ 形成结论与参考实现。所有实验脚本与输出保存在 `forensic_scratch/`（见第九节），本报告中的关键数字均可由其复现。

---

## 一、结论摘要

1. **属性签名的签名输入是 SignedAttributes 的"独立 DER SET OF 编码"**。`SignerInfo.signedAttrs` 在报文线上以 `[0] IMPLICIT` 形式出现，首字节是上下文标记 `0xA0`；按 RFC 5652 §5.4（PKCS#7 见 RFC 2315 §9.3），计算摘要时要做一次**单独编码**：使用通用 **SET OF 标记 `0x31`** 替换 `0xA0`，**长度 octets 与每个 Attribute 的原始 TLV 逐字节保留**。即取证重建为：

   ```
   signed_input = b'\x31' + 线上 signedAttrs 字段 TLV 的第 2 字节起全部内容
                  （即把首字节 0xA0 改成 0x31，其余不动）
   ```

   本报告用 5 个带 signedAttrs 的样本（含 OpenSSL 生成的 `mozilla-generated-by-openssl.pkcs7.der` 与 Thunderbird 的 `smime-signature-generated-by-thunderbird.p7s`）逐一公钥验签，**全部只在 `0x31` 重建预像上通过**；并用夹具私钥做重签名对照证明：OpenSSL 接受 `0x31` 预像的签名、拒绝 `0x30`（SEQUENCE）预像的签名。**流传的"把 `0xA0` 改成 `0x30`"对 CMS/PKCS#7 是错误的**，两份标准原文规定的都是 SET OF 标记 `0x31`（见 2.3、2.4 节）。

2. **存在两条不同的数据承诺链，不能混淆**：
   - **内容摘要（`message_digest` 属性，OID `1.2.840.113549.1.9.4`）** 指向 `EncapsulatedContentInfo.eContent` 这个 OCTET STRING 的**值字节**（负载本身，不含 OCTET STRING 的 tag/length，也不含外层 `[0] EXPLICIT` 包装）。主夹具中即 50 字节 `This is the message to encapsulate in PKCS#7/CMS\r\n`，其 SHA-256 与属性值逐字节相等。
   - **SignerInfo 签名** 指向包含该 `message_digest`（以及 `content_type`、`signing_time` 等）在内的**整个 SignedAttributes 的 `0x31` DER 编码**。签名不是对负载直接签名，而是对"负载摘要 + 其他签名属性"的编码签名。

3. **语义相同的属性集合出现不同线上编码，由三个因素共同决定签名输入**：
   - **外层标记**：同一属性值集合，独立类型编码是 `31 …`（SET），嵌入 `SignerInfo` 后被 IMPLICIT  tagging 换成 `A0 …`（`[0]`）；签名预像取前者。
   - **集合排序**：ASN.1 抽象上 SET 无序，但 DER 要求 SET OF 元素按完整编码字节排序；线上可能是规范排序，也可能保留生产者的插入顺序或 BER 顺序。`asn1crypto` 解析时**保留线上顺序与原始字节**，只有在**新建/变异/`force=True` 重编码**时才由 `SetOf._set_contents` 按 `sorted(child_encodings)` 规范化排序。
   - **原始编码保留**：解析器把每个 TLV 的原始 header/contents/trailer 切片挂在对象上；未变异对象的 `.dump()` 直接返回这些缓存字节（本报告实测 `ContentInfo.load(raw).dump() == raw`、`signed_attrs.dump()` 与原始字段切片完全一致）。因此长度形式（短/长/不定长）、非最小编码、未知属性的原始 TLV 都不会在只读解析中被改写。

   三者合起来决定 `signed_input` 的确切字节：**首字节按外层标记规则替换为 `0x31`，内部排列与每个属性的编码则是线上原始字节**（规范生产者的线上排列恰好等于 DER 排序）。

4. **从已解析对象重新编码不能无条件替代原件**。对"解析后未被修改、未 `force`"的对象，`.dump()` 走的是原始缓存，本身就是原件字节，可作为提取通道；但用 native 字典/列表重建、或对对象赋值/`append`、或调用 `dump(force=True)` 后，库会重新生成 DER（SET 排序、最小长度头、子元素重编码）。仅当原件 signedAttrs 字段本身已是规范 DER（已排序、最小长度、确定长度、子元素规范）时，重编码才与签名预像逐字节相同——本仓库全部带属性的样本满足这一点（受控实验中 `cms.CMSAttributes(list(sa)).dump() == P(0x31)` 且验签通过）。对未知来源样本，**主路径必须是原始缓冲切片 + 标签替换 + 验签锚点**，重编码只能作交叉验证并记录差异。

5. **取证接入可以做到完全不改变现有读取行为**：新增一个只读旁路模块/sidecar，消费原始字节（和可选的已解析对象），不修改 `asn1crypto` 包代码、不 monkeypatch、不在取证路径上变异对象。本报告附带可运行参考实现 `forensic_scratch/cms_forensics.py`（CLI + JSON 输出，已在 7 个夹具上验证）。

6. **可信性边界**：公钥验签通过是"重建字节 == 签名者实际签名预像"的密码学锚点，但它只证明字节与密钥的数学关系；证书链、有效期、吊销、密钥用途、SID 与证书的匹配仍需按 RFC 5280/RFC 5652 §5.6 另行判断。`asn1crypto` 自身只做解析/编码，不做任何密码学验证。验签失败时不得静默改用重编码字节宣称成功；应区分"结构解析事实、字节重建事实、密码学验证结果、证书信任结论"四个层次分别记录。

---

## 二、CMS 结构与两条数据链

### 2.1 消息结构与本库类映射

典型 CMS 消息是 `ContentInfo` 包裹 `SignedData`（RFC 5652；PKCS#7 为 RFC 2315，本库两者兼容）。相关定义：

```python
# asn1crypto/cms.py:521
class ContentInfo(Sequence):
    _fields = [
        ('content_type', ContentType),                       # OID 1.2.840.113549.1.7.2 = signed_data
        ('content', Any, {'explicit': 0, 'optional': True}), # 线上为 [0] EXPLICIT { SignedData }
    ]

# asn1crypto/cms.py:621
class SignedData(Sequence):
    _fields = [
        ('version', CMSVersion),
        ('digest_algorithms', DigestAlgorithms),
        ('encap_content_info', None),                        # 动态规格，见下
        ('certificates', CertificateSet, {'implicit': 0, 'optional': True}),
        ('crls', RevocationInfoChoices, {'implicit': 1, 'optional': True}),
        ('signer_infos', SignerInfos),
    ]

# asn1crypto/cms.py:605
class SignerInfo(Sequence):
    _fields = [
        ('version', CMSVersion),
        ('sid', SignerIdentifier),                          # issuerAndSerialNumber 或 [0] SKI
        ('digest_algorithm', DigestAlgorithm),
        ('signed_attrs', CMSAttributes, {'implicit': 0, 'optional': True}),  # ← 签名属性
        ('signature_algorithm', SignedDigestAlgorithm),
        ('signature', OctetString),
        ('unsigned_attrs', CMSAttributes, {'implicit': 1, 'optional': True}),
    ]

# asn1crypto/cms.py:172
class CMSAttribute(Sequence):
    _fields = [('type', CMSAttributeType), ('values', None)]
    def _values_spec(self):
        return self._oid_specs.get(self['type'].native, SetOfAny)  # 未知属性 → 原样 Any 集合

# asn1crypto/cms.py:188
class CMSAttributes(SetOf):
    _child_spec = CMSAttribute
```

注意 `signed_attrs` 的参数是 **`{'implicit': 0}`**：`CMSAttributes` 的原生通用标签是 SET（`core.SetOf.tag = 17`，即 `0x31`，`asn1crypto/core.py:4815`），但作为 `SignerInfo` 的字段，IMPLICIT tagging 把该标签替换为 context-specific constructed `[0]` = `0xA0`。这就是线上字节与"SET OF 类型自身 DER 编码"首字节不同的根源。`unsigned_attrs` 同理使用 `[1]` = `0xA1`，它**不参与**签名。

`SignedData._encap_content_info_spec`（`cms.py:631-647`）规定：`version == v1` 时用 PKCS#7 风格的 `ContentInfo`（其 `content` 按 OID 分派为 `OctetString`），v2+ 用 CMS 的 `EncapsulatedContentInfo`（`content` 为 `ParsableOctetString` + `[0] EXPLICIT`，`cms.py:535-539`）。主夹具 `cms-signed.der` 是 v1，故负载经 `ContentInfo['content']` 得到 `OctetString`；`cms-signed-digested.der` 是 v2，其 eContent 是内嵌 `DigestedData` 的 DER 字节。

OID→类型的分派表在模块底部注册（`cms.py:972-1008`），因此 `ContentInfo.load(raw)['content']` 直接返回 `SignedData` 对象（调试中确认其子元组规格已是 `cms.SignedData`，而非泛型 `Any`）；`CMSAttribute._oid_specs` 把 `content_type`→`SetOfContentType`、`message_digest`→`SetOfOctetString`、`signing_time`→`SetOfTime`、`counter_signature`→`SignerInfos` 等，未登记 OID（如样本中的 `1.2.840.113549.1.9.16.2.47` signingCertificateV2、`1.3.6.1.4.1.311.16.4`）落到 `SetOfAny`，**原始 TLV 不被解释、不被改写**。

### 2.2 内容摘要所指的数据：eContent 的值字节

RFC 5652 §5.4 明确（`/tmp/rfc5652.txt` 第 855-860 行）：

> "The initial input is the `encapContentInfo eContent OCTET STRING` to which the signing process is applied. **Only the octets comprising the value of the eContent OCTET STRING are input to the message digest algorithm, not the tag or the length octets.**"

主夹具实证（`forensic_scratch/evidence_cms_signed.txt`）：

| 项 | 值 |
|---|---|
| eContent 长度 | 50 字节 |
| eContent | `b'This is the message to encapsulate in PKCS#7/CMS\r\n'` |
| SHA-256(eContent) | `a130e287905a58157a44547ab9bcaed300f3ec3e97ff032079349d62aa20a51d` |
| `message_digest` 属性值（`tests/test_cms.py:476-479` 的常量） | 与上**完全相同** |
| 签名属性中的 `content_type` | `data`，与 `encap_content_info.content_type` 一致 |

提取方式：`bytes(signed_data['encap_content_info']['content'])` 得到的就是 OCTET STRING 的值字节（对 `ParsableOctetString`，`__bytes__` 经 `_merge_chunks()` 返回拼接后的内容；对 v1 的 `OctetString` 同理）。对分离签名（Thunderbird `.p7s`、`mozilla-generated-by-openssl.pkcs7.der`），该字段为 `VOID`（`tests/fixtures` 中实测 `content field class: Void is VOID? True`），负载需外部提供，此时无法在仅持有签名文件时核对 `message_digest`。

### 2.3 属性签名所指的数据：SignedAttributes 的独立 SET OF DER 编码

RFC 5652 §5.4 原文（关键段）：

> "When the field is present, however, the result is the message digest of the complete DER encoding of the SignedAttrs value contained in the signedAttrs field. … **A separate encoding of the signedAttrs field is performed for message digest calculation. The IMPLICIT [0] tag in the signedAttrs is not used for the DER encoding, rather an EXPLICIT SET OF tag is used. That is, the DER encoding of the EXPLICIT SET OF tag, rather than of the IMPLICIT [0] tag, MUST be included in the message digest calculation along with the length and content octets of the SignedAttributes value.**"

PKCS#7 RFC 2315 §9.3 有同样表述：

> "The Attributes value's tag is SET OF, and the DER encoding of the SET OF tag, rather than of the IMPLICIT [0] tag, is to be digested along with the length and contents octets of the Attributes value."

因此签名链为：

```
负载字节 eContent
   └─ H_digest(eContent)                         ＝ message_digest 属性值（位于 signedAttrs 内）
SignedAttributes = SET OF Attribute { content_type, signing_time, message_digest, … }
   └─ P31 = DER(SET OF) = 0x31 ‖ 长度 octets ‖ 各 Attribute 的原始 TLV（线上顺序）
        └─ H_digest(P31) → 签名算法私钥运算 → SignerInfo.signature（OCTET STRING）
```

对 RSA PKCS#1 v1.5（本报告全部样本），`signature` 是对 `EMSA-PKCS1-v1_5(H(P31))` 的私钥运算结果；对 ECDSA/DSA 则是对 `H(P31)` 的签名值。**真正喂给摘要算法的字节是 P31**；`signer['signature'].native` 是最终签名值，不是签名输入。

RFC 5652 §5.6 还要求验证方独立重算内容摘要并与 `messageDigest` 属性比较、核对 `content-type` 属性与 eContentType 一致——这正是把"属性签名"与"内容摘要"两条链闭合的检查。

### 2.4 标签规则的实证裁决：`0xA0 → 0x31`，不是 `→ 0x30`

业界流传一种说法称"验证 CMS 签名时要把 signedAttrs 的 SET 标签 `0x31` 换成 SEQUENCE 标签 `0x30`"。本报告的代码阅读、标准原文和三组密码学实验一致否定了该说法对 CMS/PKCS#7 的适用性：

- **标准**：两份 RFC 都明确用 SET OF 标签（`0x31`）。
- **跨样本验签矩阵**（`forensic_scratch/matrix_output.txt`，脚本 `experiment_matrix.py`）：5 个带属性样本的既有签名，用各自嵌入证书验证时，只有 `tag-sub->31`（`b'\x31' + wire[1:]`）与"新建 `CMSAttributes` 重编码"两个候选通过；`0x30` 替换、`A0` 原样、仅 contents 均失败。
- **私钥重签名对照**（`forensic_scratch/experiment_diversity.py` 同轮手工实验，使用 `tests/fixtures/keys/test-der.key`，已确认与 `test-der.crt` 匹配）：对 `cms-signed.der` 用同一私钥分别对 P31/P30 重新签名并原地替换等长 256 字节签名（签名 TLV 位于偏移 1659，头 `04 82 01 00`），再用系统 OpenSSL 3.0.13 验证：
  - `/tmp/resign31.der` → `CMS Verification successful`；
  - `/tmp/resign30.der` → `CMS Verification failure`，`CMS_SignerInfo_verify:verification failure (cms_sd.c:907)`。
- **OpenSSL 对原始 `cms-signed.der`、`pkcs7-signed.der` 均报 `CMS Verification successful`**；篡改签名一个字节即触发 RSA padding check 失败，篡改 message_digest 区域字节触发 `ossl_cms_si_check_attributes: attribute error (cms_att.c:282)`——证明 OpenSSL 确实在做密码学校验与属性检查。

`0x30` 说法可能来源于把 SET 与 SEQUENCE 的 DER 标签混淆、或某些非标准/其他格式的实现约定；在本仓库覆盖的 CMS/PKCS#7 样本与标准下，取证重建必须是 `0x31`。参考实现同时把 `0x30`、`A0` 原样、contents-only 作为**诊断候选**一并验签并记录，以便发现非标准生产者，而不是把它们当作主路径。

---

## 三、代码走查：解析与编码如何共同决定签名字节

### 3.1 低层解析器切出的是原始字节切片

`asn1crypto/parser.py:140-243` 的 `_parse()` 是所有解析的底座。它在解析每个 TLV 时返回六元组，其中：

```python
# parser.py:233-243
return (
    (
        first_octet >> 6,          # class
        constructed,               # method (0 primitive / 1 constructed)
        tag,                       # tag number
        encoded_data[start:pointer],          # ← 原始 header（tag+长度 octets）
        encoded_data[pointer:contents_end-len(trailer)],  # ← 原始 contents
        trailer                    # 不定长时的 b'\x00\x00'
    ),
    contents_end
)
```

即 header、contents、trailer 都是对输入缓冲的**精确切片**，不做 DER 规范化；长度解析接受短形式、长形式（含非最小前导零，只校验 tag 的最小编码，`parser.py:188-195`）和 indefinite（`parser.py:214-225`，带 10 层递归保护）。`_dump_header()`（`parser.py:246-292`）则相反，总是生成**最小 DER 长度**。这一"解析宽容、编码规范"的不对称是后续所有字节行为的基础。

### 3.2 `_build` 把原始切片挂到类型对象上

`core.py:5438-5668` 的 `_build()` 用规格类构造对象并做标签/方法/tag 校验（IMPLICIT 字段会以 `spec(contents=..., implicit=0, ...)` 构造，使对象的 `class_=2, tag=0, implicit=True`，`core.py:380-400`）。函数末尾：

```python
# core.py:5653-5655
if not header_set:
    value._header = header      # 原始 header 切片（如 b'\xa0\x69'）
    value._trailer = trailer or b''
```

而 `contents` 在 `Asn1Value.__init__` 中经 `self.contents = contents`（`core.py:437-438`）落到 `SequenceOf` 的 `_contents`（property setter，`core.py:4248-4255`）。于是 `signer['signed_attrs']` 这个 `CMSAttributes` 对象同时持有：

- `_header = b'\xa0\x69'`（线上 A0 头，含原始长度编码）；
- `_contents` = 105 字节属性拼接（三个 Attribute 的原始 TLV）；
- `_trailer = b''`（定长样本）。

实测 `sa._header.hex() == 'a069'`，`sa._header + sa._contents` 在原始消息偏移 **1537–1644** 处唯一出现（`sa_occurrences_in_message = 1`）。

### 3.3 懒解析元组与"未构建子节点"的原始拼接快路

`Sequence._parse_children()`（`core.py:3881-4015`）和 `SequenceOf._parse_children()`（`core.py:4495-4529`）并不立即把每个子 TLV 建成对象，而是把 `_parse` 的六元组加上规格存成 tuple（如 `parts + (CMSAttribute, params)`）；只有通过 `__getitem__`/迭代访问时才由 `_lazy_child()`（`core.py:3497-3505`、`4272-4281`）调用 `_build` 构建并回填。

关键的字节保真快路在 `Sequence._set_contents()`（`core.py:3686-3704`）：

```python
for index, info in enumerate(self._fields):
    child = self.children[index]
    if child is None:
        child_dump = b''
    elif child.__class__ == tuple:
        if force:
            child_dump = self._lazy_child(index).dump(force=force)
        else:
            child_dump = child[3] + child[4] + child[5]   # 原始 header+contents+trailer
    else:
        child_dump = child.dump(force=force)
    ...
    contents.write(child_dump)
```

也就是说，**只要没有 force，即使父结构触发了 contents 重算，仍是把解析时保存的原始 TLV 切片直接拼接**。

### 3.4 `.dump()` 的缓存优先语义

`Asn1Value.dump()`（`core.py:632-663`）：

```python
contents = self.contents
if self._header is not None and self._header[-1:] == b'\x80':
    force = True                      # 不定长头强制重编码
if self._header is None or force:
    header = _dump_header(self.class_, self.method, self.tag, self.contents)
    ...
    self._header = header
    self._trailer = b''
return self._header + contents + self._trailer
```

解析得到的对象 `_header` 非空且非不定长时，`.dump()` 直接返回**原始 TLV 三段拼接**，不会重新编码。`Sequence.dump()`（`core.py:4127-4163`）/`SequenceOf.dump()`（`4600-4619`）在 `force=False` 时同样走到这里。实测：

- `cms.ContentInfo.load(raw).dump() == raw`（顶层与整棵只读树）；
- `signer['signed_attrs'].dump() == sa._header + sa._contents`（即线上 A0 字段 107 字节）；
- 访问字段、`.native`、迭代、甚至 `.parsed` 都不会设置脏标记（`.native` 只触发 `_parse_children(recurse=True)`，`core.py:4069-4088`）。

### 3.5 脏标记与 #256 二次编码修复

结构化类型用类属性 `_mutated = False`（`core.py:3344`、`4185`）跟踪是否被修改；`__setitem__`/`append`/`__delitem__` 后置 `self._mutated = True`（如 `core.py:3617`、`4392`、`4410`、`4472`）。`contents` property 在 `_is_mutated()` 为真时调用 `_set_contents()` 重建（`core.py:3458-3471`、`4233-4246`），递归检查子结构（`3482-3495`、`4257-4270`）。各 `_set_contents` 结束时都会 `self._mutated = False` 并把 `_header = None`（`core.py:3705-3707`、`4490-4491`、`4803-4804`、`4837-4838`）。

当前 HEAD 的提交 `a767d2d` 正是修复 #256 的"二次（平方级）重编码"问题：结构化类型编码后若不把 `_mutated` 复位，对象会一直被视为脏，后续每次 `dump()`/`contents` 访问都递归重编码，嵌套深度下退化为平方复杂度。回归测试在 `tests/test_core.py`：

- `test_dump_clears_mutation_state`（`tests/test_core.py:1017-1030`）：变异→`dump()`→`_mutated is False`；
- `test_dump_does_not_reencode_unchanged_nested_sequences`（`1032-1042`，配合 `RecursiveSequence` 计数类 `171-181`）：12 层嵌套构造后首次 dump 只触发 1 次 `_set_contents`，再次 dump 不增加。

对取证的意义：**在包含本修复的版本上，"解析→遍历→dump"是稳定且字节保真的**，重复 dump 不会悄悄重编码；但脏标记机制也意味着一旦业务代码在同一对象上做过赋值，后续 dump 就进入规范化重编码路径——取证应使用独立加载的只读对象（或直接用原始缓冲切片）。

### 3.6 `SetOf` 的排序只发生在重编码时

`SetOf._set_contents()`（`core.py:4817-4840`）：

```python
child_encodings = []
for child in self:
    child_encodings.append(child.dump(force=force))
self._contents = b''.join(sorted(child_encodings))   # 按完整编码字节字典序
self._mutated = False
self._header = None
```

这正是 DER 对 SET OF 的规范排序（X.690/DER：按元素编码 octets 排序；Python `bytes` 字典序与之一致）。`Set`（多字段集合）则按 `child.tag` 排序（`core.py:4799-4800`）。

关键行为边界（受控实验 `experiment_diversity.py` 实测）：

- 把线上三个 Attribute 按 `[attr2, attr1, attr0]` 重排后构造 `31 69 …` 的 `CMSAttributes.load()`，**普通 `.dump()` 原样返回乱序字节**（`plain dump preserves shuffle: True`）——解析不排序；
- 调用 `.dump(force=True)`（或变异触发 `_set_contents`）后才输出规范排序的 `P31`（`force dump canonicalizes to P31: True`）；
- 用 `cms.CMSAttributes(list(sa))` 从已解析子对象**新建**集合，构造即 `_set_contents()` 排序，结果与规范 P31 逐字节相同且验签通过。

### 3.7 `Any` 与动态规格对未知属性的保留

`CMSAttribute.values` 字段规格为 `None`，由 `_spec_callbacks` 调 `_values_spec()` 按 OID 选规格，缺省 `SetOfAny`（`cms.py:180-185`）。`Any`（`core.py:875-1022`）保存原始 `_header/contents/_trailer`；即使调用 `.parse(spec)` 做了类型化解释，`Any.dump()` 也委托给解析对象，而未变异的解析对象仍回吐原始字节。因此未来/厂商私有属性（如样本中的 signingCertificateV2、Microsoft 属性）不会在只读路径中丢失或被规范化。

### 3.8 偏移的独立定位

参考实现 `scan_tlvs()`（`forensic_scratch/cms_forensics.py:60-99`）用 `parser._parse` 递归遍历原始缓冲，产出每个 TLV 的绝对 `start/end/content_start/content_end` 与切片；再以 `raw[start:end] == sa_tlv` 匹配出 signedAttrs 字段的文件偏移。7 个样本中该字段均唯一匹配（主夹具 `1537-1644`；pkcs7 `1540-1771`；Thunderbird `1701-2328`；indefinite 样本 `58947-59227`；mozilla `3621-3716`）。扫描器对深层嵌套做了防护并在失败时回退到 `bytes.find` 精确匹配。

---

## 四、为什么语义相同的属性集合会出现不同的线上编码

### 4.1 同一集合的多种字节外观（以主夹具三个属性为例）

主夹具 signedAttrs 内容为 `content_type`(26B TLV，前缀 `30 18 06 09 2a86…`)、`signing_time`(30B，`30 1c …`)、`message_digest`(49B，`30 2f …`)，拼接体 105 字节。同一语义集合可呈现为：

| 形态 | 首字节/头 | 总长度 | 说明 |
|---|---|---|---|
| 类型自身 DER（签名预像 P31） | `31 69 …` | 107 | 通用 SET OF 标签，RFC 要求的摘要输入 |
| SignerInfo 线上字段（P_A0） | `a0 69 …` | 107 | `[0] IMPLICIT` 替换标签，偏移 1537 |
| 乱序 SET（受控变体 V1） | `31 69 30 2f …` | 107 | 属性顺序换为 md/time/ct；`.native` OID→值映射与原件相等（`semantic map equal to original: True`） |
| 非最小长形式长度（V2） | `31 82 00 69 …` / 线上 `a0 82 00 69 …` | 109 | 长度 105 用 2 字节长形式且带前导零；解析器接受、未 force 的 dump 保留该头，`force=True` 规范化回 `31 69` |
| 库重编码（V3） | `31 69 …` | 107 | `CMSAttributes(list(sa)).dump()`，与 P31 逐字节相同 |

变体 V1/V2 用**原签名**验签均失败（`experiment_diversity.py` 输出 `False`），而 V3 与基线 P31 验签成功。这直接证明：**签名把外层标签约定、内部顺序和长度编码都绑定进了摘要**；语义相等（属性 OID 与值相同）并不蕴含字节相同，而验签只认真实字节。

### 4.2 排序差异的来源

- ASN.1 的 `SET OF` 在抽象语法上是无序集合；`CMSAttributes` 的 Python 接口却是 list-like（`SequenceOf`），解析按线上顺序存入 `children`。
- DER（以及 CMS 要求的"完整 DER 编码"）要求 SET OF 元素按编码字节排序；合规签名者产出的 signedAttrs 通常已排序——本报告 5 个带属性样本的 `attr_encoding_order_is_der_sorted` 全部为 `True`。
- 但 BER 允许任意顺序，不同实现的属性添加顺序、集合排序策略、历史遗留编码都可能产生非规范排列；受控实验表明库在解析时不会替你排序，只有重编码才排序。
- 取证含义：**不要用 `sorted(attrs, key=语义)` 后自行拼接作为验签输入**；应使用线上属性 TLV 的实际排列（即 `sa._contents`），因为签名针对的是签名者当时的独立 DER 编码；对合规 DER 报文它与排序结果一致，对非规范报文则以验签结果裁决。

### 4.3 长度与传输编码差异

- 主夹具与多数样本用短形式长度（`a0 69`）；pkcs7-signed 用 `a0 81 e4`（1 字节长形式，228）；Thunderbird 用 `a0 82 02 6f`（2 字节，623，最小 DER）；indefinite 样本的 signedAttrs 用 `a0 82 01 14`（276，最小 DER），但其外层 ContentInfo/`[0]`/SignedData/encap `[0]` 大量使用 indefinite BER（`openssl asn1parse` 显示顶层 `SEQUENCE l=inf`、`cont [0] l=inf`，负载为 57310 字节确定长度 OCTET STRING 的 XML）。
- 解析器对 BER 宽容（不定长、长形式），`.dump()` 在遇到 indefinite 头时会自动 force 重编码（`core.py:647-648`、`4140-4141`、`4613-4614`；`ParsableOctetString.dump` 也在 `_indefinite` 时 force，`core.py:2892-2894`）。
- 因此对含 indefinite 的报文，"整对象 `.dump()`"可能产出与原件不同的规范化字节；但该样本的 **signedAttrs 字段本身是确定长度规范 DER**，其 P31 重建与验签不受外层 BER 影响（模块实测 `sa bytes identical after canonicalization: True`，P31 验签通过）。

### 4.4 多生产者矩阵（跨真实样本）

`forensic_scratch/matrix_output.txt` / `evidence_json/*.json`：

| 样本 | 大小 | 摘要/签名算法 | signedAttrs | 规范排序/DER | 偏移 | P(0x31) 验签（嵌入证书） |
|---|---:|---|---|---|---|---|
| `cms-signed.der`（本库测试夹具，Will Bond 测试密钥） | 1919 | sha256 / RSA-PKCS1#1 v1.5（2048） | 3 属性 | 是/是 | 1537–1644 | ✅ CN=Will Bond, serial 13683582341504654466 |
| `pkcs7-signed.der` | 2046 | sha256 / RSA | 4（含 smime_capabilities） | 是/是 | 1540–1771 | ✅ 同一 Will Bond 证书；内容为 LF 版消息，摘要核对通过 |
| `cms-signed-digested.der` | 1864 | sha256 / RSA | **无 signedAttrs** | — | — | 按 §5.4 无属性时签名输入为 eContent 值（本报告未展开验签） |
| `pkcs7-signed-digested.der` | 1866 | sha256 / RSA | **无 signedAttrs** | — | — | 同上 |
| `cms-signed-indefinite-length.der`（真实意大利医疗 XML 签名，2016） | 59507 | sha256 / RSA | 4（含 signingCertificateV2 `…2.47`） | 是/是 | 58947–59227 | ✅ 叶证书 `…SENSIDONI FABIO…`， issuer `Postecom CA3`，serial 1041121（与 SID 一致） |
| `mozilla-generated-by-openssl.pkcs7.der`（OpenSSL 生成，分离签名） | 4247 | **sha1** / RSA（4096，512B 签名） | 3 | 是/是 | 3621–3716 | ✅ `CN={02b860db-…},ST=CA,O=Addons Test…`（消息内嵌 2 张证书） |
| `smime-signature-generated-by-thunderbird.p7s`（Thunderbird/NSS，分离签名） | 2865 | **sha512** / RSA（4096） | 6（含 smime_capabilities、`1.3.6.1.4.1.311.16.4`、encrypt_key_pref） | 是/是 | 1701–2328 | ✅ `CN=Loris Zinsou <lzinsou@protonmail.com>` |

矩阵中每个样本的候选验证结果一致：`rfc5652_set_0x31=True`，`wire_implicit_a0=False`、`sequence_0x30_substitution=False`、`attrs_contents_only=False`（见 `evidence_json/*.json` 的 `verifications[].candidate_results`）。这说明 `0xA0→0x31` 的字节规则跨 asn1crypto 生态夹具、OpenSSL 产物、NSS/Thunderbird 产物普遍成立。

---

## 五、哪些字节真正参与签名：主夹具的完整证据

### 5.1 主夹具数字台账

原始文件 SHA-256：`43b1ca637ba72735c80b360e2dcb12c42b2bc0261cb00d483545b6bcad8e19ad`。

signedAttrs 线上字段（偏移 1537–1644，107 字节）完整 hex：

```
a069
  3018 0609 2a864886f70d010903 310b 0609 2a864886f70d010701        # content_type=data
  301c 0609 2a864886f70d010905 310f 170d 3135303533303133313233385a  # signing_time=2015-05-30 13:12:38Z
  302f 0609 2a864886f70d010904 3122 0420
       a130e287905a58157a44547ab9bcaed300f3ec3e97ff032079349d62aa20a51d  # message_digest
```

- 线上 A0 字段 TLV 的 SHA-256：`7b6a32d1f34e0338d5be3e28f01461da92daec26528300465bd673978e617b10`（**不**是签名输入）。
- 签名预像 P31（`31 69` + 同上 105 字节）SHA-256：`0dcae99284b0d99e58439206054ba29224abcadfcf3102576c34e7e4fb6868f3`。
- 错误的 P30（`30 69 …`）SHA-256：`684ea467d64f6701b217cfa046c868d7bcb1bbf77705bf7569b68d40fe580bef`。
- `SignerInfo.signature`：256 字节 RSA-2048 签名（与 `tests/test_cms.py:489-501` 常量一致），其 SHA-256 `44a2f1755fac2aaa21d8cefe1ed5e1dfdb5cb7cf430573cbfd73a2b8f92c8e59`。
- 用消息内嵌证书（与 `tests/fixtures/keys/test-der.crt` 字节相同，subject/serial 与 SID `issuerAndSerialNumber` 匹配）的公钥做 `RSA-PKCS1v15 + SHA-256` 验证：**P31 通过；P30、A0 原样、contents-only 均不通过**。

### 5.2 两条链的独立闭合

1. 内容链：`SHA-256(eContent)` = `a130e287…a51d` = `message_digest` 属性值 ✅。
2. 属性链：`RSA_verify(cert_pub, signature, P31, PKCS1v15, SHA-256)` = True ✅。
3. 结构一致性：`content_type` 属性 = `data` = eContentType；属性顺序为 DER 排序；字段在原文中唯一定位。

这三步合起来构成完整取证闭环：签名证明"这套属性（含该内容摘要）"未被篡改；内容摘要证明"该属性集绑定的是这份负载"；证书/SID 把签名者身份绑定到密钥（身份信任另见第八节边界）。

### 5.3 篡改与异常样本的对照价值

- 翻转签名区一个字节 → OpenSSL 报 `rsa_ossl_public_decrypt:padding check failed` / `CMS_SignerInfo_verify:verification failure`。
- 翻转 message_digest 属性区内一个字节（偏移 1604）→ OpenSSL 报 `ossl_cms_si_check_attributes: attribute error`（属性摘要核对失败先于/独立于签名路径）。
- **indefinite 样本的边界案例**：其 P31 属性签名用叶证书验签 **通过**，但当前封装的 57310 字节 XML 的 SHA-256 为 `3fbbe77442c195103aee024788a7b1a99d93e8b7…`，与属性中的 `message_digest = 7593221394182bb9b04ad16b7ac1bf846a04794f9127c3d15e56d369a7cc0d5d` **不相等**；XML 内含 `XXXXXXXXXXXXXXXX`、`Prova6` 等匿名化痕迹，签名时间为 2016-05-10。合理推断该夹具在签名后被匿名化/改动过负载（或来自被处理过的采集样本），OpenSSL 对其整体 `cms -verify` 报 `CMS_SignerInfo_verify_content:verification failure (cms_sd.c:988)`。这个样本说明：**属性签名有效与内容摘要匹配是两个独立结论**，取证工具必须分别报告，不能用一个总的"验证失败"掩盖"签名字节重建正确但负载已变"这一事实。
- mozilla/Thunderbird 为分离签名（eContent 缺失），OpenSSL 报 `check_content: no content (cms_smime.c:83)`；但属性签名本身不依赖负载，P31 验签照常通过；要核对 message_digest 需补充外部原始内容。

---

## 六、从已解析对象重新编码能否替代原件

| 提取/重建方式 | 产出字节 | 与签名预像 P31 的关系 | 能否替代原件用于验签 |
|---|---|---|---|
| 原始缓冲切片 `raw[offset:end]`（A0 字段）后 `A0→31` | 原始 P31 | 定义上就是标准重建 | **主路径，首选**；以验签通过为正确性证明 |
| 未变异解析对象 `sa.dump()`（缓存路径）后 `A0→31` | 同原始 A0 切片 | 与上相同（实测相等） | 可以，且无需自己切偏移；但建议与原始缓冲定位交叉核对 |
| `sa._header + sa._contents + sa._trailer` | 同原始字段 | 同上 | 可以（使用了库的实例属性，属半私有接口） |
| `cms.CMSAttributes(list(sa)).dump()`（用已解析子对象新建集合） | 库生成的 `31` DER，排序+最小长度头 | 规范样本下 `== P31`（实测 True 且验签通过）；非规范顺序/长度下可能不同 | **仅当原件 signedAttrs 已是规范 DER**；可作交叉验证 |
| `sa.dump(force=True)` / 访问后触发 `_set_contents` | 规范化 DER（排序、最小长度、子元素重编码） | 同上条件 | 同上；会改变对象缓存状态，取证中避免 |
| 从 `.native`（OrderedDict/list）重新构造 `CMSAttributes({...})` | 完全由语义数据生成 | 会丢失原始顺序、长度形式、未知属性的原始编码细节（未知 OID 可能无法按原规格还原） | **一般不能**；只反映"语义等价的新编码"，不能证明原件签的就是这些字节 |
| 对解析树做过 `__setitem__/append/del` 后的 `.dump()` | 变异后集合的编码 | 集合已改变，原签名必然不匹配（变体 4 实测 False） | **绝不能**用于验证原签名 |

**判定结论**：

- asn1crypto 的设计使"**只读解析 + `.dump()`**"成为原件的忠实回显（缓存原始 TLV），因此在取证管线中让业务代码照常 `ContentInfo.load()` 并读取属性，并不会破坏签名字节的可得性；
- 但"**从已解析对象重新编码**"在取证语义上是一条**派生路径**：它的字节正确性依赖"原件恰为 DER 规范编码"这一未经事先保证的前提。本仓库样本（含三个真实生产者样本的 signedAttrs 字段）恰好都满足，所以实验中重编码与原始切片等价；对未知证据，必须以原始字节切片重建 + 公钥验签作为锚点，重编码结果只用于解释差异和辅助展示；
- 若原始切片重建验签失败而规范化重编码候选验签成功，说明样本的线上编码非规范、签名者实际对规范化独立编码签名（或反之），此时应同时保存两套字节与验证结果，由鉴定人结合生产者/采集背景判断，工具不得自动替换证据字节。

---

## 七、不改变现有读取行为的取证接入方案

### 7.1 设计原则

1. **旁路只读**：取证逻辑放在独立模块/进程/sidecar，输入是证据文件原始 `bytes`；不修改 `asn1crypto` 包源码、不猴子补丁、不改变现有 `ContentInfo.load` 及业务读取路径的任何行为。
2. **原始缓冲为唯一证据源**：所有送入哈希/验签的字节优先取自原始缓冲切片；解析对象只用于语义导航（找 SignerInfo、属性 OID、算法、证书）。
3. **不变异取证对象**：不在取证路径上调用 `__setitem__/append/del`、不调用 `dump(force=True)`；需要规范化视图时另建对象或在副本上进行。建议取证时对原始字节单独 `load` 一份，与业务对象隔离。
4. **密码学锚点裁决**：重建规则（`A0→31`）是标准与代码分析的结论，但每个案件都应以"用可信证书验签通过"作为该重建正确的实证；多候选（31/30/A0/重编码）并行验证并记录。
5. **分层记录**：文件哈希、字段偏移与字节哈希、解析出的语义、摘要比对、验签结果、证书信息分别落证；不确定项显式标注，不输出单一布尔结论。

### 7.2 参考实现

`forensic_scratch/cms_forensics.py` 是按上述原则编写的可运行参考实现（仅依赖 `asn1crypto` 与 `cryptography`）：

```bash
python3 -I forensic_scratch/cms_forensics.py <cms.der> [--cert external.der|.pem] [--json]
```

它对每个 SignerInfo 输出：SID、摘要/签名算法、签名长度与哈希；signedAttrs 的标签/class/implicit、原始 header hex、长度形式、TLV 长度与 SHA-256、在原文中的绝对偏移与出现次数；RFC 重建 P31 的长度/SHA-256/前缀；四个候选预像的 SHA-256 与逐证书验签结果；属性线上顺序、是否 DER 排序、是否整体 DER 规范；`message_digest` 属性值与重算 eContent 摘要的比对（分离签名标记 `econtent_present=false`）；内嵌证书（及 `--cert` 外部证书）的 subject/issuer/serial 与各候选验证结论。已对 7 个夹具生成 `forensic_scratch/evidence_json/*.json` 与 `evidence_cms_signed.txt`。

### 7.3 核心接入代码骨架

```python
import hashlib
from asn1crypto import cms
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

def forensic_signing_bytes(raw: bytes, signer) -> dict:
    sa = signer['signed_attrs']                 # CMSAttributes, implicit [0]
    # 1) 取回解析时保留的原始字段 TLV（未变异对象的 dump 与之等价）
    tlv = sa._header + sa._contents + (sa._trailer or b'')
    assert tlv[0] == 0xA0 and sa.class_ == 2 and sa.tag == 0
    # 2) RFC 5652 5.4 / RFC 2315 9.3：IMPLICIT [0] -> SET OF 0x31，其余原样
    signing_input = b'\x31' + tlv[1:]
    # 3) 用 SignerInfo.digest_algorithm 与签名算法做验签（证书来自
    #    SignedData.certificates 中按 SID(issuer+serial / SKI) 匹配的证书，
    #    或外部可信证书库；链验证另做）
    sig = signer['signature'].native
    digest = signer['digest_algorithm']['algorithm'].native      # 'sha256'/'sha1'/...
    cert = cx509.load_der_x509_certificate(cert_der)
    hash_cls = getattr(hashes, digest.upper())   # 'sha256' -> hashes.SHA256
    cert.public_key().verify(
        sig, signing_input,
        padding.PKCS1v15(), hash_cls())
    return {
        'raw_sha256': hashlib.sha256(raw).hexdigest(),
        'sa_offset': <用 parser 扫描 raw 匹配 tlv 得到>,
        'sa_tlv_sha256': hashlib.sha256(tlv).hexdigest(),
        'signing_input_sha256': hashlib.sha256(signing_input).hexdigest(),
        'verify': True,
    }
```

实际工程中验签分派应覆盖 RSA-PKCS1v15/RSA-PSS/ECDSA/DSA（参考模块 `verify_signature()` 已实现），并对每个候选预像分别尝试，避免把算法/填充不匹配误判为字节错误。

### 7.4 偏移与完整性定位

- 用 `asn1crypto.parser._parse` 自写递归 TLV walker（参考 `scan_tlvs`）记录每个字段的绝对区间；以 `sa_tlv` 精确匹配定位 signedAttrs 偏移，要求出现次数为 1（多匹配时结合 SignerInfo 序号与父路径消歧）。
- 同时记录整个证据文件的 SHA-256、signedAttrs TLV 的 SHA-256、P31 的 SHA-256，形成可独立复核的字节指纹。
- 若证据经过封装（PEM、ZIP、邮件 MIME、PDF 内嵌），先在各自容器中提取原始 DER 字节并对提取出的字节单独哈希；`pem.py` 可用于 PEM 解包但取证应保留 PEM 原文与 DER 两层哈希。

### 7.5 必须递归处理的嵌套与多签名情形

- `SignerInfos` 可含多个 SignerInfo，各自独立提取/验签。
- `counter_signature` 是 **signedAttrs 内**的 `SignerInfos` 属性（OID `1.2.840.113549.1.9.6`）：每个 countersigner 有自己的 signedAttrs，**同一规则递归适用**（其 P31 是它自己的签名输入；注意 RFC 要求 countersignature 的 signedAttrs 中不得含 content-type）。
- `signature_time_stamp_token`（`1.2.840.113549.1.9.16.2.14`）、`microsoft_nested_signature`（`1.3.6.1.4.1.311.2.4.1`）、`microsoft_time_stamp_token`（`1.3.6.1.4.1.311.3.3.1`）的值是嵌套 `ContentInfo`（通常为 TimeStampReq/Resp 或另一 SignedData），需进入嵌套 CMS 重复本流程；时间戳令牌自身的签名覆盖其内部 SignedAttributes。
- `AuthenticatedData` 等其他 CMS 类型也有同类 `signedAttrs`/`mac` 结构，可复用同一字节重建规则。
- 分离签名（`.p7s`、S/MIME）需要外部原始内容才能核对 `message_digest`；属性签名验签不需要内容。

### 7.6 与现有读取行为的兼容性

- 接入方式是"新增消费者"而非"修改读取器"：现有代码继续用 `cms.ContentInfo.load(data)` 做业务解析；取证模块接受同一 `data` 与已解析对象作为可选导航。
- 不依赖任何新增依赖之外的改动；`asn1crypto` 的解析结果在只读使用下字节保真（本报告全部断言与 815 个既有测试通过可佐证）。
- 若希望在不引入 `cryptography` 的环境中只做字节提取与摘要，可仅使用 `cms_forensics` 的提取/哈希部分；验签可交给 OpenSSL CLI（把 P31 写成文件后 `openssl dgst -<alg> -verify cert.pem -signature sig.bin P31.bin`，或对整文件用 `openssl cms -verify` 做交叉验证）。

---

## 八、可信性判断边界

**可以确立的结论（在证据与工具链完整时）**：

1. 报文结构与字段语义（asn1crypto 解析正确、测试覆盖的类型范围内）。
2. 某段确切字节就是线上 signedAttrs 字段及其偏移、哈希；以及按标准重建的 P31 字节。
3. 若用与 SID 匹配且受信的证书公钥验签 P31 通过，则**密码学上可证明该签名由对应私钥对 P31 这一字节序列生成**——这反过来证明重建规则对该样本正确，即使编码非规范。
4. 若 `H_digest(eContent) == message_digest` 属性值，则签名属性集确实绑定了所提取的这份负载字节（在摘要算法安全的前提下）。
5. 排序/长度/规范性质等编码事实（可由字节检查与库行为复现）。

**不能仅凭本分析确立的事项**：

- **证书信任与身份**：嵌入证书可能过期、被吊销、链不完整、用途不符或本身是攻击者自签；本报告的验签使用消息内嵌证书，只证明"与该证书密钥匹配"，不构成 RFC 5280 路径验证。生产取证须做链验证、有效期/吊销（CRL/OCSP）、KeyUsage、SID↔证书 issuer/serial 或 SKI 的严格匹配（RFC 5652 §5.6 允许任意获取公钥方式，但责任在验证方）。
- **签名算法与参数安全**：SHA-1/MD5、弱 RSA/DSA 长度等样本（mozilla 夹具为 SHA-1 + RSA-4096）在当代鉴定中的证明力需按鉴定标准评估；算法是否存在实现缺陷不在 asn1crypto 范围。
- **证据链（chain of custody）**：本报告分析的是仓库内夹具；真实案件中原始文件的提取、哈希固化、保管链需由取证流程保证，脚本输出不能替代。
- **非规范/损坏样本的签名预像归属**：当 `A0→31` 切片验签失败时，可能是偏移/提取错误、BER 非规范导致签名者的"独立 DER 编码"与线上切片不同、证书选择错误、算法分派错误、多签名者混淆，或签名确实无效/被篡改。参考实现的多候选验签用于区分这些情形，但**最终归因需要鉴定人判断**；工具不得在某个重编码候选偶然验签通过时就把重编码字节当作"原件签名字节"写入结论而不标注其派生性质。
- **负载完整性**：属性签名有效只保护 signedAttrs（含其中的 message_digest）；若 `message_digest` 与当前 eContent 不符（如 indefinite 夹具的匿名化情形），说明负载在签名后被改动/替换或提取有误，此时签名对"原负载"的证明仍在（属性中的摘要值是证据），但当前负载不是被签的那份。
- **asn1crypto 的角色边界**：它是 ASN.1 解析/编码器，不是 CMS 验证库；解析器刻意兼容 BER 且不做签名验证，`load()` 成功只代表结构可解析，不代表签名有效或编码合规。报告中所有"验签通过"均由 `cryptography`/OpenSSL 独立完成。

**建议的结论表述分级**：

- *结构事实*："该文件为 CMS SignedData，含 N 个 SignerInfo，signedAttrs 位于偏移 X–Y，编码为 …"；
- *字节事实*："签名输入重建为 P31（SHA-256 …），与原始字段仅首字节不同"；
- *密码学事实*："使用证书 …（指纹 …）公钥，RSA-PKCS1v15/SHA-256 验证 P31 成功/失败"；
- *信任结论*："在证书链 …、有效期 …、吊销状态 … 的条件下，签名者身份可认定为 …"（由独立 PKI 验证环节给出）。

---

## 九、复现实验与产物清单

所有脚本位于 `forensic_scratch/`（工作区内新增，未修改 `asn1crypto/` 包代码；仓库 `tests/` 全量 815 测试通过）：

| 文件 | 作用 | 关键输出 |
|---|---|---|
| `cms_forensics.py` | 取证参考实现（提取/重建/摘要比对/多候选验签/JSON CLI） | `evidence_cms_signed.txt`、`evidence_json/*.json`（7 个样本完整报告） |
| `experiment_matrix.py` | 7 夹具 × 4 候选预像 × 嵌入证书验签矩阵 | `matrix_output.txt` |
| `experiment_diversity.py` | 同语义集合的乱序/非最小长度/重编码/变异对照实验 | `diversity_output.txt` |

三个脚本均以 `python3 -I <script>` 直接运行（`cms_forensics.py` 会自行把仓库根加入 `sys.path`）；分析过程中另有若干一次性路径探查脚本已删除，其结论已并入上述正式脚本与本报告。

复现命令（在仓库根目录）：

```bash
python3 -m pytest tests/ -q                      # 815 passed（基线未受影响）
python3 -I forensic_scratch/cms_forensics.py tests/fixtures/cms-signed.der
python3 -I forensic_scratch/cms_forensics.py tests/fixtures/smime-signature-generated-by-thunderbird.p7s --json
python3 -I forensic_scratch/experiment_matrix.py
python3 -I forensic_scratch/experiment_diversity.py
# OpenSSL 交叉验证
openssl cms -verify -in tests/fixtures/cms-signed.der -inform DER -noverify -out /tmp/content.bin
```

外部标准原文（分析时下载于 `/tmp`，未入库）：RFC 5652 <https://www.rfc-editor.org/rfc/rfc5652> §5.4/§5.6；RFC 2315 <https://www.rfc-editor.org/rfc/rfc2315> §9.3。

---

## 附录 A：关键代码位置索引

| 主题 | 位置 |
|---|---|
| `SignerInfo` 字段与 `signed_attrs={'implicit': 0}` | `asn1crypto/cms.py:605-614`（610） |
| `CMSAttributes(SetOf)` / `CMSAttribute(Sequence)` 与 OID 动态规格 | `asn1crypto/cms.py:172-189`、`997-1008` |
| `ContentInfo` / `EncapsulatedContentInfo` | `asn1crypto/cms.py:521-542` |
| `SignedData` 与 v1/v2 encap 规格回调 | `asn1crypto/cms.py:621-647` |
| `ContentInfo._oid_specs` 分派表 | `asn1crypto/cms.py:972-982` |
| TLV 底层解析（原始 header/content/trailer 切片、indefinite） | `asn1crypto/parser.py:140-243` |
| DER 最小长度头生成 | `asn1crypto/parser.py:246-292` |
| `Asn1Value.dump` 缓存优先语义 | `asn1crypto/core.py:632-663` |
| 标签归一化（implicit→class_/tag） | `asn1crypto/core.py:320-400` |
| `Sequence.contents` 脏检查重算 | `asn1crypto/core.py:3458-3495` |
| `Sequence._set_contents`（tuple 原始拼接快路、复位脏标记） | `asn1crypto/core.py:3673-3709` |
| `Sequence._parse_children`（懒元组） | `asn1crypto/core.py:3881-4015` |
| `SetOf._set_contents`（`sorted(child_encodings)`） | `asn1crypto/core.py:4817-4840`（排序在 4836） |
| `Any` 原始字节与再解析 | `asn1crypto/core.py:875-1022` |
| `_build` 挂接原始 `_header/_trailer` | `asn1crypto/core.py:5438-5668`（5653-5655） |
| `_parse_build` 入口 | `asn1crypto/core.py:5671-5706` |
| #256 脏标记复位回归测试 | `tests/test_core.py:1017-1077`（嵌套计数 `171-181`、`1032-1042`） |
| 主夹具属性/签名常量断言 | `tests/test_cms.py:366-502`（449-501） |

## 附录 B：一句话取证操作准则

> 对 CMS 签名，**从原始报文里定位 `SignerInfo.signedAttrs` 的完整 TLV（线上首字节 `0xA0`），把首字节换成 `0x31`、其余字节一字节不动，得到的就是 RFC 5652/RFC 2315 规定的签名摘要输入**；`message_digest` 属性另指 eContent 的值字节；只读解析对象的 `.dump()` 保真但重编码是派生路径；最终以受信证书公钥验签作为字节重建正确的锚点，并把结构、字节、密码学、信任四个层次的结论分开记录。

# cfb_props — CFB 第 3 版文档摘要流自定义属性安全编辑

把复测站的校准编号、复测标记等**用户定义属性**（MS-OLEPS 自定义属性）按名称
新增、替换或删除，写回复检仪器产出的复合二进制文件（CFB / OLE2，MS-CFB 第 3 版，
512 字节扇区）。源 CFB 只读、永不修改；输出是一份从零重建、可被普通读者打开的
新 CFB，除 `\x05DocumentSummaryInformation` 外的每条流路径与字节保持原样。

## 解决的问题

olefile 能读文档摘要流里的自定义属性，但没有按名称写属性的入口；调用者若想改一个
`RunId`，必须自己提供整条编码后的摘要流。本包提供：

* 严格、带定位的 MS-OLEPS 解码（节/属性越界、属性重叠、名称/值歧义、字符串或向量
  截断一律明确报错）；
* 按名称的增、改、删，可写类型为 Unicode 文本（VT_LPWSTR）、有符号 32 位整数
  （VT_I4）、布尔（VT_BOOL）；
* 原样保留内置摘要节字节，以及用户定义节里**未被编辑**的任何属性（含 olefile 无法
  解释的供应商类型/向量）的名称、属性 ID 与原始编码字节；
* 全新 CFB 重建，自动处理摘要流在小流（<4096，MiniFAT）与普通流（FAT）之间的跨越。

## Python API

```python
from cfb_props import read_custom_properties, update_custom_properties, DELETE

# 读取：{名称: CustomProperty(property_id, type, value)}
props = read_custom_properties("instrument.cfb")
run_id = props["RunId"].value          # str / int / bool，或 RawProperty

# 一个原子批次：新增 + 替换 + 删除
report = update_custom_properties(
    "instrument.cfb",
    {
        "RunId": "RT-2026-00042-é-中文",  # str -> VT_LPWSTR（可含任意 Unicode）
        "CalibNo": 4242,                  # int -> VT_I4（有符号 32 位）
        "Retest": True,                   # bool -> VT_BOOL
        "Obsolete": DELETE,               # 删除该名称
    },
    "instrument-retest.cfb",
)
print(report.added, report.replaced, report.deleted, report.unchanged)
```

类型与命名规则：

* 新属性名必须为非空 ASCII，且不含控制字符；名称按 MS-OLEPS 规则在节内大小写不敏感
  匹配，匹配到既有属性时沿用其原属性 ID 与原始名称拼写。
* 文本一律以 VT_LPWSTR（UTF-16LE）写入，因此即使原代码页是 Windows-1252，新文本也能
  包含该代码页无法表示的字符；节的代码页属性本身保持不变。
* 供应商使用的未知类型通过 `RawProperty(type, raw)` 暴露；未编辑时其 TPV 原始字节、
  名称与属性 ID 在输出中逐字节保留。

低层编解码接口（无 CFB 依赖，便于单独处理摘要流字节）：

```python
from cfb_props import (
    parse_property_set_stream, rebuild_user_defined_section,
    encode_property_set_stream,
)
pss = parse_property_set_stream(raw_bytes)
new_section = rebuild_user_defined_section(pss.user_defined, {"RunId": ...})
new_stream = encode_property_set_stream(pss, new_section)
```

## 命令行

```bash
python3 -I /workspace/cfb-props list instrument.cfb
python3 -I /workspace/cfb-props set instrument.cfb out.cfb \
    --str "RunId=RT-001" --int CalibNo=4242 \
    --bool Retest=true --delete Obsolete
```

退出码：`0` 成功；`2` 参数/批次错误；`3` 畸形属性流或 CFB；`5` 输出/提交错误。

## 严格校验语义（畸形即报错，错误可定位）

错误统一为 `OlepsFormatError`，消息带 `stream` / `section` / `property_id` /
`section_offset` 上下文中可用的部分。覆盖：

* 流短于头部、字节序标记非法、版本非 0/1、节数非法；
* 节偏移与头部/GUID 数组重叠或越界、节声明大小超出流、节与节互相重叠；
* 属性标识表超出节、属性偏移指向节外、同一属性 ID 重复；
* 两个属性的字节区间重叠（按偏移排序逐对检查）；
* 已知类型（含 VT_LPSTR/VT_LPWSTR/VT_BSTR/各 BLOB 类、VT_VECTOR 与
  VT_VECTOR|VT_VARIANT）的长度前缀、字符计数或元素数量导致截断；
* 字典（pid 0）非 VT_BLOB、条目计数与实际条目不符、名称越过 blob、字典引用了不存在
  的属性、自定义属性缺少字典名、字典内同名/同 ID 歧义。

无法据类型标签计算长度的供应商类型不报错：其归属由属性偏移表确定，原始字节按“到下一
个属性偏移为止”保留，仍参与越界与重叠检查。

## 失败契约与进程内复用

* 整个批次先完成解析、校验与编码，之后才创建临时文件；任何失败都不会产生成品，已存在
  的目标文件字节不变，同目录临时文件（`.cfb-props-*.tmp`）随即清理。
* 源路径与目标路径指向同一 inode 时明确拒绝。
* 无跨调用全局状态：同一进程先处理一份畸形记录失败，随后处理合法记录照常成功
  （自测 T6 覆盖）。

## 保留与重建语义

* 内置摘要节（FMTID D5CDD502… 之外的节）整体按原始字节复制。
* 用户定义节重建时：pid 0 字典与 pid 1 代码页重新生成，代码页值不变；既有自定义属性
  沿用原属性 ID，未编辑者原样复制其 TypedPropertyValue 字节；新属性取最小空闲
  属性 ID（≥2）。行为版本（流版本 0/1）保持，v0 与 v1 两种字典线格式分别正确处理。
* 目录树完整保留（含嵌套存储、空流），存储/流记录的 CLSID、标志位、创建/修改时间戳
  原样保留；红黑树兄弟链接按 CFB 规则重新构建为合法树。
* 摘要流从小流长大为普通流（或反向缩小）时，设备与复测站都能读到原有供应商属性与新增
  文本（自测 T3/T5 覆盖 4096 边界往返）。

## 实现说明与依赖

* 生产代码仅依赖 Python 3.11 标准库，外加工作区中已有的 `cfb_delivery.strict_cfb`
  严格 CFB 读取/校验器（用于读取源文件与回读校验成品）。CFB 写入器在本包
  `rewriter.py` 内独立实现。
* olefile 0.47 用作独立的 CFB 容器读者交叉验证。注意：olefile 0.47 的
  `get_userdefined_properties` 对 v0/v1 字典名称的解析存在固有偏移缺陷（对真实 Office
  文件也返回乱码名称），因此属性名称的互操作以自测中独立的规范只读解析器
  （`cfb_props_selftest/independent_oleps.py`）为准；olefile 仍能正确按偏移读取本包
  输出的类型与值。

## 自测

```bash
python3 -I /workspace/cfb_props_selftest/run_selftest.py
```

97 项断言，覆盖：增改删与类型往返、CP1252/CP1200 与超代码页 Unicode、4096 边界双向
跨越、内置节与供应商未知类型逐字节保留、嵌套树与全流字节一致、源文件不变、12 类畸形
矩阵的定位错误与无成品、原子性与同进程复用、v0/v1 字典、真实 Office `.doc` 输入。

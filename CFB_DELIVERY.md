# cfb_delivery — 复核站 CFB 安全交付能力

把仪器复合二进制文件（CFB / OLE2，MS-CFB 第 3 版，512 字节扇区）中**获准的流**
原样取出，重建一份只含这些流及其祖先存储的干净 CFB，交给复核站。源文件只读、
永不修改；交付失败时收件文件保持原状。

实现仅使用 Python 3 标准库（开发环境为 Python 3.11，Linux x86_64），不依赖
olefile 或任何第三方包；`olefile` 仅在自测中作为独立读者交叉验证产物。

## 为什么不是“用 olefile 清空流”

olefile 的 `write_stream` 只能把**等长**数据写回已存在的流（长度不同即报
`data must be the same size`），而且它就地改写原文件：非空内部流的原路径、
文件空闲区、流末尾松弛字节、已删除目录记录里的残留都仍在同一份文件里。
本能力走的是另一条路：**严格解析并全量校验源 CFB → 沿链流式复制获准字节 →
从零重建最小合法 CFB → 回读逐字节校验 → 同目录临时文件 + 原子 rename 提交**。

## 命令行

```bash
# 方式一：重复 -a 指定获准流完整路径（/ 或 \ 分隔，按 CFB 名称规则
# 大小写不敏感匹配；输出目录名保留源文件中的原始大小写）
python3 -m cfb_delivery \
  --input  /data/instrument.cfb \
  --output /review/delivered.cfb \
  --allow  Calibration/offset.bin \
  --allow  Waveforms/raw.wav \
  --json

# 或根目录启动器（任意 cwd 可用）
/workspace/cfb-deliver -i /data/instrument.cfb -o /review/delivered.cfb \
  -a Calibration/offset.bin -a Waveforms/raw.wav

# 位置参数形式：INPUT OUTPUT PATH [PATH ...]
python3 /workspace/deliver_cfb.py /data/instrument.cfb /review/delivered.cfb \
  Calibration/offset.bin Waveforms/raw.wav

# 清单文件（JSON）。paths 的每项可以是分隔符字符串，也可以是显式段数组
# （段数组对名称本身含分隔符或控制字符的情况无歧义，例如 olefile 夹具里的
# "\x01CompObj"）：
cat > job.json <<'JSON'
{
  "input":  "/data/instrument.cfb",
  "output": "/review/delivered.cfb",
  "paths": [
    "Calibration/offset.bin",
    ["Waveforms", "raw.wav"],
    ["\u0001CompObj"]
  ]
}
JSON
python3 -m cfb_delivery --manifest job.json --json

# 只列出/校验一份 CFB 的全部树可达路径（不产出文件）
python3 -m cfb_delivery list /data/instrument.cfb --json
```

退出码：`0` 成功；`2` 参数/清单错误；`3` 源 CFB 畸形或版本不受支持
（stderr 给出原因与结构位置/路径）；`4` 清单路径缺失或所选路径是存储目录；
`5` 输出/提交错误；`6` 其他意外错误。

## Python API

```python
from cfb_delivery import deliver

report = deliver(
    "/data/instrument.cfb",
    ["Calibration/offset.bin", ["Waveforms", "raw.wav"]],
    "/review/delivered.cfb",
)
print(report.to_dict())
# report.entries: DeliveredEntry(path, name, size, layout=normal|mini|empty,
#                               source_sid, output_sid)
```

`deliver(input_path, approved_paths, output_path, *, verify=True)` 无跨调用
全局状态：同一进程内先交付一份被拒绝的畸形文件，再交付下一份合法文件即可
（自测 `T4` 的复用序列覆盖此点）。

也可以单独使用严格解析器：

```python
from cfb_delivery import StrictCfb
with StrictCfb.open("/data/instrument.cfb") as cfb:
    entry = cfb.resolve(("Calibration", "offset.bin"))  # 大小写不敏感
    with open("/tmp/out.bin", "wb") as f:
        for chunk in cfb.open_reader(entry).iter_chunks(1 << 20):
            f.write(chunk)
```

## 覆盖范围与校验语义

* CFB **第 3 版**（512 字节扇区、64 字节小扇区、cutoff=4096）中的普通流
  （≥4096 字节走 FAT 链）、小流（<4096 走 MiniFAT/mini 流）、空流、嵌套
  存储；输出按源分类保留 normal/mini/empty 布局。
* 路径按 CFB 名称规则匹配：UTF-16LE 名称、NameLength/终止 NUL 校验、
  同一存储内大小写不敏感重名检测、`/` 与 `\` 均可作为字符串分隔符；
  显式段数组按精确段匹配（仍大小写不敏感）。
* **全文件严格校验，包括未获准流**。以下情况一律 `CfbFormatError`，
  消息带结构位置或相关路径/sid：
  - 坏魔数（`header.magic`，给出实际字节）、文件短于头或大小非扇区对齐；
  - 版本/扇区位移/字节序/mini 位移/cutoff 不符（仅支持 v3）；
  - DIFAT（头部 109 项 + 附加 DIFAT 链）越界、成环、重复列出同一 FAT 扇区、
    声明计数与链不符；FAT 长度不足以覆盖全部扇区、FAT 项为非法保留值或
    越界指针、FAT/DIFAT 扇区自标记不符；
  - 目录链截断/越界/成环、目录项名称非法、sid=0 非 Root、多个 Root、
    目录树指针越界/指向未分配项/成环/同一记录被多处引用；
  - 每条流链（FAT 与 MiniFAT）越界、成环、遇到分配表标记、声明长度超出
    链容量、mini 扇区超出 mini 流范围；
  - **两个不同流（或流与系统链）实际占用同一分配单元**：按扇区/小扇区
    建立属主图，冲突时报出双方路径与单元号及文件偏移。
* 源文件以只读方式打开（`rb` + `fstat`），交付前后可用哈希核对不变。

## 输出文件的最小化与防泄漏

重建的 CFB 只包含：Root Entry、获准路径的全部祖先存储、获准流记录；
目录树为合法红黑树（全黑平衡着色之外的标准 RB 插入）。其余字节只有：

* 成品必需的头/DIFAT/FAT/目录/MiniFAT 结构；
* 规范填充：扇区内未用字节与目录空槽为 `0x00`，FAT 未用项为
  `0xFFFFFFFF`（FREESECT），MiniFAT 末扇区未用项同为 FREE。

获准流按链的**逻辑顺序**只复制声明的 `size` 字节：普通流末扇区尾部松弛、
小流末 64 字节尾部填充都不会被复制；源文件的空闲区秘密、废弃目录记录
（type 0 槽位及其名称/残留字段）、未获准流的名称与内容均不可能进入产物。
提交前还会用本包严格解析器重新打开临时产物，核对目录集合恰为获准路径+
祖先，并对每条获准流做分块逐字节比较；通过后才 `os.replace`。

## 内存与磁盘

* 所有表用 `array('I')` / `bytearray` 紧凑存放（256 MiB 波形对应 FAT 约
  2.1 MiB、属主图约 2.1 MiB、链数组约 2.1 MiB；链环检测用每单元 1 字节的
  visited 图而非 Python int 集合）。
* 数据复制与回读校验均为 1 MiB 分块，`ChainReader` 一次只持有一个分配
  单元。无子弹进程。
* 自测 `cfb_delivery_selftest/mem_probe.py` 在同进程采样 VmRSS：
  256 MiB 获准普通流（含多段非零采样）+ 3 条小流的完整交付，
  **请求窗口峰值 RSS 增量约 35 MiB（上限 96 MiB）**；CLI 子进程峰值
  常驻约 49 MiB。交付约 5–6 秒（热缓存）。
* 临时文件位于收件文件同目录（保证同文件系统原子 rename），失败即删除；
  允许使用本地临时磁盘。

## 失败时的收件文件契约

* 收件路径已存在：只有临时文件完整写入并校验通过后才原子替换；任何失败
  都删除临时文件，原收件文件字节不变（自测用哨兵哈希/内容双重核对）。
* 收件路径原先不存在：失败后该路径不会被创建（只可能在同目录留下随即
  清理的 `.cfb-delivery-*.tmp`）。
* 收件路径与源文件是同一文件（或硬链接/同一 inode）时明确拒绝，保护源。
* 收件父目录不存在、收件路径是目录等情况在创建临时文件前报错。

## 自测

```bash
# 101 项断言：富夹具功能/泄漏扫描、真实 olefile .doc（控制字符名与
# 4096 边界）、路径选择错误、11 类畸形矩阵、原子性、同进程复用、
# CLI 子进程（含 JSON 清单、位置参数、反斜杠路径）、空流/全量真实
# 流/Unicode 名称等边界。
cd /workspace/cfb_delivery_selftest
python3 -I run_selftest.py

# 生成 256 MiB 夹具并测量 RSS（约 30 秒生成 + 10 秒测量）
python3 -I cfb_factory.py big /tmp/cfb_selftest/big256.cfb 256
python3 -I mem_probe.py
```

自测会用 `/workspace` 下的 olefile 0.47 作为独立读者，对每份产物做
`OleFileIO` 打开、目录比对与流字节比对，并对产物原始字节做禁用标记/
UTF-16 名称扫描。

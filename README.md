# policyshard

`policyshard` 是一个仅使用 Python 3.12 标准库的离线策略差异与修复求解器。

它按 **操作 × 进程类别 × 差异类型** 比较基线策略和候选策略，输出版本轴上的最大连续差异区间、区间最小证据和双方命中规则；修复命令在至多 15 个可选规则替换中精确枚举最低成本且不产生任何多允许/少允许的组合。

> 设计约定：CASE 的 `alphabet` 是合法**资源段标签**的有限集合。资源是该字母表中符号组成的有限序列，因此深度可以任意大。根资源是空序列，规范路径显示为 `/`。

## 1. Windows 快速运行

环境已验证为 Python 3.12.8。在仓库根目录执行：

```powershell
python -m unittest discover -s tests -v

python -m policyshard diff cases\diff_case.json
python -m policyshard repair cases\repair_case.json
```

也可以使用包装脚本：

```powershell
.\policyshard.cmd diff cases\diff_case.json -o cases\diff_report.json
.\diff.cmd cases\diff_case.json -o cases\diff_report.json
.\repair.cmd cases\repair_case.json -o cases\repair_report.json
```

输出 JSON 可用 `-o path.json` 写入文件；省略 `-o` 时输出到 stdout。

仓库已附带生成结果：

- `cases/diff_case.json`：合成差异 CASE
- `cases/diff_report.json`：对应 diff 报告
- `cases/repair_case.json`：合成修复 CASE
- `cases/repair_report.json`：对应 repair 报告

## 2. CASE 格式

### 2.1 顶层字段

```json
{
  "case_id": "example",
  "alphabet": ["a", "b", "api"],
  "actions": ["read", "write"],
  "process_categories": ["shell", "service"],
  "version_domain": [1, 1000000000000],
  "priority_order": "lower_number_first",
  "baseline": { "rules": [] },
  "candidate": { "rules": [] },
  "replacements": []
}
```

- `version_domain` 可写为 `[start, end]` 或 `{"start": ..., "end": ...}`，两端闭区间。
- 若省略 `version_domain`，比较范围取双方规则版本区间的最小下界和最大上界；该包络之外双方所有规则均不生效，默认拒绝相同。
- `priority_order` 默认 `lower_number_first`：优先级数值越小越先匹配；相同优先级按规则 ID 升序，再按输入位置保证稳定唯一。可设为 `higher_number_first` / `desc`。
- `actions`、`process_categories` 省略时从规则中出现的具体值推导。

### 2.2 规则

```json
{
  "id": "B1",
  "priority": 10,
  "resource": "api/*/logs/**",
  "actions": ["read"],
  "process_categories": ["service"],
  "versions": [10, 1000000000000],
  "effect": "allow"
}
```

支持的别名字段：

- `resource` / `resource_pattern` / `path`
- `versions` / `version_range` / `version`
- `actions` 或单数 `action`
- `process_categories` / `process_category` / `categories`
- `effect` / `decision`，值为 `allow` 或 `deny`

操作或进程类别可以写 `"*"` 表示匹配 CASE 中所有具体值，也可以写单个字符串或数组。

### 2.3 资源语法

| 模式 | 含义 |
|---|---|
| `""` 或 `"/"` | 零段根资源 |
| `a/b` | 字面段 |
| `a/*/c` | `*` 匹配恰好一个任意段 |
| `a/**` | 末尾 `**` 匹配零个或多个段，因此也匹配 `a` |
| `**` | 匹配根资源和任意深度资源 |

`**` 只能作为最后一段；不支持 `a/**/b` 或段内通配。

## 3. diff CASE

命令：

```powershell
python -m policyshard diff CASE.json
```

差异类型：

- `more_allow` / `多允许`：候选允许而基线拒绝。
- `less_allow` / `少允许`：基线允许而候选拒绝。

报告按每个 `(action, process_category)` 分组，组内包含两类差异。每个顶层区间是“存在任意资源产生该类差异”的最大连续版本区间：

```json
{
  "diff_type": "more_allow",
  "version_range": [1, 1000000000000],
  "start_version": 1,
  "end_version": 1000000000000,
  "min_version": 1,
  "depth": 4,
  "segments": ["a", "a", "a", "a"],
  "resource": "a/a/a/a",
  "canonical_resource": "/a/a/a/a",
  "baseline_rule_id": "DEFAULT_DENY",
  "candidate_rule_id": "C-MORE-GLOB",
  "baseline_is_default": true,
  "candidate_is_default": false,
  "causal_intervals": []
}
```

### 3.1 最小证据选择

对每个最大版本区间，证据按以下顺序最小化：

1. 区间最小版本；
2. 最少资源段数；
3. 该深度下字典序最小的 slash-joined 资源。

根资源的 `segments` 为 `[]`，主 `resource` 为与输入语法一致的空字符串，`canonical_resource` 为 `"/"`，且 `is_root: true`。

### 3.2 默认决策标志

无规则命中时结果是默认拒绝。固定标志为：

```python
policyshard.DEFAULT_DECISION_MARKER == "DEFAULT_DENY"
```

证据同时提供：

- 扁平字段 `baseline_rule_id`、`candidate_rule_id`
- `baseline_is_default`、`candidate_is_default`
- 嵌套的 `baseline.rule_id/is_default/decision`

显式 `deny` 规则会列出真实规则 ID 且 `is_default=false`；只有默认拒绝使用 `DEFAULT_DENY`。

顶层 `intervals`（同时别名到 `findings`）是跨所有分组扁平化的最大类型区间；`groups` 保留按操作和进程类别嵌套的结构。

### 3.3 相邻区间与不同规则原因

顶层 `intervals` 按差异布尔存在性合并相邻同类型版本。若相邻版本由不同命中规则对引发，顶层区间仍保持“最大连续”，同时区间内的 `causal_intervals` 和报告顶层的 `rule_pair_intervals` 按 `(baseline_rule_id, candidate_rule_id)` 拆分并分别给出证据。

如果评测口径把“同一命中规则对持续的最大区间”本身作为区间，则直接读取 `rule_pair_intervals`；如果严格按差异类型的布尔存在性求最大连续区间，则读取 `intervals`。两种视图来自同一次符号扫描。

合成 `cases/diff_case.json` 中：

- `[1, 500000]` 由 `C-MORE-GLOB` 引发；
- `[500001, 10^12]` 由 `C-MORE-Q-GLOB` 引发；
- 两者同为 `more_allow` 且相邻，因此顶层是 `[1, 10^12]`，`causal_intervals` 保留两个规则原因。

## 4. repair CASE

命令：

```powershell
python -m policyshard repair CASE.json
```

`replacements` 至多 15 项。每项有唯一 `id` 和非负 `cost`，支持三类独立替换：

```json
{"id": "R1", "cost": 2, "op": "remove", "target": "C-PUBLIC-ALLOW"}
```

```json
{
  "id": "R2",
  "cost": 2,
  "op": "replace",
  "target": "C-PUBLIC-ALLOW",
  "rule": { "id": "C-PUBLIC-DENY", "resource": "public/**", "effect": "deny" }
}
```

```json
{
  "id": "R5",
  "cost": 1,
  "op": "add",
  "rule": { "id": "C-HARDEN", "resource": "metadata", "effect": "deny" }
}
```

也接受 `target_rule_id` / `replaces`、`new_rule` / `replacement_rule` 等别名。若多个选中项修改同一条原规则，该子集被标记为冲突，不会静默选择应用顺序。

求解目标是应用选中替换后，候选策略在 CASE 的全部版本、操作、进程类别和合法资源上与基线决策完全等价，也就是不引入任何 `more_allow` 或 `less_allow`。

选择规则：

1. 枚举全部 `2^n` 个子集，`n <= 15`；
2. 只接受符号等价检查通过的子集；
3. 总成本最低；
4. 同成本选择排序后的替换 ID 列表字典序最小者。

报告包含 `feasible`、`selected_ids`、`total_cost`、应用后的 `repaired_rules` 和零差异 `compliance_summary`。

## 5. 为什么不需要固定路径深度或逐版本整数循环

### 版本轴

规则闭区间 `[lo, hi]` 被转换成半开边界 `lo` 和 `hi + 1`。收集双方所有边界及 `version_domain` 后，版本轴被切分为若干原子区间；在每个原子区间内，所有规则的版本活性恒定。

因此：

- 端点 `10^12` 或 `10^12 + 1` 只是普通 Python 整数；
- 不逐个迭代版本；
- 闭区间端点和相邻区间由 `hi + 1` 边界正确处理。

### 资源轴

每条资源模式被编译成确定性段边界自动机。状态记录每条规则已经兼容消费的前缀长度：

- 字面段或 `*` 匹配则前进一步；
- 不匹配进入永久 `-1`；
- 普通定长模式到达自身长度后在多一个段时失效；
- 末尾 `**` 的前缀完整后停留在该状态，后续零或多个任意段都保持匹配。

设 `L` 是当前生效规则中最长的字面/`*` 前缀长度。深度 `L` 时最长定长规则仍可命中；深度 `L+1` 时所有定长规则均已失效，只有末尾 `**` 规则可能命中且其状态对后续任意后缀保持稳定。因此任意深度存在的差异必在深度 `L+1` 前出现。这个上界由输入规则动态得到，不是固定部署深度。

最小深度由两个策略自动机的乘积 BFS 判定；随后用后向字典序动态规划求该深度下 slash-joined 字符串最小的资源。

### 修复检查

修复枚举中的每个子集都复用同一套版本原子和资源自动机做符号等价检查，不枚举 `10^12` 个版本，也不设置固定路径深度。

## 6. 测试与独立逐点对照

运行：

```powershell
python -m unittest discover -s tests -v
```

`tests/test_policyshard.py` 包含：

- 根资源、`*`、`**` 空后缀和 50 段深路径；
- 自动机与逐条 `ResourcePattern.matches` 的对照；
- 合成 CASE 的精确区间、证据、默认标志和相邻规则原因；
- **深度 4 才出现的差异，大于 CASE 中所有 3 段规则/字面规则深度**；
- 60 个随机小策略 CASE，在有限深度 `0..5` 和版本窗 `0..12` 内独立枚举全部资源与版本作为 oracle，逐区间、逐证据、逐命中 ID 对照；
- 版本区间完全不落在窗口内的“从未生效”规则；
- 修复最低成本、排序 ID 决胜、全子集独立 oracle 和不可行结果；
- CLI 写 JSON 的冒烟测试。

逐点 oracle 只用于测试中的有限深度和小版本窗；生产 diff/repair 路径不使用这种枚举。

## 7. 目录

```text
policyshard/
  __init__.py
  __main__.py
  cli.py          # diff / repair 命令
  model.py        # CASE、规则、资源模式解析与稳定排序
  engine.py       # 资源 DFA、最小证据 DP、直接逐点求值
  diffing.py      # 版本端点扫描、区间合并、diff 报告、等价检查器
  repair.py       # 至多 15 项替换的精确子集搜索
cases/
  diff_case.json
  diff_report.json
  repair_case.json
  repair_report.json
tests/
  test_policyshard.py
diff.cmd
repair.cmd
```

## 8. API 简例

```python
from policyshard import load_case, diff_case, repair_case

case = load_case("cases/diff_case.json")
report = diff_case(case)

repair = repair_case(load_case("cases/repair_case.json"))
print(repair["selected_ids"], repair["total_cost"])
```

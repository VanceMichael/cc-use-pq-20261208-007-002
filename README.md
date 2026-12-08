# 海冰交接台

海上观测站、测绘班和调度岗通过小型归档交接同一区段的资料。台账按区段和周期保存已接受的冰量网格、航迹和通告。项目的示例资料均为合成输入，不能用于实际通航决定。

## 本地运行

使用 Node.js 22。项目锁定 TypeScript 及 Node 类型声明。环境准备完毕后运行：

    npm test
    npm run build
    npm run acceptance
    npm start

服务默认监听本地 4175 端口，PORT 和 ICE_DESK_DIRECTORY 分别指定端口和台账目录。请为每个运行实例指定独立台账目录。命令行工具使用同一种台账格式，通过 node dist/src/cli.js --help 查看本地命令。

HTTP 的 POST /archive 接收 application/octet-stream 类型的二进制归档，POST /inspect 查看解码结果而不写台账（可带 ?list=<清单指纹> 预览打捞）。GET /receipts 可按区段、指纹和处理状态过滤（状态含 committed、blocked、salvaged），GET /districts/{district}/brief 查看简报，GET /districts/{district}/archive?issuer=station 下载所选来源的数据。GET /health 返回服务状态。归档接收回复 committed、duplicate、blocked 或 invalid；blocked 的完整回执可以回查。

损坏索引的打捞走独立发送清单：POST /send-list 上传投递方生成的清单字节（ICSL 二进制或等价 JSON，内容寻址保存，返回 sha256 指纹），POST /salvage?list=<指纹> 上传损坏归档并登记打捞批次；GET /salvages 与 GET /salvages/{id} 回查批次和逐帧解释，POST /salvages/{id}/verify 以 JSON `{ "approve": true, "confirm": ["tile/11"], "note": "..." }` 完成值班核实。缺少对通告依据变化的逐条确认时返回 409 与 protectedChanges，批次保持 pending；`{"approve": false}` 驳回。POST /archive 也支持 ?list=<指纹>，等价于归档与清单一起提交。

## 归档与记录

归档使用大端字节序。ICED 标记后依次是版本、来源、周期分钟、长度前缀的区段编号和记录数。每条记录依次保存类型、压缩标记、编号、存储长度、展开长度及存储字节校验和，之后是记录体。记录体以修订号开头。网格使用游程表示冰量，航迹引用网格并保存位置和相对分钟，通告引用两者并附级别、截止分钟和原因。

归档大小不超过 4 MiB。记录和整个归档的展开体积也有独立限制。能确认记录边界时，台账保留错误位置和原因并接收合格记录；无法确认结构完整性的归档只保留回执。收件先核对同来源和引用，再写入周期。查询及导出读取已提交的台账，已办归档按传输字节核对重投。

站点提供网格，测绘班可提供网格或航迹，调度岗提供通告。相同编号应核对修订和来源，冲突内容会出现在回执上。航迹只引用同一周期的网格，通告的航迹和网格需要一致。低置信度、路径超界和已到期的记录不会成为当前通告的依据。

## 损坏索引与发送清单打捞

搬运可能破坏某一条记录的帧索引（帧头长度或编号字段）。普通顺序扫描会在损坏处遇到无法成立的边界并按包结束处理，使后面本来完好的网格失去交接机会。投递方可以在打包时另行生成**原发送清单**（`ICSL` 二进制，或带 `format: "ice-send-list"` 的 JSON）：它逐条记录帧序号、帧头绝对偏移、类型/编号/长度等元数据和存储体 CRC32，与归档帧头相互独立。

打捞规则：

- 只按清单给出的绝对位置取帧，用清单校验和核对记录体并完整解码；绝不扫描记录内容里碰巧相似的字节来切帧。未被任何清单帧覆盖的字节区间（含尾部自洽的疑似帧）只在报告的 `ignored`/`lookalikes` 中说明，不会进入周期。
- 每一帧都有处置结论：`recovered`（`list-matched` 或 `index-repaired`）或 `skipped`（校验失败、截断、解码失败等，附帧号、偏移、原因且 `terminal: false`）。损坏帧被跳过后，其后的帧仍按各自清单位置恢复，`dispositions` 与回执可以解释跳过哪些帧、后续观测如何保留。
- 只有与原发送清单逐条对得上且完整解码的观测才会成为打捞候选。清单与归档头的区段/周期/来源不一致时拒绝打捞。
- 打捞结果先写入台账的待核实批次（`salvages`，状态 `pending`），**不改动周期、简报和已签发通告依赖的数据**。同一归档字节若已有 blocked 原始回执，打捞只新增批次并关联该回执；原始回执永不改写或删除，重复提交同一归档与清单返回原批次。
- 值班员核实后执行 `verify`（HTTP `POST /salvages/{id}/verify` 或 CLI `verify DESK BATCH --approve`）。若批次会改变现行有效通告所依赖的网格/航迹（`protectedChanges`，含通告编号），必须在 `confirm` 中逐条给出已核实的 `tile/..`、`track/..` 编号，否则批次保持 pending 并返回需确认清单；`--reject` 驳回后周期不变。批准并入时仍走同一套来源权限、修订优先、冲突和引用复核规则。

命令行流程示例：

    node dist/src/cli.js sendlist good.iced send.icsl
    node dist/src/cli.js receive desk damaged.iced send.icsl   # 或 salvage desk damaged.iced send.icsl
    node dist/src/cli.js salvages desk LDW-EAST
    node dist/src/cli.js verify desk <batch-id> --approve --confirm=tile/11 --note=值班员已核对

`npm run acceptance` 包含“破坏帧头长度 → 无清单留下 blocked 回执 → 清单打捞三帧 → 确认闸门 → 核实后冰量更新、原始回执保留”的端到端示例。

# EasyTier、FastP2P 与 Dots2Dots 的一跳直连策略

2026-12-10 核验。比较对象是 EasyTier `d6a1b6dc5cd6`、FastP2P C 客户端 `fabf3a3f2dd4`，以及本次现场修复后的 Dots2Dots。上游链接固定到实际审阅的提交。本次没有在故障现场的两台设备上运行另外两款产品。[EasyTier 源码快照][et] · [FastP2P 源码快照][fp]

Dots2Dots 的直连验收要求两端确认同一选路修订号，活动路径是对端的 UDP、TCP 或 QUIC 地址，并能双向交付加密业务数据。STUN 只证明指定观察者看到了一个映射。控制消息送达、一次 TCP `connect()` 成功或经中继交换数据分别记录。

## EasyTier

| 上游情形与入口 | Dots2Dots 的对应方式及边界 |
|---|---|
| **地址发现与直接拨号**。先考虑已有监听 URL、可路由的局域网和公网候选。UDP 检测器提供公网地址、锥形或对称分类及易预测方向。`OpenInternet` 组合通常交给直接连接。未知分类、禁用对称打洞等配置会改变方法选择。[直接连接][et-direct] · [STUN][et-stun] · [方法表][et-method] | **已接入**。发布签名的本机接口、IPv4/IPv6、STUN 与已取得的网关映射候选。节点可以直接尝试 UDP、QUIC、TCP。`nat::from_observations` 单独记录映射与过滤，缺乏过滤证据时可保留 `unknown`。[发现][discovery] · [画像][nat] |
| **ConeToCone**。发起方先向对端选择可收包的监听器，以事务 ID 注册观测，再从自己已绑定的套接字测映射并发首包。对端可从选中的监听器反向发送，命中后继续隧道握手。[客户端][et-cone] · [服务端][et-server] | **有对应机制**。已认证的双方协商 `Offer → Ready → Go`，记录双方计划代次、事务及各自持有的本地套接字。双方从约定套接字发送，用数据面 PONG 确认。具备公共可达端点时原有直接拨号也可先收敛。两端以 D2D/1 通信。[会合控制记录][record] · [套接字与事务][pair] |
| **SymToCone 的可预测分支**。由对称端发起；一侧集中发往固定监听器，另一侧根据报告的公网 IP、映射基准和增减方向尝试相邻端口。[分派][et-method] · [客户端][et-sym] · [响应端方向窗口][et-easy-server] | **有对应机制**。`SymmetricTarget` 从多套接字向已测固定端点开孔，`ConeSniper` 按对端观测、端口步长和端口块匹配。支持同一本地套接字的两个 WAN 端点，也允许角色根据稍后收到的画像升级。[原调度][punch] · [双 WAN 与迟到画像用例][network-tests] |
| **SymToCone 的困难分支**。对称端持有套接字阵列，固定监听器以同一事务对已通告的多个公网 IP 执行带进度的随机端口尝试。上游困难分支阵列常量为 84，命中后取出实际收到包的套接字。[客户端][et-sym] · [困难分支][et-hard-server] · [套接字所有权][et-array] | **有对应机制，参数不同**。Dots2Dots 采用有预算的阵列、触发前后采样及分层端口遍历，同时在代次内检查具体候选对。四出口、目标相关映射与端口相关过滤的受控用例检验了双向载荷。公网里能否在映射失效前命中仍取决于链路。[UDP 调度][punch] · [会合][pair] · [端到端用例][network-tests] |
| **EasySymToEasySym**。两端都须被识别为顺增或顺减，较小节点 ID 发起。原版交换预测基准、双端方向和事务 ID，阵列大小为 25，按各自方向修正基准端口 20；响应方可返回忙，双方在约定等待期内试连。[方法表][et-method] · [发起方][et-easy-both] · [响应方][et-both-server] | **有双顺序专用分支，预测方式不同**。两端均报告单队列有向步长时，各自从同一保留套接字向四个不同 IP 的既有观察者依次采样。同公网 IP 的三段差值必须完全相同且与画像步长一致。双方仅交换一个推断端点，在附加事务中定时互发；预期端口越界或证据过期会保留原试连路径。局部网关测试分别以 +3、−2 分配，双方均选中预测的下一映射并交换加密载荷。EasyTier 的 25 套接字、±20 偏移和忙应答仍是另一套实现。[严格采样][sequence] · [会合][pair] · [双端网关用例][sequence-tests] |
| **HardSym ↔ EasySym、HardSym ↔ HardSym**。正常开启对称打洞时，`get_punch_hole_method` 对这些双对称组合返回 `None`。单看“支持 NAT4”的介绍无法推断这个分支会执行。[方法表][et-method] | **Dots2Dots 有额外尝试**。`DualSymmetric` 可以尝试受限阵列和分布式候选。在双侧完全随机、按目标 IP 与端口分别分配、严格过滤的网络上，有限时限内的成功率仍缺少双方网关的实测数据。[调度][punch] · [映射与过滤夹具][fixture] |
| **TCP 映射交换、同时打开与反向连接**。发起端跳过 TCP `Unknown` 及对称类，响应端跳过 `Unknown`。交换各自所选端口的映射，从本地端口先拨对端；其中一端可以在先前出站的端口监听，接收另一端的反拨。[入口、RPC 与角色门控][et-tcp] | **有对应机制，监听生命周期不同**。Dots2Dots 交换本轮候选与监听端点，从可复用监听端口同时拨号，已有监听器并行收包。对精确匹配签名通告且有本机映射证据的监听器，另一端还能提前从普通源端口反拨。认证和选路仍独立完成。[TCP 实现与测试][tcp] · [选路][selection] |
| **显式映射、重试与转发**。上游 UDP 监听器可由 IGD 或 NAT-PMP 建立租约，后台打洞根据特性、`lazy_p2p` 和退避策略调度。共享节点可协助信令和转发。[映射接口][et-map] · [重试策略][et-policy] | **同类功能**。PCP、NAT-PMP、UPnP 租约单独建立、续租和释放；本机接口变化后重测。控制中继可维持连接或先承载业务，认证通过的直连可升级为活动路径。Dots2Dots 依赖自己的协调会话；EasyTier 的去中心化路由图及按需策略是另一种部署方式。[网关映射][mapping] · [切网与升级测试][network-tests] |

## FastP2P

| 公开客户端情形与入口 | Dots2Dots 的对应方式及边界 |
|---|---|
| **网关调度与时序**。`learn_punch_plan` 读取角色、绝对开始时间或相对延时、轮次、种子、RTT 抖动、对端跳数和同 CGN 地址提示。UDP 发送、接收与传统模式由两端画像共同选择。[网关计划][fp-plan] · [UDP 角色][fp-role] | **部分覆盖**。D2D/1 有自己的认证会话、代次、事务、角色和相对延时，保留初始路径及复测。公开快照提供 FastP2P 客户端对计划的消费逻辑；官方服务端如何从全局数据生成计划、种子与同池提示，在该仓库中无实现供验证。[会合控制][record] · [调度][pair] · [上游仓库说明][fp-readme] |
| **本地、双栈与同 CGN 候选**。选择可用地址族，交换可达的私网候选，可接收网关的 `sameCgnPool` 与内层 WAN 地址。业务口可按设备选取并跨启动复用，同号用于 TCP/UDP。[地址族][fp-family] · [计划][fp-plan] · [业务端口配置][fp-business] | **部分覆盖**。Dots2Dots 使用本机和辅助接口、同子网候选、网关返回的内层地址，以及可达的公网 IPv6。主 UDP 与 QUIC 共用套接字，TCP 单独监听。没有 FastP2P 网关提供的同池判定，也未采用其固定业务端口跨传输分配策略。[发现][discovery] · [共享 UDP][shared] · [节点][node] |
| **观察服务与网关映射**。UDP 采样支持 STUN 及改变应答来源；PCP、NAT-PMP、IGD 在可用网关上取得外部端点。外层 CGN 仍有自己的映射。[STUN][fp-stun] · [映射][fp-map] | **已接入**。Dots2Dots 使用多来源 STUN、原生中继 UDP 观察以及本网关租约。同一端口访问普通 STUN 成功，只提供映射证据；过滤结论要求相应的来源变化或保留推断状态。[NAT 画像][nat] · [网关映射][mapping] |
| **非对称端点、顺序映射与分裂稳定端口（Split-EIM）**。依据谁能稳定接收、固定端口组、是否仅依赖目标地址等信息决定发收方，并为顺序映射构建移动窗口。Split-EIM 有独立识别和分派条件。[Split-EIM][fp-split] · [角色][fp-role] · [UDP 主循环][fp-udp] | **部分覆盖**。固定端／目标端协作、增减步进、少量重复端口组、辅助套接字均进入候选。稳定端复测要求同一本地套接字经不同观察 IP 得到一致端点，同公网 IP 出现冲突端口时拒绝把该地址作为固定候补。FastP2P 完整角色决策表未逐分支复现。[画像][nat] · [候选][punch] · [复测][renewal] |
| **多公网出口、同出口多分配队列、漂移**。按出口记录端口与时间，结合队列、端口半区和亲和度选择尝试位置。[出口和亲和度][fp-affinity] · [实时采样][fp-sampler] | **部分覆盖**。Dots2Dots 保留观测者和实际映射，按出口交错试连，也会轮换同一公网 IP 上观测到明显不同端口的服务器。现场出现过同一出口约 25,000 与 43,000 的两组端口。这个轮换用例覆盖两组观测机会；逐出口多队列的完整归属、目标哈希及按时间投影仍有差异。[复测及用例][renewal] · [端口模型][nat] |
| **PBA、多个端口块与块溢出**。维护块边界、块头部与尾部、候选块组合。双方都有端口块时有独立的网格分派。[块识别][fp-pba] · [网格][fp-grid] · [分派][fp-udp] | **部分覆盖**。Dots2Dots 有块及末端识别、预热前后采样、多个已观测块、块溢出候选及候选数受限时的补充窗口。已有四出口溢出及端口数上限相关用例；两侧 PBA 格点的逐轮计划与 FastP2P 有别。[UDP 候选与测试][punch] · [端到端用例][network-tests] |
| **双顺序、困难对称与多套接字相遇**。`tick_udp_punch` 在双侧顺序交叉、目的地哈希、多序列与 PBA 组合、双困难生日匹配等条件下分派，各有参与套接字、等待及轮次条件。[UDP 主循环][fp-udp] | **部分覆盖**。Dots2Dots 有已验证的双端单步长会合、目标侧阵列、双对称遍历，以及独立的候选对事务。通用概率搜索与有限端口集合覆盖，可以通过本地模型检验；这两项不能验证 FastP2P 各专项分派在同一时间窗内的效果。双随机 APDM 的真实成功率待测。[打洞引擎][punch] · [会合][pair] · [夹具][fixture] |
| **TTL 预热与发送节奏**。根据跳数校准、当前角色和链路决定是否低 TTL 预热，使用分轮和微间隔调度。命中的 UDP 槽位成为业务 fd，随后进入 QUIC 或其他协商的承载。[UDP 主循环][fp-udp] · [命中套接字][fp-commit] · [QUIC][fp-quic] | **部分覆盖**。Dots2Dots 有条件的低 TTL 预热、按轮与总额度发包、实测套接字的接收任务和 PING/PONG 确认。主 UDP 能与 QUIC 共享套接字；命中的辅助 UDP 套接字可直接承载 D2D 加密帧。按跳数自适应的全部节奏以及辅助 fd 直接升级为 QUIC 均未核验为对应实现。[调度][node] · [共享 UDP][shared] · [会合][pair] |
| **TCP 独立映射画像**。TCP STUN 及专用回显服务分类稳定性、步长、PBA、漂移、多个出口。另有 `tcp_level` 的异端口或异 IP 回连服务，从外部观察过滤行为。[TCP 画像][fp-tcp-nat] · [入站回调][fp-tcp-level] | **画像部分覆盖，入站过滤回调缺失**。Dots2Dots 的 TCP STUN 和原生中继 `/whoami` 提供监听端口的出站映射证据，可从不同观察者检查稳定性和同 IP 步长；已有观测可能变化时，在后续轮开始前还可从活跃 TCP 监听端口重新采样。双方反拨可信监听器可验证该次直连；缺少独立外部服务按指定来源 IP 与端口向监听器回连并判型的实验。[TCP 采样][tcp] · [原生中继][relay] |
| **TCP opener／dialer、直接反拨与同时打开**。角色由稳定映射、地址相关性、双方步长、端口块与网关提示共同决定，连接进入实际业务流程前还要确认。[角色][fp-tcp-role] · [拨号][fp-tcp-dial] | **有对应机制**。已有 `ConeOpener`、`SymmetricDialer` 和 `Simultaneous` 分工；本次增加可信监听器快速反拨。TCP 流先进入候选，再在该流上验证对端的认证回复，完成双方选路。当前角色模型保留 D2D/1 的字段和决策顺序。[本地 TCP 实现][tcp] · [选路][selection] |
| **TCP 复杂对称专项**。包含保留待完成连接、双侧步进交叉、多出口、PBA、随机候选以及回收已有连接的分支。[等待中的套接字][fp-held] · [双侧交叉][fp-cross] · [回收连接][fp-adopt] | **部分覆盖**。当前候选扩展、同端口拨号、分波拨号和有限并发已有实现。FastP2P 的整套 held-SYN 跨轮保留、按出口与 PBA 自适应的连接阵列和候选回收没有同条件端到端证据。[TCP 调度与测试][tcp] |
| **失败回退与重新尝试**。公开客户端通过网关信令建立会话，可以经中继承载 UDP/TCP 业务，后续可继续直连尝试。[客户端入口][fp-start] · [中继路径][fp-relay] | **同类功能**。Dots2Dots 的服务端中继与经其他节点转发均可维持业务，用独立路径类型统计。`relay_fallback_automatically_upgrades_back_to_direct_after_cooldown` 和 `three_node_peer_relay_forwards_end_to_end_encrypted_packets` 分别验证升级与转发。[端到端用例][network-tests] |

## 如何复核当前覆盖

| 要回答的问题 | 可直接运行或检查的用例 |
|---|---|
| 候选的编码、代次和事务边界是否一致？ | `interoperable_wire_vector_and_strict_record_boundaries` 校验 D2D/1 会合控制的固定字节向量、截断和非法字段。UDP 检查同时核对实际本地端口、远端来源和未完成的请求。[线格式][record] · [实际收发][pair] |
| 手机四出口及严格目标相关映射能否在模型中通信？ | `cone_and_four_blade_address_port_dependent_nat_exchange_encrypted_data` 在指定网关模型中要求双方交付业务载荷。`mapping_and_filtering_are_independent_for_all_nine_combinations` 单独核对映射和过滤组合。[端到端用例][network-tests] · [网关模型][fixture] |
| 辅助接口、备用端口和观测丢包是否覆盖？ | `stalled_round_recovers_on_a_fresh_secondary_port_and_stays_direct` 与 `stalled_round_recovers_when_both_original_ports_are_unusable` 检查实际选中端口和业务收发。`fixed_measurement_survives_one_silent_observer_but_checks_every_reply_for_conflicts` 单独验证一条观测路径丢包及矛盾回包。[端口恢复][network-tests] · [观察者用例][renewal] |
| 两侧顺序映射会否用错端口？ | `dual_directional_nat_uses_the_next_port_on_both_measured_sockets` 从每侧四个实际 STUN 应答取样；两个按目标分配的网关仅在收到发往同一远端 IP 和端口的出站包后才准许入站。检查双方实际选择的第五个端口、事务 PONG 与双向业务。`a_missing_or_different_wan_observation_cannot_publish_a_prediction` 检查缺失或跨 WAN 的观测。[网关用例][sequence-tests] |
| 一个 TCP 接受事件能否误报直连？ | `verified_tcp_listener_is_dialed_before_the_barrier_and_raw_accept_keeps_the_fallback` 和 `spoofed_transparent_proxy_accept_does_not_abort_real_simultaneous_open_wave` 覆盖反拨与仅完成 TCP 握手的候选。应用层能否跨两端传输，还需查看实际选路和加密载荷。[TCP 用例][tcp] |

`Dots2Dots-debug-1796887185.json` 记录了双方的 0.2.3 客户端、三轮有效 UDP 计划及中继转发。Windows 的 54 个成功探测回复全部经过中继；Windows 发出的 3,755 个业务字节与手机的接收计数一致。比较三款产品的现场直连率，还需要相同两条接入链路、相同时间预算，以及每款产品的一跳路径和双向业务记录。[此前的场景与测试口径](NAT-TRAVERSAL-VALIDATION.md)

[et]: https://github.com/EasyTier/EasyTier/tree/d6a1b6dc5cd66d6fba2771df81a75519587085f5
[et-direct]: https://github.com/EasyTier/EasyTier/tree/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/direct
[et-stun]: https://github.com/EasyTier/EasyTier/tree/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/stun
[et-method]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/common.rs#L81
[et-cone]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/client.rs#L52
[et-sym]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/client.rs#L341
[et-easy-both]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/client.rs#L470
[et-server]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/server.rs#L265
[et-easy-server]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/server.rs#L146
[et-hard-server]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/server.rs#L213
[et-both-server]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/server.rs#L896
[et-array]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/udp/socket_array.rs
[et-tcp]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/tcp.rs#L517
[et-map]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/port_mapping.rs
[et-policy]: https://github.com/EasyTier/EasyTier/blob/d6a1b6dc5cd66d6fba2771df81a75519587085f5/easytier-core/src/connectivity/hole_punch/policy.rs
[fp]: https://github.com/windows0041/fastp2p/tree/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642
[fp-readme]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/README.md
[fp-business]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/README.md#L69
[fp-family]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L3063
[fp-stun]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/stun.c
[fp-map]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/port_mapping.c#L529
[fp-plan]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L6562
[fp-role]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L7638
[fp-split]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L7038
[fp-affinity]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L5282
[fp-sampler]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L14097
[fp-pba]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L5696
[fp-grid]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L13831
[fp-udp]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L15498
[fp-commit]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L15118
[fp-quic]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/quic.c#L387
[fp-tcp-nat]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/tcp_nat.c#L1006
[fp-tcp-level]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/tcp_level.c#L219
[fp-tcp-role]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L9505
[fp-tcp-dial]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L10299
[fp-held]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L8564
[fp-cross]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L9452
[fp-adopt]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L10072
[fp-start]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L11112
[fp-relay]: https://github.com/windows0041/fastp2p/blob/fabf3a3f2dd4ace57e738bf3ed2c0e5478684642/src/client.c#L10998
[record]: ../crates/d2d-protocol/src/rendezvous.rs
[node]: ../crates/d2d-core/src/node.rs
[nat]: ../crates/d2d-core/src/nat.rs
[discovery]: ../crates/d2d-core/src/discovery.rs
[punch]: ../crates/d2d-core/src/punch.rs
[pair]: ../crates/d2d-core/src/node/rendezvous.rs
[renewal]: ../crates/d2d-core/src/punch_renewal.rs
[mapping]: ../crates/d2d-core/src/port_mapping.rs
[selection]: ../crates/d2d-core/src/selection.rs
[tcp]: ../crates/d2d-core/src/tcp_punch.rs
[shared]: ../crates/d2d-core/src/shared_udp.rs
[relay]: ../crates/d2d-core/src/relay.rs
[fixture]: ../crates/d2d-core/src/nat_fixture.rs
[network-tests]: ../crates/d2d-core/src/network_tests.rs

[sequence]: ../crates/d2d-core/src/node/easy_sequence.rs
[sequence-tests]: ../crates/d2d-core/src/node/easy_sequence/tests.rs

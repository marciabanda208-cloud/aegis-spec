# Aegis-Spec

[![自动检查](https://github.com/marciabanda208-cloud/aegis-spec/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/marciabanda208-cloud/aegis-spec/actions/workflows/checks.yml)

[English](README.md) · [架构与测量方法](docs/architecture.md) · [接入指南](docs/integration.md) · [MIT 许可证](LICENSE)

Aegis-Spec 是一个多租户 Python Web 服务的安全参考实现。你可以沿着一次请求，从会话令牌找到它有权访问的 SQLite 记录，再用测试观察两个客户端同时修改这条记录时会发生什么。

**Python 3.12+ · 运行时仅依赖标准库 · 支持离线基准测试**

## 三条命令试跑

在仓库根目录运行以下命令。测试使用临时数据库，基准测试在本地生成样本，无须准备账号或外部目标。

```sh
python -m unittest discover -v
python -m pip install -e .
aegis-bench --seed 42 --output local-report.json
```

打开 `local-report.json` 可以查看误判数、漏判数和五次 P99 测量。退出码为 `0` 表示本次运行的全部输入都得到了预期的校验结果。

## 从哪里开始读

| 你关心的问题 | 实现和行为 |
|---|---|
| 用户能访问哪个租户的数据？ | 会话绑定用户、租户和权限。路由先检查权限，再读取请求体。实体查询和写入都带上已认证的租户标识。[访问控制](src/security/aegis_guard.py) |
| 服务会接受哪些输入、连接哪些地址？ | JSON 和表单按字段白名单和类型校验。出站 HTTPS 校验域名及全部 DNS 结果，随后直接连接已校验的地址。[边界控制](src/architecture/boundary_controls.py) |
| 两个客户端同时更新，或者超时后重试，会怎样？ | 版本校验、状态变更和幂等回执在同一个 SQLite 事务中完成。相同请求可以凭原键取回已记录的结果。[状态机](src/architecture/state_guard.py) |

例如，两个客户端携带不同的幂等键，尝试把版本为 `0` 的实体从 `PENDING` 改为 `VERIFIED`。只有一个请求会把版本推进到 `1`，另一个会收到 HTTP 409。用成功请求的原键重试，服务会返回第一次的成功结果。[并发测试](tests/test_application.py)

## 怎样解读性能数据

每个种子生成 1,200 个有效和 1,200 个无效的嵌套 JSON 样本。种子 42、108、2026 的所有校验结果均与样本标签一致。在记录数据的机器上，种子 42 五次测量的 P99 中位数由 **0.1295 毫秒降至 0.0628 毫秒**。计时范围是进程内的输入校验，HTTP、数据库和排队时间均在范围之外。漏洞检测准确率尚未测量。[测量方法](docs/architecture.md) · [原始报告](artifacts/benchmark_report.json)

本地测试服务器只监听回环地址。出站域名白名单默认为空，多实例共享状态需要使用同一个本地 SQLite 文件，出站流量配额按实例计算。[默认策略](src/aegis_policy.json)

欢迎提交改进。修改边界行为或并发处理时，请附上回归测试。提交性能改动时，请附上随机种子、Python 版本和优化前后的两次测量结果。

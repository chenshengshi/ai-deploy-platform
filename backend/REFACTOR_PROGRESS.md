# 自助发布平台模块化进度

更新时间：2026-11-30

## 当前状态

- 线上地址：`http://36.250.234.182:7080`
- 当前已上线提交：以服务器健康检查确认的版本为准。
- 后端回归：`120 passed, 3 subtests passed`。
- 现有业务项目和数据未清除；后续测试采用重新发布，不删除项目。

## 已完成拆分

- 发布核心：构建、流水线、生命周期基础能力、日志、端口、运行快照、扩缩容、配置、网关和发布视图。
- `deployer.py` 已缩为兼容入口，核心执行位于 `deployment/`。
- 项目源码与集成分析：`project_data/integration_analysis.py`。
- 项目数据库查询、数据变更和结构迁移：`project_data/database_operations.py`。
- 项目删除预览和资源清理：`project_data/deletion.py`。
- 托管 MySQL/Redis 外部访问、端口池、白名单和 TCP 网关转发：`project_data/data_exposures.py`。
- 发布删除预览和资源清理：`deployment/deletion.py`。
- 发布计划、失败重试、外接服务发布前校验和恢复前检查：`deployment/plan_route.py`、`deployment/retry_route.py`、`deployment/external_preflight.py`、`deployment/recovery_route.py`。
- 证书库查询与删除：`certificate_routes.py`。
- 容器日志、文件浏览、上传下载和终端：`deployment/container_access.py`。
- 镜像仓库、权限和版本保护：`deployment/registry.py`。
- 启动配置与发布文件快照：`deployment/launch_config.py`。
- AI 发布跟进诊断：`chat/deployment_followup.py`。
- AI 对话编排和对话记录路由：`chat/service.py`、`chat/routes.py`。
- 数据库初始化与兼容迁移：`bootstrap/startup.py`。
- AI 模型设置：`system_settings/ai.py`。
- 品牌与外观设置：`system_settings/branding.py`。
- 审计、经验和保留数据：`audit_routes.py`。
- 发布创建、发布历史和发布前计划日志：`deployment/release_routes.py`。
- 发布详情、日志下载、网关检查、运行快照和容器重启：`deployment/inspection_routes.py`。
- 项目运行状态、扩缩容和副本状态：`deployment/runtime_view_routes.py`。
- 数据资源识别与受控 SQL 控制台：`project_data/resource_routes.py`。
- 网关目标发现、端口冲突校验与运行路由重建：`deployment/gateway_services.py`。
- 域名、SSL 证书、网关预览、策略和保存表单：`deployment/gateway_routes.py`。
- 启停、启动与回滚入口：`deployment/lifecycle_routes.py`。
- 容器终端 WebSocket：`deployment/container_access.py`。

## 2026-11-27 收尾问题

- “数产公司网站”源码分析长期显示“等待处理”。
- 根因：Worker 入口调用 `_source_workspace_metadata`，但主入口拆分后遗漏导入，后台不断报 `name '_source_workspace_metadata' is not defined`。
- 修复：从 `project_data.integration_analysis` 显式导入，并增加回归测试，确保 Worker 入口可访问同一实现。
- 上线后必须确认该项目状态从 `queued` 进入 `running/completed`，Worker 日志不再重复报错。

## 2026-11-27 线上回归结果

- “数产公司网站”源码分析已从长期 `queued` 恢复并完成到 `completed / 100%`，Worker 无重复错误。
- CRM 通过平台 AI 重新发布成功，新版本：`202611271738`，访问地址：`http://36.250.234.182:30003`。
- CRM 新版本前端返回 HTTP 200；后端认证接口在未登录状态返回预期 HTTP 401。
- 已从新版本切回旧版本 `202611271532` 并验证访问正常，再切回新版本 `202611271738` 并再次验证正常。
- CRM 的 API、Web 和共享 MySQL 均正常；MySQL 容器及原数据卷在两次切换过程中保持运行，未重建、未删除。
- 测试结束后新版本为线上版本，旧版本已停止，无排队或执行中的发布任务。

## 2026-11-30 发布编排回归

- 修复：`deployment/orchestrator.py` 在调用发布副本依赖源优化时遗漏 `optimize_staged_sources` 导入，导致分析阶段直接失败。
- 防回归：新增模块契约测试，发布编排若再次遗漏该依赖会在测试阶段失败。
- 真实验证：项目“设备管理系统-数转”新发布已完成构建、启动和 HTTP 200 访问验证，任务状态为 `success`；访问地址为 `http://36.250.234.182:30005`。
- 源码边界：AI 不再修改、提交或合并用户源码；诊断会明确提示用户在原仓库修正并提交，以避免后续拉取远端代码发生冲突。

## 2026-11-30 模块化收尾完成

- `main.py` 已清理为应用装配层：仅负责启动、全局权限拦截、AI 对话和健康检查。
- 发布、项目、数据资源、网关、证书、容器访问、系统设置与用户管理均由对应模块路由承载。
- 已移除主入口中遗留的数据资源开放和域名保存旧实现，避免两套逻辑并行演进。
- 新增回归测试，限制 `main.py` 只能拥有 `/api/chat` 与 `/api/health` 两个业务接口；新功能必须进入对应模块。

## 2026-11-30 项目环境变量边界

- 项目表单仅保存项目源码实际读取的变量名，例如 `MYSQL_HOST`、`DB_HOST`、`MINIO_ENDPOINT`。
- 外接/托管 MySQL、Redis 的选择由平台内部策略保存，不再写入用户项目环境变量。
- 发布前临时生成兼容运行参数，历史发布保持兼容；不修改用户源码和 Git 仓库。

## 每批验收规则

1. `python -m py_compile` 检查变更模块。
2. `PYTHONPATH=. pytest -q` 全量通过。
3. 检查 API 路径与方法不存在重复注册。
4. 推送 GitHub `origin/main` 和 TFS `tfs/main`。
5. 确认没有 `queued/running` 发布任务后更新平台服务。
6. 验证健康接口、AI 状态问答、历史发布配置、镜像仓库、删除预览和容器文件浏览。
7. 不清除现有项目和数据，不主动发布“设备管理系统-数转”。

import React, { useEffect, useMemo, useState } from "react";
import {
  Activity, ArrowUp, Bot, Boxes, CheckCircle2, ChevronRight, CircleAlert, CircleUserRound, CloudCog,
  Code2, Copy, Database, Download, ExternalLink, FileArchive, FolderGit2, Gauge, KeyRound,
  LoaderCircle, LogOut, MessageSquareText, Network, Play, Plus, RefreshCw, Search, Server,
  Settings, ShieldCheck, Star, Square, Tag, Terminal, Trash2, Upload, Users, X,
} from "lucide-react";
import { api } from "../../api";
import { copyText } from "../utils/clipboard";
import ProjectRuntime from "../runtime/ProjectRuntime";
import { dataContainerPattern } from "../runtime/runtimeUtils";

export default function ProjectDataResources({ project, canEdit, data, runtime, runtimeRefreshing, onRuntimeRefresh, onOpenDeployment, onRefresh, notify }) {
  if (!data)
    return (
      <div className="center">
        <LoaderCircle className="spin" />
      </div>
    );
  if (data.error)
    return (
      <div className="empty">
        <ShieldCheck />
        <h3>数据资源分析失败</h3>
        <button className="ghost" onClick={onRefresh}>
          <RefreshCw />
          重试
        </button>
      </div>
    );
  const runtimeDataContainers = (runtime?.environments || [])
    .flatMap((environment) => environment.containers || [])
    .filter((container) => dataContainerPattern.test(`${container.service || ""} ${container.name || ""} ${container.image || ""}`));
  const runtimeServiceKeys = new Set();
  runtimeDataContainers.forEach((container) => {
    const identity = `${container.service || ""} ${container.name || ""} ${container.image || ""}`.toLowerCase();
    const service = String(container.service || "").toLowerCase();
    if (service) runtimeServiceKeys.add(service);
    if (/mysql|mariadb/.test(identity)) runtimeServiceKeys.add("mysql");
    if (/redis/.test(identity)) runtimeServiceKeys.add("redis");
    if (/postgres/.test(identity)) runtimeServiceKeys.add("postgres");
    if (/mongo/.test(identity)) runtimeServiceKeys.add("mongodb");
  });
  // Credentials describe services that the platform may be able to create.
  // Only expose them when the current runtime really contains that data service,
  // otherwise source-code analysis can make an unused MySQL card look "live".
  const credentialItems = (data.managed_credentials || []).filter((item) => {
    const service = String(item.service || "").toLowerCase();
    return runtimeServiceKeys.has(service)
      || runtimeDataContainers.some((container) => `${container.service || ""} ${container.name || ""} ${container.image || ""}`.toLowerCase().includes(service));
  });
  const knownRuntimeServices = {
    mysql: { label: "MySQL", port: "3306", database: "" },
    redis: { label: "Redis", port: "6379", database: "0" },
  };
  runtimeDataContainers.forEach((container) => {
    const service = String(container.service || "").toLowerCase();
    const meta = knownRuntimeServices[service];
    if (!meta || credentialItems.some((item) => item.service === service)) return;
    credentialItems.push({
      service,
      label: meta.label,
      scope: "项目内部网络",
      host: service,
      port: meta.port,
      database: meta.database,
      username: "",
      password: "",
      runtime_only: true,
      exposure: (data.data_exposures || []).find((entry) => entry.service === service) || null,
    });
  });
  return (
    <div className="project-data-resources">
      <div className="panel data-ai-summary">
        <Bot />
        <div>
          <h3>AI 数据资源分析</h3>
          <p>{data.summary}</p>
          <small>分析来源：{data.source}</small>
        </div>
        <button className="ghost" onClick={onRefresh}>
          <RefreshCw />
          重新分析
        </button>
      </div>
      {!!credentialItems.length && (
        <details className="panel managed-credential-panel">
          <summary className="managed-credential-summary">
            <div className="managed-credential-summary-icon"><ShieldCheck /></div>
            <div>
              <h3>连接凭据</h3>
              <p>默认隐藏敏感信息，仅显示当前实际运行的数据服务</p>
            </div>
            <div className="managed-credential-summary-services">
              {credentialItems.map((item) => <span key={item.service}>{item.label}</span>)}
            </div>
            <span className="badge info">{credentialItems.length} 项 · 管理员可见</span>
            <span className="managed-credential-toggle">展开查看 <ChevronRight /></span>
          </summary>
          <div className="managed-credential-grid">
            {credentialItems.map((item) => (
              <ManagedCredentialCard
                key={item.service}
                item={item}
                projectId={project.id}
                notify={notify}
                onChanged={onRefresh}
              />
            ))}
          </div>
        </details>
      )}
      {runtimeDataContainers.length ? (
        <ProjectRuntime
          projectId={project.id}
          canEdit={canEdit}
          runtime={runtime}
          refreshing={runtimeRefreshing}
          onRefresh={onRuntimeRefresh}
          onGateway={() => {}}
          gatewayLoading={false}
          onOpen={onOpenDeployment}
          notify={notify}
          scope="data"
        />
      ) : (
        <div className="data-runtime-empty">
          <Boxes />
          <div><b>没有运行中的数据容器</b><span>当前项目未创建 MySQL、Redis 等平台托管服务</span></div>
          <button className="ghost" disabled={runtimeRefreshing} onClick={onRuntimeRefresh}>
            <RefreshCw className={runtimeRefreshing ? "spin" : ""} />刷新状态
          </button>
        </div>
      )}
      {canEdit && runtimeServiceKeys.has("mysql") && <ProjectSqlConsole project={project} notify={notify} />}
      {runtimeServiceKeys.has("mysql") && (data.migrations.length ? (
        <details className="panel migration-panel compact-tool-panel">
          <summary className="compact-tool-summary">
            <Code2 />
            <div><h3>表结构与迁移脚本</h3><p>执行前必须连接数据库并完成备份</p></div>
            <span className="badge info">{data.migrations.length} 个文件</span>
            <span className="compact-tool-toggle">展开查看 <ChevronRight /></span>
          </summary>
          <div className="migration-list">
            {data.migrations.map((x) => (
              <div key={x.path}>
                <Code2 />
                <span>
                  <b>{x.path}</b>
                  <small>
                    {x.kind} · 约 {x.statements} 条语句
                  </small>
                </span>
                <em className={x.risk}>
                  {x.risk === "high" ? "需要人工确认" : "低风险待核对"}
                </em>
              </div>
            ))}
          </div>
          <div className="data-next-step"><Bot /><span>{data.next_step}</span></div>
        </details>
      ) : (
        <div className="panel migration-empty-inline">
          <Code2 /><div><b>未发现迁移脚本</b><span>当前源码中没有 SQL 文件，无需执行迁移</span></div><span className="badge info">0 个文件</span>
        </div>
      ))}
    </div>
  );
}

function ProjectSqlConsole({ project, notify }) {
  const [sql, setSql] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [pending, setPending] = useState(null);
  const run = async (confirmation = null) => {
    if (!sql.trim() || busy) return;
    setBusy(true);
    try {
      const response = await api(`/projects/${project.id}/sql-console`, {
        method: "POST",
        body: JSON.stringify({
          sql,
          confirm_token: confirmation ? pending?.confirm_token : null,
          confirmation,
        }),
      });
      if (response.requires_confirmation) {
        setPending(response);
        setResult(null);
      } else {
        setPending(null);
        setResult(response);
        notify?.(response.kind === "query" ? `查询完成，共 ${response.row_count} 行` : "数据库变更执行成功", "success");
      }
    } catch (error) {
      notify?.(error.message, "error");
    } finally {
      setBusy(false);
    }
  };
  const columns = result?.columns || [];
  return (
    <details className="panel project-sql-console compact-tool-panel">
      <summary className="compact-tool-summary">
        <Database />
        <div><h3>SQL 控制台</h3><p>仅用于当前 MySQL；写操作必须二次确认并记录审计</p></div>
        <span className="badge info">{dataLabel(project)}</span>
        <span className="compact-tool-toggle">打开控制台 <ChevronRight /></span>
      </summary>
      <div className="sql-console-body">
        <textarea
          value={sql}
          onChange={(event) => { setSql(event.target.value); setPending(null); }}
          placeholder="输入单条 SELECT、SHOW、INSERT、UPDATE 或 DELETE SQL"
          spellCheck={false}
        />
        <div className="sql-console-actions">
          <small>一次只执行一条 SQL；表结构修改请使用迁移流程。</small>
          <button className="primary" disabled={busy || !sql.trim()} onClick={() => run()}>
            {busy ? <LoaderCircle className="spin" /> : <Play />} 执行 SQL
          </button>
        </div>
      {pending && (
        <div className={`sql-confirm-card ${pending.high_risk ? "danger" : "warning"}`}>
          <ShieldCheck />
          <div>
            <b>{pending.high_risk ? "高风险数据变更" : `${pending.operation} 数据变更`}</b>
            <span>{pending.high_risk ? "语句没有 WHERE 条件，可能影响整张表。" : "请核对 SQL，确认后才会真正写入数据库。"}</span>
            <small>校验值 {pending.digest}</small>
          </div>
          <button className={pending.high_risk ? "danger-button" : "primary"} disabled={busy} onClick={() => run(pending.confirmation_phrase)}>
            {pending.confirmation_phrase}
          </button>
        </div>
      )}
      {result?.kind === "query" && (
        <div className="sql-result-panel">
          <div><b>查询结果</b><span>{result.row_count} 行 · {columns.length} 列{result.truncated ? " · 已截取前 100 行" : ""}</span></div>
          <div className="query-table-wrap"><table><thead><tr>{columns.map((column) => <th key={column}>{column}</th>)}</tr></thead><tbody>{result.rows.map((row, rowIndex) => <tr key={rowIndex}>{columns.map((_, index) => <td key={index} title={row[index] || ""}>{row[index] || "—"}</td>)}</tr>)}</tbody></table></div>
        </div>
      )}
        {result?.kind === "data_change" && <div className="sql-change-success"><ShieldCheck /><div><b>执行成功</b><span>{result.result}</span></div></div>}
      </div>
    </details>
  );
}

function dataLabel(project) {
  return project?.name ? `项目：${project.name}` : "当前项目";
}

function ManagedCredentialCard({ item, projectId, notify, onChanged }) {
  const [visible, setVisible] = useState(false);
  const [copied, setCopied] = useState("");
  const [editingExposure, setEditingExposure] = useState(false);
  const [exposureBusy, setExposureBusy] = useState(false);
  const [exposureEnabled, setExposureEnabled] = useState(!!item.exposure?.enabled);
  const [externalPort, setExternalPort] = useState(item.exposure?.host_port || "");
  const [allowCidrs, setAllowCidrs] = useState((item.exposure?.allow_cidrs || ["0.0.0.0/0"]).join("\n"));
  const copyValue = async (key, value) => {
    await copyText(value || "");
    setCopied(key);
    setTimeout(() => setCopied(""), 1200);
  };
  const rows = [
    ["地址", "host", item.host], ["端口", "port", item.port],
    ["数据库", "database", item.database], ["用户名", "username", item.username],
  ].filter(([, , value]) => value !== "" && value != null);
  const savedMode = item.exposure?.mode || "direct";
  const needsAutomaticPort = !item.exposure?.enabled || savedMode !== "gateway" || !externalPort || !item.exposure?.target_port;
  useEffect(() => {
    setExposureEnabled(!!item.exposure?.enabled);
    setExternalPort(item.exposure?.host_port || "");
    setAllowCidrs((item.exposure?.allow_cidrs || ["0.0.0.0/0"]).join("\n"));
  }, [item.exposure?.enabled, item.exposure?.mode, item.exposure?.host_port, item.exposure?.updated_at]);
  const saveExposure = async (enabled = exposureEnabled) => {
    setExposureBusy(true);
    try {
      await api(`/projects/${projectId}/data-exposures/${item.service}`, {
        method: "PUT",
        body: JSON.stringify({
          enabled,
          mode: "gateway",
          host_port: enabled && !needsAutomaticPort && externalPort ? Number(externalPort) : null,
          allow_cidrs: allowCidrs.split(/[\s,]+/).filter(Boolean),
        }),
      });
      notify?.(enabled ? `${item.label} 外部访问已应用` : `${item.label} 外部访问已关闭`, "success");
      setEditingExposure(false);
      onChanged?.();
    } catch (error) {
      notify?.(error.message, "error");
    } finally {
      setExposureBusy(false);
    }
  };
  return (
    <section className="managed-credential-card">
      <div className="managed-credential-title">
        <Database /><b>{item.label}</b><small>{item.scope}</small>
      </div>
      {rows.map(([label, key, value]) => (
        <div className="managed-credential-row" key={key}>
          <span>{label}</span><code title={value}>{value}</code>
          <div className="managed-credential-actions">
            <button className="ghost" onClick={() => copyValue(key, value)}><Copy />{copied === key ? "已复制" : "复制"}</button>
          </div>
        </div>
      ))}
      {item.password ? (
        <div className="managed-credential-row">
          <span>密码</span><code title={visible ? item.password : "密码已隐藏"}>{visible ? item.password : "••••••••••••"}</code>
          <div className="managed-credential-actions password-actions">
            <button className="ghost" onClick={() => setVisible((value) => !value)}>{visible ? "隐藏" : "显示"}</button>
            <button className="ghost" onClick={() => copyValue("password", item.password)}><Copy />{copied === "password" ? "已复制" : "复制"}</button>
          </div>
        </div>
      ) : (
        <div className="managed-credential-row credential-no-password">
          <span>认证</span><code>未设置密码（仅内部访问）</code><div />
        </div>
      )}
      <div className={`managed-exposure-compact ${item.exposure?.enabled ? "is-live" : ""} ${editingExposure ? "is-open" : ""}`}>
        <div className="managed-exposure-compact-icon"><Network /></div>
        <div className="managed-exposure-compact-copy">
          <b>网络访问</b>
          {item.exposure?.enabled && item.exposure?.connection_address ? (
            <span><i />公网 TCP：<code>{item.exposure.connection_address}</code></span>
          ) : <span>仅项目内部网络可访问</span>}
        </div>
        {item.exposure?.enabled && item.exposure?.connection_address && !editingExposure && (
          <button className="ghost managed-exposure-copy" onClick={() => copyValue("external", item.exposure.connection_address)}><Copy />{copied === "external" ? "已复制" : "复制"}</button>
        )}
        <button className="ghost managed-exposure-config" onClick={() => setEditingExposure((value) => !value)}>
          {editingExposure ? "收起" : "管理"}<ChevronRight />
        </button>
      </div>
      {editingExposure && (
        <div className="managed-exposure-editor">
          <div className="managed-exposure-editor-head">
            <div><b>外部 TCP 访问</b><span>仅用于数据库客户端连接；公网端口由平台分配并经网关转发</span></div>
            <label className="switch-row"><input type="checkbox" checked={exposureEnabled} onChange={(event) => setExposureEnabled(event.target.checked)} /><span /></label>
          </div>
          {exposureEnabled && <>
            <div className="managed-access-chain preview">
              <div><small>访问入口</small><b>{item.exposure?.public_host || "平台公网地址"}:{needsAutomaticPort ? "自动分配" : externalPort}</b></div>
              <ChevronRight /><div><small>平台 TCP 转发</small><b>{item.exposure?.gateway_name || "平台网关"}</b></div>
              <ChevronRight /><div><small>部署服务器</small><b>{item.exposure?.target_host || item.exposure?.node_name || "目标节点"}:{needsAutomaticPort ? "自动分配" : item.exposure?.target_port}</b></div>
              <ChevronRight /><div><small>{item.label} 服务</small><b>内部端口 {item.service === "mysql" ? 3306 : 6379}</b></div>
            </div>
            <label><span>允许访问的 IP / 网段</span><textarea rows="3" value={allowCidrs} onChange={(event) => setAllowCidrs(event.target.value)} placeholder={"例如：203.0.113.8\n或 203.0.113.0/24"} /></label>
            <div className={`managed-exposure-warning ${allowCidrs.split(/[\s,]+/).includes("0.0.0.0/0") ? "danger" : ""}`}>
              平台会建立 TCP 转发，不经过 HTTP/Nginx 路由。{allowCidrs.split(/[\s,]+/).includes("0.0.0.0/0")
                ? <><code>0.0.0.0/0</code> 会允许整个公网访问，请改为你的固定公网 IP 或网段。</>
                : <>仅列出的 IP / 网段可连接。</>}
            </div>
          </>}
          <div className="managed-exposure-actions">
            <button className="ghost" disabled={exposureBusy} onClick={() => setEditingExposure(false)}>取消</button>
            <button className={exposureEnabled ? "primary" : "danger-button"} disabled={exposureBusy} onClick={() => saveExposure(exposureEnabled)}>{exposureBusy ? <LoaderCircle className="spin" /> : null}{exposureEnabled ? "保存并应用" : "关闭外部访问"}</button>
          </div>
        </div>
      )}
    </section>
  );
}


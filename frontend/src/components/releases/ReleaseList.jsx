import React from "react";
import { Activity, Boxes, ChevronRight, Code2, LoaderCircle, Network, RefreshCw, Settings, Trash2 } from "lucide-react";
import { createPortal } from "react-dom";
import { useLayoutEffect, useRef, useState } from "react";
import { time } from "../../formatters";
import { Badge, Empty } from "../Primitives";

function shortRelease(value) {
  const raw = String(value || "");
  return raw.length > 18 ? raw.slice(0, 18) : raw;
}

function deploymentDuration(item) {
  // stopped_at/finished_at for a migrated or superseded release records the
  // handover event.  It must not be shown as the deployment/build duration.
  const historicalLifecycle = item?.stopped_reason === "已被新版本接管"
    || String(item?.stopped_reason || "").startsWith("已迁移至 ");
  if (historicalLifecycle) return "历史记录，部署耗时未记录";
  const start = item?.started_at || item?.created_at;
  if (!start) return "—";
  const terminal = ["success", "failed", "stopped"].includes(item.status);
  if (terminal && !item?.finished_at) return "耗时未记录";
  const end = terminal ? new Date(item.finished_at) : new Date();
  const seconds = Math.max(0, Math.floor((end - new Date(start)) / 1000));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;
  return `${terminal ? "耗时" : "已用时"} ${hours ? `${hours}小时` : ""}${minutes ? `${minutes}分` : ""}${rest}秒`;
}
export function ServicePortPopover({ hostPort, ports }) {
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState({ top: 0, left: 0 });
  const buttonRef = useRef(null);
  const panelRef = useRef(null);
  const uniquePorts = Array.from(
    new Map((ports || []).filter((item) => item?.port).map((item) => [`${item.service || "service"}-${item.port}`, item])).values(),
  );
  const hasEntryService = uniquePorts.some((item) => Number(item.port) === Number(hostPort));
  const allPorts = (
    hasEntryService ? uniquePorts : [{ service: "服务", port: hostPort }, ...uniquePorts]
  ).map((item) => ({ ...item, entry: Number(item.port) === Number(hostPort) }));
  useLayoutEffect(() => {
    if (!open || !buttonRef.current) return undefined;
    const place = () => {
      const rect = buttonRef.current.getBoundingClientRect();
      setPosition({
        top: Math.min(window.innerHeight - 12, rect.bottom + 6),
        left: Math.max(12, Math.min(window.innerWidth - 188, rect.left)),
      });
    };
    const closeOutside = (event) => {
      if (!buttonRef.current?.contains(event.target) && !panelRef.current?.contains(event.target)) setOpen(false);
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    document.addEventListener("pointerdown", closeOutside);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
      document.removeEventListener("pointerdown", closeOutside);
    };
  }, [open]);
  return <>
    <button ref={buttonRef} type="button" className="service-port-trigger" title="查看服务端口" aria-label={`查看 ${allPorts.length} 个服务端口`} onClick={(event) => { event.stopPropagation(); setOpen((value) => !value); }}>
      <Network />{allPorts.length > 1 && <span>{allPorts.length}</span>}
    </button>
    {open && createPortal(
      <div ref={panelRef} className="service-port-popover" style={position} onClick={(event) => event.stopPropagation()}>
        {allPorts.map((item) => <span key={`${item.service}-${item.port}`}><b>{item.service}{item.entry && <small>入口</small>}</b><em>{item.port}</em></span>)}
      </div>,
      document.body,
    )}
  </>;
}

export function DeploymentTable({ items, onSelect, onDelete, onDomain, selectedIds, onToggle, onToggleAll }) {
  const selectable = typeof onToggle === "function" && typeof onToggleAll === "function";
  const deletableIds = items.filter((item) => ["failed", "stopped"].includes(item.status)).map((item) => item.id);
  const allSelected = deletableIds.length > 0 && deletableIds.every((id) => selectedIds?.has(id));
  const addressState = (x) =>
    x.status === "stopped"
      ? "已停止，未生成映射"
      : x.status === "failed"
        ? "部署失败，未生成映射"
        : x.status === "queued"
          ? "等待部署"
          : x.status === "running"
            ? "映射将在部署完成后生成"
            : "未配置平台映射";
  return (
    <div className="table-wrap deployment-record-table">
      <table>
        <thead>
          <tr>
            {selectable && (
              <th className="select-column">
                <input
                  type="checkbox"
                  aria-label="全选可删除历史记录"
                  title="全选可删除历史记录"
                  disabled={!deletableIds.length}
                  checked={allSelected}
                  onChange={(event) => onToggleAll(deletableIds, event.target.checked)}
                />
              </th>
            )}
            <th className="deployment-project-col">项目 / 发布版本</th>
            <th className="deployment-node-col">部署服务器</th>
            <th className="deployment-state-col">状态</th>
            <th className="deployment-address-col">内网访问地址</th>
            <th className="deployment-address-col">外网访问地址</th>
            <th className="deployment-time-col">发布时间</th>
            <th className="deployment-duration-col">部署耗时</th>
            <th className="deployment-actions-col">操作</th>
          </tr>
        </thead>
        <tbody>
          {items.map((x) => {
            const canDelete = ["failed", "stopped"].includes(x.status);
            const hasProgress = typeof x.progress === "number";
            return (
              <tr key={x.id} onClick={() => onSelect?.(x)}>
                {selectable && (
                  <td className="select-column">
                    <input
                      type="checkbox"
                      disabled={!canDelete}
                      checked={selectedIds?.has(x.id) || false}
                      aria-label={`选择 ${x.release || x.id.slice(0, 8)}`}
                      onClick={(e) => e.stopPropagation()}
                      onChange={() => canDelete && onToggle(x.id)}
                    />
                  </td>
                )}
                <td className="deployment-project-col">
                  <div className="release-title">
                    <b>{x.project_name || x.id.slice(0, 8)}</b>
                    {x.display_role && (
                      <em className={`release-role ${x.display_role_type || ""}`}>
                        {x.display_role}
                      </em>
                    )}
                  </div>
                  <small>
                    {x.release
                      ? shortRelease(x.release)
                      : `任务 ${x.id.slice(0, 8)}`}{" "}
                    · {x.trigger === "ai" ? "AI 发布" : "手动发布"}
                  </small>
                </td>
                <td className="deployment-node-col">
                  <b>{x.node_name || "—"}</b>
                  <small>{x.node_address || x.node_id.slice(0, 8)}</small>
                </td>
                <td className="deployment-state-col">
                  <div className="deployment-status">
                    <Badge status={x.status} />
                    {["queued", "running"].includes(x.status) && (hasProgress ? <>
                      <div className="mini-progress"><i style={{ width: `${x.progress}%` }} /></div>
                      <small>{x.progress}%</small>
                    </> : <small>处理中</small>)}
                  </div>
                </td>
                <td className="deployment-address-col">
                  {x.node_access_url &&
                  !["failed", "stopped"].includes(x.status) ? (
                    <div className="deployment-address-stack">
                      <a
                        href={x.node_access_url}
                        title={x.node_access_url}
                        target="_blank"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {x.node_access_url}
                      </a>
                      {x.host_port && <ServicePortPopover hostPort={x.host_port} ports={x.service_ports || []} />}
                    </div>
                  ) : (
                    <span className="address-muted">
                      {x.status === "stopped"
                        ? "服务已停止"
                        : x.status === "failed"
                          ? "服务未启动"
                          : "地址生成中"}
                    </span>
                  )}
                </td>
                <td className="deployment-address-col">
                  {x.platform_access_url &&
                  !["failed", "stopped"].includes(x.status) ? (
                    <a
                      href={x.platform_access_url}
                      title={x.platform_access_url}
                      target="_blank"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {x.platform_access_url}
                    </a>
                  ) : (
                    <span className="address-muted">{addressState(x)}</span>
                  )}
                </td>
                <td className="deployment-time-col" title={time(x.created_at)}>{time(x.created_at)}</td>
                <td className="deployment-duration-col">{deploymentDuration(x)}</td>
                <td className="deployment-actions-col">
                  <div className="record-actions">
                    <button
                      className="record-delete"
                      title={
                        x.project_domain
                          ? `编辑域名：${x.project_domain}`
                          : "配置访问域名"
                      }
                      onClick={(e) => {
                        e.stopPropagation();
                        onDomain?.(x);
                      }}
                    >
                      <Settings />
                    </button>
                    <button
                      className="record-delete"
                      disabled={!canDelete}
                      title={
                        canDelete
                          ? "清理并删除该发布版本"
                          : "请先停止任务或服务"
                      }
                      onClick={(e) => {
                        e.stopPropagation();
                        if (canDelete) onDelete?.(x);
                      }}
                    >
                      <Trash2 />
                    </button>
                    <ChevronRight />
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function ProjectDeploymentGroup({
  items,
  onSelect,
  onDelete,
  onDomain,
  selectedIds,
  onToggle,
  onToggleAll,
}) {
  const candidate = items.find((x) => ["queued", "running"].includes(x.status));
  const active = items.find((x) => x.status === "success");
  const visibleIds = new Set([candidate?.id, active?.id].filter(Boolean));
  const history = items.filter((x) => !visibleIds.has(x.id));
  const visible = [
    candidate && {
      ...candidate,
      display_role: "候选版本",
      display_role_type: "candidate",
    },
    active && {
      ...active,
      display_role: "当前线上",
      display_role_type: "active",
    },
  ].filter(Boolean);
  const project = items[0];
  return (
    <section className="deployment-project-card">
      <div className="deployment-project-head">
        <div>
          <h3>{project.project_name || "未命名项目"}</h3>
          <p>
            {candidate
              ? "新版本正在发布；完成后更新线上版本，失败记录不会覆盖当前成功版本"
              : active
                ? "当前只有一个对外运行版本"
                : "当前没有运行中的线上版本"}
          </p>
        </div>
        <div className="project-release-state">
          {active && (
            <span className="release-state-active">
              <i />线上运行
              <b>{active.release || active.id.slice(0, 8)}</b>
            </span>
          )}
          {candidate && (
            <span className="release-state-candidate">
              <LoaderCircle className="spin" />发布中
              <b>{candidate.progress || 0}%</b>
            </span>
          )}
        </div>
      </div>
      {visible.length > 0 && (
        <DeploymentTable
          items={visible}
          onSelect={onSelect}
          onDelete={onDelete}
          onDomain={onDomain}
          selectedIds={selectedIds}
          onToggle={onToggle}
          onToggleAll={onToggleAll}
        />
      )}
      {history.length > 0 && (
        <details className="deployment-history">
          <summary>发布历史（{history.length}）</summary>
          <DeploymentTable
            items={history}
            onSelect={onSelect}
            onDelete={onDelete}
            onDomain={onDomain}
            selectedIds={selectedIds}
            onToggle={onToggle}
            onToggleAll={onToggleAll}
          />
        </details>
      )}
    </section>
  );
}


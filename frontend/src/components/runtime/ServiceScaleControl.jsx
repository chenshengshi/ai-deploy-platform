import { LoaderCircle } from "lucide-react";
import React, { useEffect, useMemo, useState } from "react";
import { api } from "../../api";

function serviceScaleInfo(containers, container, servicePools = []) {
  const service = String(container.service || container.service_name || "app");
  const descriptor = `${service} ${container.name || ""} ${container.image || ""}`.toLowerCase();
  const dataService = /(^|[-_.])(mysql|mariadb|postgres|postgresql|redis|mongo|mongodb|minio|elasticsearch|rabbitmq|kafka|zookeeper|etcd)([-_.]|$)/.test(descriptor);
  const backgroundService = /(^|[-_.])(worker|job|cron|scheduler|sync|consumer|queue)([-_.]|$)/.test(descriptor);
  const explicit = typeof container.scalable === "boolean" ? container.scalable : null;
  const scalable = explicit ?? (!dataService && !backgroundService && (containers.length === 1 || /(front|web|back|api|server|app)/.test(descriptor)));
  const pool = servicePools.find((item) => String(item.service || item.name) === service);
  const counted = containers.filter((item) => String(item.service || item.service_name || "app") === service).length || 1;
  const actual = Math.max(1, Number(pool?.desired ?? pool?.replicas ?? container.desired_replicas ?? counted) || 1);
  return { service, dataService, scalable, actual };
}

export default function ServiceScaleControl({ projectId, container, containers, servicePools, enabled, notify, onDone }) {
  const info = useMemo(() => serviceScaleInfo(containers, container, servicePools), [containers, container, servicePools]);
  const [draft, setDraft] = useState(info.actual);
  const [busy, setBusy] = useState(false);
  useEffect(() => setDraft(info.actual), [info.actual, info.service]);
  if (info.dataService) return <span className="service-singleton-badge" title="数据服务不能使用普通副本扩容">单例数据服务</span>;
  if (!info.scalable) return <span className="service-singleton-badge muted">固定服务</span>;
  const save = async (event) => {
    event.stopPropagation();
    if (!enabled || busy || Number(draft) === info.actual) return;
    setBusy(true);
    try {
      const result = await api(`/projects/${projectId}/services/${encodeURIComponent(info.service)}/scale`, {
        method: "POST",
        body: JSON.stringify({ replicas: Number(draft) }),
      });
      const desired = Number(result.desired ?? draft) || Number(draft);
      setDraft(desired);
      notify?.(`${info.service} 已调整为 ${desired} 个实例`, "success");
      await onDone?.();
    } catch (e) {
      setDraft(info.actual);
      notify?.(e.message, "error");
    } finally {
      setBusy(false);
    }
  };
  return <div className="service-scale-control" onClick={(event) => event.stopPropagation()}>
    <button type="button" aria-label={`${info.service} 减少一个实例`} disabled={!enabled || busy || Number(draft) <= 1} onClick={() => setDraft((value) => Math.max(1, Number(value) - 1))}>−</button>
    <span title={`${info.service} 目标实例数`}><b>{draft}</b></span>
    <button type="button" aria-label={`${info.service} 增加一个实例`} disabled={!enabled || busy || Number(draft) >= 10} onClick={() => setDraft((value) => Math.min(10, Number(value) + 1))}>＋</button>
    <button type="button" className="service-scale-save" disabled={!enabled || busy || Number(draft) === info.actual} onClick={save}>{busy ? <LoaderCircle className="spin" /> : "保存"}</button>
  </div>;
}

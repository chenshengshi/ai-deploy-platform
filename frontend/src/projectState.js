const sourcePhaseText = {
  queued: "等待处理",
  pulling: "正在拉取源码",
  analyzing: "正在分析源码",
  completed: "分析完成",
  failed: "处理失败",
  ready: "源码已保存",
  source_missing: "待重新获取源码",
};

export function projectSourceState(project) {
  const analysis = project?.source_analysis || {};
  // A restored upload record can retain an old "completed" analysis while
  // its local source archive was intentionally not restored.  Never let that
  // stale analysis make the project appear deployable.
  if (project?.source_type === "upload" && !project?.source_path) {
    return { ...analysis, phase: "source_missing", label: sourcePhaseText.source_missing };
  }
  const phase = analysis.phase || analysis.status || "ready";
  const label = analysis.deployment_kind === "image" && phase === "completed"
    ? "镜像已就绪"
    : (sourcePhaseText[phase] || "准备源码");
  return { ...analysis, phase, label };
}

export function projectAnalysisFacts(project) {
  const analysis = project?.source_analysis || {};
  if ((analysis.phase || analysis.status) !== "completed") return null;
  const environment = analysis.build_environment?.find((item) => item?.runtime_version || item?.language);
  const language = String(environment?.language || "").split("/")[0].trim();
  const runtime = String(environment?.runtime_version || "").split("（")[0].trim();
  return {
    summary: analysis.summary || "AI 已完成源码分析",
    facts: [
      language || null,
      runtime || null,
      analysis.deployment_kind === "compose" ? "Compose" : analysis.deployment_kind,
    ].filter(Boolean),
    services: (analysis.services || []).join(" · "),
  };
}

export function projectCardState(project, deployments, startingIds = new Set(), deploymentsAreScoped = false) {
  const source = projectSourceState(project);
  const records = deploymentsAreScoped
    ? deployments
    : deployments.filter((item) => item.project_id === project.id).sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  const starting = records.find((item) => startingIds.has(item.id));
  if (starting) return { kind: "working", label: "启动中", action: "启动中", deployment: starting };
  const pending = records.find((item) => ["queued", "running"].includes(item.status));
  const pendingLabel = pending?.status === "queued"
    ? "等待部署"
    : (typeof pending?.progress === "number" ? `部署中 ${pending.progress}%` : "部署中");
  const active = records.find((item) => item.status === "success");
  const latest = records[0];
  const sourceWorking = ["queued", "pulling", "analyzing", "running"].includes(source.phase);
  const sourceProgress = Math.max(0, Math.min(100, Number(source.progress || 0)));
  if (sourceWorking && active) return { kind: "online", label: "运行中", secondaryLabel: source.phase === "analyzing" ? source.label : `${source.label} ${sourceProgress}%`, secondaryKind: "working", action: "访问", deployment: active };
  // Keep the last good version visibly online, while exposing the failed
  // update separately. Deployment failures link directly to their own log.
  if (latest?.status === "failed" && active) return { kind: "online", label: "运行中", secondaryLabel: "新版发布失败", secondaryKind: "error", secondaryAction: "查看原因", secondaryDeployment: latest, action: "访问", deployment: active };
  if (source.phase === "failed" && active) return { kind: "online", label: "运行中", secondaryLabel: "新版分析失败", secondaryKind: "error", secondaryAction: "查看原因", secondaryScope: "source", action: "访问", deployment: active };
  if (sourceWorking) return { kind: "working", label: source.phase === "analyzing" ? source.label : `${source.label} ${sourceProgress}%`, action: "查看进度" };
  if (pending && active) return { kind: "online", label: "运行中", secondaryLabel: pending.status === "queued" ? "新版等待" : (typeof pending.progress === "number" ? `新版 ${pending.progress}%` : "新版发布中"), secondaryKind: "working", action: "访问", deployment: active, pendingDeployment: pending };
  if (pending) return { kind: "working", label: pendingLabel, action: "查看进度", deployment: pending };
  if (active) return { kind: "online", label: "运行中", action: "访问", deployment: active };
  const stopped = records.find((item) => item.status === "stopped" && item.release && item.access_url);
  if (stopped) return { kind: "stopped", label: "已停止", action: "重新启用", deployment: stopped };
  if (latest?.status === "failed") return { kind: "error", label: "上次发布失败", action: "查看原因", deployment: latest };
  if (latest?.status === "stopped") return { kind: "ready", label: "部署已停止", action: "重新部署" };
  if (source.phase === "source_missing") return { kind: "ready", label: source.label, action: project.source_type === "git" ? "重新拉取" : "重新上传" };
  const imageReady = source.deployment_kind === "image";
  return { kind: source.phase === "failed" ? "error" : "ready", label: source.phase === "failed" ? "分析异常" : (imageReady ? "镜像已就绪" : "分析完成"), action: source.phase === "failed" ? "查看原因" : "部署" };
}

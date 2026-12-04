import { LoaderCircle, RefreshCw } from "lucide-react";
import React, { useEffect, useState } from "react";
import { api } from "../api";
import { clientUploadId } from "./utils/ids";
import { projectSourceState } from "../projectState";
import Modal from "./Modal";
import SourcePicker from "./SourcePicker";

export default function QuickReleaseDialog({ project, notify, onClose, onQueued, onProjectRefresh, initialTracking = false }) {
  const isUpload = project.source_type === "upload";
  const [files, setFiles] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [tracking, setTracking] = useState(initialTracking);
  const [progress, setProgress] = useState({ value: 5, label: initialTracking ? "正在读取更新进度" : "正在后台分析源码" });
  useEffect(() => {
    if (!tracking) return undefined;
    let stopped = false;
    const refresh = async () => {
      try {
        const [current, deployments] = await Promise.all([api(`/projects/${project.id}`), api(`/deployments?project_id=${project.id}`)]);
        if (stopped) return;
        // Return the same deployment snapshot used by this dialog.  Otherwise
        // the project card can keep an old `running` record and keep spinning
        // after this dialog has already reached success.
        onProjectRefresh?.(current, deployments);
        const analysis = current.source_analysis || {};
        const phase = analysis.phase || analysis.status || "queued";
        const analysisProgress = Math.max(5, Math.min(65, Number(analysis.progress || 5)));
        if (phase === "failed") return setProgress({ value: analysisProgress, label: "源码分析失败", failed: true });
        if (phase !== "completed") {
          const awaitingModel = phase === "analyzing";
          return setProgress({
            value: awaitingModel ? 45 : analysisProgress,
            label: awaitingModel ? "正在分析源码" : `${projectSourceState(current).label} ${analysisProgress}%`,
            indeterminate: awaitingModel,
          });
        }
        const quickRelease = analysis.quick_release || {};
        const release = deployments.find((item) => item.id === quickRelease.deployment_id)
          || deployments.find((item) => ["queued", "running"].includes(item.status));
        if (!release) return setProgress({ value: 70, label: "分析完成，正在创建发布任务" });
        if (release.status === "failed") return setProgress({ value: 75, label: "新版本发布失败", failed: true });
        if (release.status === "success") return setProgress({ value: 100, label: "新版本已验证并切换完成", done: true });
        // The card and this dialog must represent the same pipeline task.
        // Do not remap progress here: 58% on the card must also be 58% here.
        const deploymentProgress = Math.max(5, Math.min(100, Number(release.progress || 5)));
        setProgress({
          value: deploymentProgress,
          label: release.current_step || (release.status === "queued" ? "正在等待发布" : "正在构建和验证"),
        });
      } catch {
        // Retain the last known state for a short-lived refresh failure.
      }
    };
    refresh();
    const timer = setInterval(refresh, 2000);
    return () => { stopped = true; clearInterval(timer); };
  }, [tracking, project.id, onProjectRefresh]);
  const submit = async () => {
    if (isUpload && !files.length) return setError("请选择新版本源码");
    setBusy(true);
    setError("");
    try {
      if (isUpload) {
        const batchSize = 100;
        const total = Math.ceil(files.length / batchSize);
        const uploadId = clientUploadId();
        for (let index = 0; index < total; index += 1) {
          const data = new FormData();
          for (const item of files.slice(index * batchSize, (index + 1) * batchSize)) data.append("files", item.file, item.path);
          await api(`/projects/${project.id}/upload?append=${index > 0}&finalize=${index === total - 1}&upload_id=${encodeURIComponent(uploadId)}`, { method: "POST", body: data, retry: true });
        }
      }
      await api(`/projects/${project.id}/quick-release`, { method: "POST", body: JSON.stringify({}) });
      notify?.("新版本正在后台分析，完成后会自动发布。", "success", 5000);
      onQueued?.(project);
      setTracking(true);
    } catch (e) {
      setError(e.message || "更新版本未能启动");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={tracking ? (progress.done ? "更新完成" : progress.failed ? "更新失败" : "正在更新版本") : "更新版本"} onClose={busy ? undefined : onClose}>
      <div className="quick-release-copy">
        <div className="quick-release-icon"><RefreshCw className={tracking && !progress.failed && !progress.done ? "spin" : ""} /></div>
        <div>
          <h4>{tracking ? project.name : isUpload ? "上传新版本源码并发布" : "拉取最新代码并发布"}</h4>
          <p>{tracking ? (progress.done ? "新版本已完成验证并已切换。" : progress.failed ? "新版本未切换，当前线上版本保持运行。" : "新版本正在后台处理。") : isUpload ? "上传后平台会重新分析、构建和验证新版本。" : `将拉取 ${project.git_branch || "默认"} 分支，重新分析、构建和验证新版本。`}</p>
        </div>
      </div>
      {!tracking && <p className="quick-release-note">当前线上版本会持续运行，只有新版本验证通过才会切换。</p>}
      {tracking && <div className={`quick-release-progress${progress.failed ? " is-failed" : ""}${progress.done ? " is-done" : ""}`}>
        <div><b>{progress.label}</b><strong>{progress.indeterminate ? "处理中" : `${progress.value}%`}</strong></div>
        <span><i className={progress.indeterminate ? "indeterminate" : ""} style={progress.indeterminate ? undefined : { width: `${progress.value}%` }} /></span>
        <small>{progress.done ? "已完成，可关闭窗口。" : progress.failed ? "可查看日志后重新更新。" : "可关闭窗口，任务会在后台继续。"}</small>
      </div>}
      {isUpload && !tracking && <SourcePicker files={files} onChange={(nextFiles) => { setFiles(nextFiles); setError(""); }} compact className="quick-release-source" idleLabel="拖入新版本源码" description="支持 ZIP、多个文件或整个文件夹；确认上传后原源码归档为历史版本。" />}
      {error && <div className="form-error">{error}</div>}
      <div className="modal-actions">
        <button className="ghost" disabled={busy} onClick={onClose}>{tracking ? "关闭" : "取消"}</button>
        {!tracking && <button className="primary" disabled={busy || (isUpload && !files.length)} onClick={submit}>{busy && <LoaderCircle className="spin" />}{isUpload ? "上传并发布" : "拉取并发布"}</button>}
      </div>
    </Modal>
  );
}

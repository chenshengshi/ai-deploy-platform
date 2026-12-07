import { Activity, Check, FolderGit2, GitBranch, LoaderCircle, Pencil, RefreshCw, ShieldCheck, Upload, X } from "lucide-react";
import React, { useEffect, useState } from "react";
import { projectSourceState } from "../projectState";
import { api } from "../api";
import Modal from "./Modal";

function SourceStatus({ analysis }) {
  if (!analysis) return <div className="alert info">尚未生成源码分析结果。</div>;
  const state = projectSourceState({ source_analysis: analysis });
  const progress = Math.max(0, Math.min(100, Number(analysis.progress || (analysis.status === "completed" ? 100 : 0))));
  const pending = ["queued", "running", "analyzing", "pulling"].includes(analysis.status || analysis.phase);
  return (
    <section className={`source-manager-status ${analysis.status === "failed" ? "failed" : ""}`}>
      <div>
        {pending ? <LoaderCircle className="spin" /> : analysis.status === "completed" ? <ShieldCheck /> : <Activity />}
        <span><b>{state.label}</b><small>{analysis.summary || (pending ? "正在后台处理源码" : "源码已准备就绪")}</small></span>
        <em>{progress}%</em>
      </div>
      <progress max="100" value={progress} />
      {analysis.error && <p>{analysis.error}</p>}
      {analysis.branch && <small>分支：{analysis.branch}{analysis.revision ? ` · 提交 ${analysis.revision.slice(0, 12)}` : ""}</small>}
    </section>
  );
}

export default function ProjectSourceManager({ project, analysis, canEdit, onUpdate, onSourceChange }) {
  const isGit = project.source_type === "git";
  const gitWorkspace = `/data/yunzhou/builder/projects/${project.slug}/runs`;
  const buildRows = analysis?.build_environment || [];
  const [editingSource, setEditingSource] = useState(false);
  const [credentials, setCredentials] = useState([]);
  const [source, setSource] = useState({ git_url: project.git_url || "", git_branch: project.git_branch || "main", git_credential_id: project.git_credential_id || "" });
  const [savingBranch, setSavingBranch] = useState(false);
  useEffect(() => {
    setSource({ git_url: project.git_url || "", git_branch: project.git_branch || "main", git_credential_id: project.git_credential_id || "" });
  }, [project.git_url, project.git_branch, project.git_credential_id]);
  const openSourceEdit = async () => {
    setEditingSource(true);
    try { setCredentials(await api("/credentials")); } catch { setCredentials([]); }
  };
  const cancelSourceEdit = () => {
    setSource({ git_url: project.git_url || "", git_branch: project.git_branch || "main", git_credential_id: project.git_credential_id || "" });
    setEditingSource(false);
  };
  const saveBranch = async () => {
    const nextBranch = source.git_branch.trim();
    if (!nextBranch || !source.git_url.trim() || savingBranch) return;
    setSavingBranch(true);
    try {
      await onSourceChange?.({ ...source, git_branch: nextBranch, git_credential_id: source.git_credential_id || null });
      setEditingSource(false);
    } finally {
      setSavingBranch(false);
    }
  };
  return (
    <div className="source-manager">
      <div className="project-config-intro">
        <div><b>源码管理</b><span>源码更新会归档为新版本；当前运行服务不会立即替换，验证完成后才切换。</span></div>
        {canEdit && <button className="primary" onClick={onUpdate}><RefreshCw />{isGit ? "拉取更新" : "上传新版本"}</button>}
      </div>
      <SourceStatus analysis={analysis} />
      <section className={`source-manager-current${isGit ? " is-git" : ""}`}>
        <div><small>当前来源</small><b>{isGit ? "Git 仓库" : "平台上传"}</b></div>
        <div className="source-manager-location"><small>{isGit ? "仓库地址" : "源码目录"}</small><code title={isGit ? project.git_url : project.source_path}>{isGit ? project.git_url || "未配置" : project.source_path || "平台托管源码"}</code>{isGit && <div className="source-branch">
          <GitBranch />
          <b>{project.git_branch || "默认分支"}</b>
          {canEdit && <button className="icon source-branch-edit" title="编辑仓库地址、分支和凭据" onClick={openSourceEdit}><Pencil /></button>}
        </div>}</div>
        {isGit && <div className="source-manager-location"><small>构建临时目录</small><code title={gitWorkspace}>{gitWorkspace}</code><span>拉取、分析和构建完成后自动清理</span></div>}
        <div><small>项目标识</small><b>{project.slug}</b></div>
      </section>
      {editingSource && <Modal title="编辑 Git 来源" onClose={cancelSourceEdit} className="source-edit-modal">
        <div className="source-edit-form">
          <label>仓库地址<input autoFocus value={source.git_url} onChange={(event) => setSource({ ...source, git_url: event.target.value })} placeholder="https://..." /></label>
          <label>分支<input value={source.git_branch} onChange={(event) => setSource({ ...source, git_branch: event.target.value })} placeholder="main" /></label>
          <label>访问凭据<select value={source.git_credential_id} onChange={(event) => setSource({ ...source, git_credential_id: event.target.value })}><option value="">无需凭据（公开仓库）</option>{credentials.map((item) => <option key={item.id} value={item.id}>{item.name} · {item.auth_type}</option>)}</select></label>
          <p>保存仅更新来源配置，不会自动拉取或影响当前运行版本。</p>
          <footer><button className="ghost" disabled={savingBranch} onClick={cancelSourceEdit}>取消</button><button className="primary" disabled={!source.git_url.trim() || !source.git_branch.trim() || savingBranch} onClick={saveBranch}>{savingBranch ? <LoaderCircle className="spin" /> : <Check />}保存来源</button></footer>
        </div>
      </Modal>}
      <section className="source-manager-analysis">
        <div className="source-manager-heading"><div>{isGit ? <FolderGit2 /> : <Upload />}<span><b>构建与运行环境</b><small>来源于当前源码分析，发布时作为构建依据。</small></span></div><em>{analysis?.deployment_kind || "待识别"}</em></div>
        {buildRows.length ? <div className="source-manager-builds">{buildRows.map((row, index) => <article key={`${row.module || "module"}-${index}`}><b>{row.module || `模块 ${index + 1}`}</b><span>{[row.language, row.runtime_version].filter(Boolean).join(" · ") || "技术待识别"}</span><span>{row.build_command || row.package_manager || "构建方式待识别"}</span><small>{row.runtime_image || row.build_image || "运行镜像待识别"}</small></article>)}</div> : <div className="alert info">分析完成后，这里会显示识别到的技术栈、构建方式和运行环境。</div>}
      </section>
    </div>
  );
}

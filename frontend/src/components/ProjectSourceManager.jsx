import { Activity, FolderGit2, GitBranch, LoaderCircle, RefreshCw, ShieldCheck, Upload } from "lucide-react";
import React from "react";
import { projectSourceState } from "../projectState";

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

export default function ProjectSourceManager({ project, analysis, canEdit, onUpdate }) {
  const isGit = project.source_type === "git";
  const gitWorkspace = `/data/yunzhou/builder/projects/${project.slug}/runs`;
  const buildRows = analysis?.build_environment || [];
  return (
    <div className="source-manager">
      <div className="project-config-intro">
        <div><b>源码管理</b><span>源码更新会归档为新版本；当前运行服务不会立即替换，验证完成后才切换。</span></div>
        {canEdit && <button className="primary" onClick={onUpdate}><RefreshCw />{isGit ? "拉取更新" : "上传新版本"}</button>}
      </div>
      <SourceStatus analysis={analysis} />
      <section className={`source-manager-current${isGit ? " is-git" : ""}`}>
        <div><small>当前来源</small><b>{isGit ? "Git 仓库" : "平台上传"}</b></div>
        <div className="source-manager-location"><small>{isGit ? "仓库地址" : "源码目录"}</small><code title={isGit ? project.git_url : project.source_path}>{isGit ? project.git_url || "未配置" : project.source_path || "平台托管源码"}</code>{isGit && <span><GitBranch />{project.git_branch || "默认分支"}</span>}</div>
        {isGit && <div className="source-manager-location"><small>构建临时目录</small><code title={gitWorkspace}>{gitWorkspace}</code><span>拉取、分析和构建完成后自动清理</span></div>}
        <div><small>项目标识</small><b>{project.slug}</b></div>
      </section>
      <section className="source-manager-analysis">
        <div className="source-manager-heading"><div>{isGit ? <FolderGit2 /> : <Upload />}<span><b>构建与运行环境</b><small>来源于当前源码分析，发布时作为构建依据。</small></span></div><em>{analysis?.deployment_kind || "待识别"}</em></div>
        {buildRows.length ? <div className="source-manager-builds">{buildRows.map((row, index) => <article key={`${row.module || "module"}-${index}`}><b>{row.module || `模块 ${index + 1}`}</b><span>{[row.language, row.runtime_version].filter(Boolean).join(" · ") || "技术待识别"}</span><span>{row.build_command || row.package_manager || "构建方式待识别"}</span><small>{row.runtime_image || row.build_image || "运行镜像待识别"}</small></article>)}</div> : <div className="alert info">分析完成后，这里会显示识别到的技术栈、构建方式和运行环境。</div>}
      </section>
    </div>
  );
}

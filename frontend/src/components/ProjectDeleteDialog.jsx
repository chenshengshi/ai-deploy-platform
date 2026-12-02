import { Bot, Copy, LoaderCircle, ShieldCheck, Trash2 } from "lucide-react";
import React, { useEffect, useState } from "react";
import { api } from "../api";
import Modal from "./Modal";
import { Field, statusText } from "./Primitives";

export default function ProjectDeleteDialog({ project, copyText, onClose, onDone, onReset }) {
  const [preview, setPreview] = useState(null),
    [error, setError] = useState(""),
    [selectedVolumes, setSelectedVolumes] = useState([]),
    [confirm, setConfirm] = useState(""),
    [copiedName, setCopiedName] = useState(false),
    [keepProject, setKeepProject] = useState(true),
    [busy, setBusy] = useState(false),
    [result, setResult] = useState(null);
  useEffect(() => {
    api(`/projects/${project.id}/delete-preview`)
      .then((result) => {
        setPreview(result);
        setSelectedVolumes((result.resources?.volumes || []).map((x) => x.name));
      })
      .catch((e) => setError(e.message));
  }, [project.id]);
  const remove = async () => {
    setBusy(true);
    setError("");
    try {
      const removed = await api(
        `/projects/${project.id}?keep_project=${keepProject ? "true" : "false"}&delete_volumes=${encodeURIComponent(JSON.stringify(selectedVolumes))}`,
        { method: "DELETE" },
      );
      setResult(removed);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };
  const copyProjectName = async () => {
    try {
      await copyText(project.name);
      setConfirm(project.name);
      setCopiedName(true);
      setTimeout(() => setCopiedName(false), 1800);
    } catch (e) {
      setError(e.message);
    }
  };
  const labels = {
    deployments: "发布记录",
    containers: "容器",
    images: "应用镜像",
    registry_images: "镜像仓库版本",
    directories: "发布目录",
    volumes: "持久化数据卷",
    gateway_files: "Nginx/证书文件",
    source_origin: "源码来源",
    source: "平台上传源码",
    release_files: "发布文件快照",
    release_logs: "发布日志",
  };
  if (result) {
    return (
      <Modal title={`${result.project_retained ? "项目已重置" : "项目已删除"} · ${project.name}`} onClose={() => result.project_retained ? onReset?.(result) : onDone?.(result)} wide>
        <div className="panel security-card ai-delete-summary">
          <ShieldCheck />
          <div>
            <h3>清理完成</h3>
            <p>{result.summary}</p>
            <small>以下是平台实际执行并复查通过的清理结果。</small>
          </div>
        </div>
        <div className="delete-inventory">
          {(result.details || []).map((detail, index) => (
            <div key={index}>
              <div><b>已完成</b><em>已复查</em></div>
              <span>{typeof detail === "string" ? detail : detail.summary || JSON.stringify(detail)}</span>
            </div>
          ))}
        </div>
        <h3>已删除资源清单</h3>
        <div className="delete-inventory">
          {["deployments", "containers", "images", "registry_images", "directories", "gateway_files", "source", "release_files", "release_logs"].map((key) => (
            <div key={key}>
              <div><b>{labels[key]}</b><em>{preview?.resources?.[key]?.length || 0} 项</em></div>
              {(preview?.resources?.[key] || []).length ? (
                <ul>{preview.resources[key].map((item, index) => (
                  <li key={index}>{typeof item === "string" ? item : item.name || item.path || item.release || item.id}{item.node ? ` · ${item.node}` : ""}</li>
                ))}</ul>
              ) : <span>无</span>}
            </div>
          ))}
          <div>
            <div><b>已删除数据卷</b><em>{selectedVolumes.length} 项</em></div>
            {selectedVolumes.length ? <ul>{selectedVolumes.map((name) => <li key={name}>{name}</li>)}</ul> : <span>无（数据已保留）</span>}
          </div>
          <div>
            <div><b>保留数据卷</b><em>{(preview?.resources?.volumes || []).filter((item) => !selectedVolumes.includes(item.name)).length} 项</em></div>
            {(preview?.resources?.volumes || []).filter((item) => !selectedVolumes.includes(item.name)).length ? (
              <ul>{preview.resources.volumes.filter((item) => !selectedVolumes.includes(item.name)).map((item) => <li key={item.name}>{item.name} · {item.node}</li>)}</ul>
            ) : <span>无</span>}
          </div>
        </div>
        <div className="modal-actions">
          <button className="primary" onClick={() => result.project_retained ? onReset?.(result) : onDone?.(result)}>完成</button>
        </div>
      </Modal>
    );
  }
  return (
    <Modal title={`删除项目 · ${project.name}`} onClose={onClose} wide>
      {!preview && !error ? (
        <div className="center">
          <LoaderCircle className="spin" />
          <span>AI 正在分析项目资源...</span>
        </div>
      ) : (
        <>
          <div className="panel security-card ai-delete-summary">
            <Bot />
            <div>
              <h3>AI 清理分析</h3>
              <p>{preview?.ai_summary || "资源查询失败"}</p>
              <small>
                执行时会先停止服务，再删除项目拥有的资源，最后复查容器、节点镜像、镜像仓库版本和目录。
              </small>
            </div>
          </div>
          {preview && (
            <div className="delete-inventory">
              {Object.entries(labels).map(([key, label]) => (
                <div key={key}>
                  <div>
                    <b>{label}</b>
                    <em>
                      {preview.counts?.[key] || 0} 项
                      {key === "volumes" && (preview.counts?.volumes || 0) > 0 ? " · 勾选删除" : ""}
                    </em>
                  </div>
                  {preview.resources?.[key]?.length ? (
                    <ul>
                      {preview.resources[key].slice(0, 8).map((x, i) => (
                        <li key={i}>
                          {key === "volumes" ? (
                            <label className="inventory-volume-check">
                              <input
                                type="checkbox"
                                checked={selectedVolumes.includes(x.name)}
                                onChange={(event) => setSelectedVolumes((current) => event.target.checked
                                  ? [...new Set([...current, x.name])]
                                  : current.filter((name) => name !== x.name))}
                              />
                              <span>{x.name}{x.node ? ` · ${x.node}` : ""}</span>
                            </label>
                          ) : (
                            <>
                              {typeof x === "string" ? x : x.name || x.path || x.release || x.id}
                              {x.node ? ` · ${x.node}` : ""}
                              {x.status ? ` · ${statusText[x.status] || x.status}` : ""}
                            </>
                          )}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <span>没有发现</span>
                  )}
                  {preview.resources?.[key]?.length > 8 && (
                    <small>另有 {preview.resources[key].length - 8} 项</small>
                  )}
                </div>
              ))}
            </div>
          )}
          <div className={`delete-mode-card ${keepProject ? "selected" : ""}`}>
            <label className="delete-mode-option">
              <input type="checkbox" checked={keepProject} onChange={(event) => setKeepProject(event.target.checked)} />
              <span className="delete-mode-copy">
                <b>仅清空运行资源 <em>推荐</em></b>
                <small>保留项目、源码与连接配置；清理发布记录、容器、镜像和目录后可重新发布。</small>
              </span>
            </label>
          </div>
          {(preview?.counts?.volumes || 0) > 0 ? null : (
            <div className="alert info">
              未发现该项目创建的平台托管数据卷；本次只删除清单中的项目资源。外部数据库和外部中间件不会处理。
            </div>
          )}
          <Field label="输入项目名称确认" className="delete-confirm-field">
            <div className="delete-confirm-name">
              <code>{project.name}</code>
              <button type="button" className="ghost" onClick={copyProjectName}>
                {copiedName ? <ShieldCheck /> : <Copy />}
                {copiedName ? "已复制并填入" : "复制并填入"}
              </button>
            </div>
            <input
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder={project.name}
            />
          </Field>
          {preview?.warnings?.map((x, i) => (
            <div className="alert danger" key={i}>
              {x}
            </div>
          ))}
          {error && <div className="alert danger">{error}</div>}
          <div className="modal-actions">
            <button className="ghost" disabled={busy} onClick={onClose}>
              取消
            </button>
            <button
              className="danger-button"
              disabled={busy || !preview || confirm !== project.name}
              onClick={remove}
            >
              {busy ? <LoaderCircle className="spin" /> : <Trash2 />}
              {busy
                ? "正在停止服务并清理项目资源..."
                : keepProject ? "确认清空并保留项目" : "确认删除项目及全部关联资源"}
            </button>
          </div>
        </>
      )}
    </Modal>
  );
}


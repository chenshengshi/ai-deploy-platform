import React, { memo, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, ArrowUp, Bot, CheckCircle2, Copy, FileArchive, LoaderCircle,
  Pencil, Plus, RefreshCw, Square, Trash2, Upload, X,
} from "lucide-react";
import { api } from "../../api";
import ConfirmDialog from "../../components/ConfirmDialog";
import { copyText } from "../../components/utils/clipboard";
import Modal from "../../components/Modal";
import { Field } from "../../components/Primitives";
import ProjectDeleteDialog from "../../components/ProjectDeleteDialog";
import { formatElapsed } from "../../formatters";

const pendingAutoDeployKey = "yunzhou.pendingAutoDeploy";
function ChatMessageContent({ text }) {
  const lines = String(text || "").split("\n");
  const blocks = [];
  let plain = [];
  const flushPlain = () => {
    if (plain.length) blocks.push({ type: "text", lines: plain });
    plain = [];
  };
  for (let index = 0; index < lines.length; index += 1) {
    const fence = lines[index].trim().match(/^```(\w*)$/);
    if (!fence) {
      plain.push(lines[index]);
      continue;
    }
    flushPlain();
    const body = [];
    for (index += 1; index < lines.length && lines[index].trim() !== "```"; index += 1) body.push(lines[index]);
    blocks.push({ type: fence[1] || "code", lines: body });
  }
  flushPlain();
  const renderLine = (line, index, prefix) => {
    const value = line.trim();
    if (!value) return <div className="message-gap" key={`${prefix}-${index}`} />;
    const heading = value.match(/^(结论|当前状态|关键依据|查询结果|下一步(?:建议)?|说明)[:：]?\s*(.*)$/);
    if (heading) return <div className="message-section" key={`${prefix}-${index}`}><b>{heading[1]}</b>{heading[2] && <span>{heading[2]}</span>}</div>;
    const numbered = value.match(/^([0-9]+)[.)、]\s*(.*)$/);
    if (numbered) return <div className="message-list-line" key={`${prefix}-${index}`}><i>{numbered[1]}</i><span>{numbered[2]}</span></div>;
    const parts = line.split(/(https?:\/\/[^\s]+)/g);
    return <div className="message-line" key={`${prefix}-${index}`}>{parts.map((part, partIndex) =>
      /^https?:\/\//.test(part)
        ? <a key={partIndex} href={part} target="_blank" rel="noreferrer">{part}</a>
        : part
    )}</div>;
  };
  return (
    <div className="message-copy">
      {blocks.map((block, blockIndex) => {
        if (block.type !== "table") return block.type === "text"
          ? block.lines.map((line, index) => renderLine(line, index, blockIndex))
          : <pre className="message-code" key={blockIndex}>{block.lines.join("\n")}</pre>;
        const rows = block.lines.filter(Boolean).map((line) => line.split("\t"));
        if (!rows.length) return <div className="query-empty" key={blockIndex}>查询成功，没有返回数据</div>;
        const width = Math.max(...rows.map((row) => row.length));
        return (
          <div className="query-result" key={blockIndex}>
            <div className="query-table-wrap">
              <table>
                <thead><tr>{Array.from({ length: width }, (_, index) => <th key={index}>{rows[0][index] || `字段 ${index + 1}`}</th>)}</tr></thead>
                <tbody>{rows.slice(1).map((row, rowIndex) => <tr key={rowIndex}>{Array.from({ length: width }, (_, index) => <td key={index} title={row[index] || ""}>{row[index] || "—"}</td>)}</tr>)}</tbody>
              </table>
            </div>
          </div>
        );
      })}
    </div>
  );
}

const MemoChatMessageContent = memo(ChatMessageContent);

function UserChatMessage({ message, canEdit, editing, editText, onEditText, onEdit, onCancelEdit, onCopy, onPreviewImage }) {
  const timestamp = message.createdAt
    ? new Intl.DateTimeFormat("zh-CN", {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(new Date(message.createdAt))
    : "";
  return (
    <div className="message-user-stack">
      {editing ? <div className="message-user-editor">
        <textarea autoFocus value={editText} onChange={(event) => onEditText(event.target.value)} onKeyDown={(event) => {
          if (event.key === "Enter" && !event.shiftKey) {
            event.preventDefault();
            onEdit();
          }
        }} />
        <div><button type="button" className="ghost" onClick={onCancelEdit}>取消</button><button type="button" className="primary" disabled={!editText.trim()} onClick={onEdit}>发送</button></div>
      </div> : <>
        <div className="message-user-bubble">
          {message.images?.length > 0 && <div className="chat-message-images">{message.images.map((image, index) => <img key={index} src={image} alt={`用户截图 ${index + 1}`} title="双击放大" onDoubleClick={() => onPreviewImage(image)} />)}</div>}
          <MemoChatMessageContent text={message.text} />
        </div>
        <div className="message-user-meta">
          {timestamp && <time dateTime={message.createdAt}>{timestamp}</time>}
          {canEdit && <><button type="button" title="复制消息" onClick={onCopy}><Copy /></button><button type="button" title="编辑并重新发送" onClick={onEdit}><Pencil /></button></>}
        </div>
      </>}
    </div>
  );
}

export default function Chat({ ProjectModal, DeploymentDetail }) {
  const greeting = "你好，我是自助发布助手。你可以直接问我项目状态、故障原因，或告诉我发布要求。对话会自动保存。";
  const [projects, setProjects] = useState([]),
    [nodes, setNodes] = useState([]),
    [aiConfigs, setAiConfigs] = useState([]),
    [project, setProject] = useState(""),
    [node, setNode] = useState(""),
    [aiConfig, setAiConfig] = useState(""),
    [defaultAiConfig, setDefaultAiConfig] = useState(""),
    [text, setText] = useState(""),
    [images, setImages] = useState([]),
    [busy, setBusy] = useState(false),
    [queuedMessageTick, setQueuedMessageTick] = useState(0),
    [aiElapsed, setAiElapsed] = useState(0),
    [showUpload, setShowUpload] = useState(false),
    [sessions, setSessions] = useState([]),
    [sessionId, setSessionId] = useState(null),
    [pendingReplySessionId, setPendingReplySessionId] = useState(null),
    [forceNewSession, setForceNewSession] = useState(false),
    [showArchived, setShowArchived] = useState(false),
    [sessionBusy, setSessionBusy] = useState(false),
    [cleanupOpen, setCleanupOpen] = useState(false),
    [deleteTarget, setDeleteTarget] = useState(null),
    [deleteProject, setDeleteProject] = useState(null),
    [selectedDeployment, setSelectedDeployment] = useState(null),
    [messages, setMessages] = useState([
      {
        who: "ai",
        text: greeting,
      },
    ]),
    [intent, setIntent] = useState(null);
  const [editingMessageId, setEditingMessageId] = useState(null),
    [editingText, setEditingText] = useState(""),
    [previewImage, setPreviewImage] = useState(null);
  const messagesEndRef = useRef(null), textareaRef = useRef(null), answerAbortRef = useRef(null), autoDiagnosisRef = useRef(new Set()), messagesRef = useRef(messages), workflowRegistrationRef = useRef(new Map()), sessionLoadRef = useRef(0), conversationEpochRef = useRef(0), initialSessionRestoreRef = useRef(false), selectedSessionRef = useRef(sessionId), activeRequestSessionRef = useRef(null), queuedMessagesRef = useRef([]);
  const currentSessionBusy = busy && pendingReplySessionId === sessionId;
  useEffect(() => { messagesRef.current = messages; }, [messages]);
  useEffect(() => { selectedSessionRef.current = sessionId; }, [sessionId]);
  useEffect(() => {
    requestAnimationFrame(() => messagesEndRef.current?.scrollIntoView({ block: "end", behavior: "smooth" }));
  }, [messages, busy, sessionId]);
  const workflowIds = useMemo(() => [...new Set(
    messages.filter((item) => item.workflowProjectId && !item.workflowDone).map((item) => item.workflowProjectId),
  )], [messages]);
  useEffect(() => {
    if (!workflowIds.length) return undefined;
    let stopped = false;
    const refresh = async () => {
      for (const projectId of workflowIds) {
        try {
          const [current, deployments] = await Promise.all([
              api(`/projects/${projectId}`),
              api(`/deployments?project_id=${projectId}`),
            ]),
            analysis = current.source_analysis || {},
            analysisStatus = analysis.status || analysis.phase || "queued",
            progress = Number(analysis.progress || 0),
            latest = deployments[0];
          let text = `项目“${current.name}”正在等待 AI 分析…`, done = false, error = false;
          if (analysisStatus === "failed") {
            text = `项目“${current.name}”分析失败：${analysis.error || analysis.message || "请查看源码分析说明"}`;
            done = true;
            error = true;
          } else if (latest && ["queued", "running"].includes(latest.status)) {
            const deployProgress = Number(latest.progress || 0),
              deployStep = latest.current_step || latest.stage_label || "";
            text = `项目“${current.name}”正在部署${deployProgress ? `（${deployProgress}%）` : ""}${deployStep ? ` · ${deployStep}` : ""}，可查看实时进度。`;
          } else if (latest?.status === "success") {
            const rawAccessUrl = latest.platform_access_url || latest.access_url || "";
            let visitUrl = rawAccessUrl;
            try {
              const parsed = new URL(rawAccessUrl);
              if (/^\/api\/(?:auth\/status|health|status)\/?$/i.test(parsed.pathname)) {
                parsed.pathname = "/";
                parsed.search = "";
                parsed.hash = "";
                visitUrl = parsed.toString();
              }
            } catch { /* The deployment can finish before its public URL is assigned. */ }
            text = `项目“${current.name}”已部署成功。${visitUrl ? `\n访问地址：${visitUrl}` : ""}`;
            done = true;
          } else if (latest?.status === "failed") {
            text = `项目“${current.name}”部署失败，可打开发布记录查看原因。`;
            done = true;
            error = true;
          } else if (analysisStatus === "completed") {
            text = `项目“${current.name}”分析完成，正在创建部署任务…`;
          } else {
            text = `项目“${current.name}”正在后台分析${progress ? `（${progress}%）` : ""}，完成后将自动部署。`;
          }
          if (stopped) return;
          setMessages((items) => items.map((item) => item.workflowProjectId === projectId && !item.workflowDone
            ? { ...item, text, error, workflowDone: done, deployment: latest?.id || item.deployment, action: latest ? "existing_deployment" : item.action }
            : item));
          const stored = messagesRef.current.find((item) => item.workflowProjectId === projectId && item.workflowMessageId);
          if (stored) {
            const retrySuffix = stored.autoRetryCount ? `_retry_${stored.autoRetryCount}` : "",
              workflowAction = done
                ? (error ? `workflow_failed${retrySuffix}` : "workflow_success")
                : `workflow_running${retrySuffix}`;
            api("/chat/workflow", {
              method: "POST",
              body: JSON.stringify({
                session_id: stored.workflowSessionId,
                message_id: stored.workflowMessageId,
                project_id: projectId,
                node_id: latest?.node_id || node || undefined,
                content: text,
                action: workflowAction,
                deployment_id: latest?.id || stored.deployment,
              }),
            }).then(() => { if (done) loadSessions(false); }).catch(() => {});
          }
          if (done) localStorage.removeItem(pendingAutoDeployKey);
        } catch {
          // A temporary refresh failure must not turn a running task into a false failure.
        }
      }
    };
    refresh();
    const timer = setInterval(refresh, 2000);
    return () => { stopped = true; clearInterval(timer); };
  }, [workflowIds.join("|")]);
  const failedWorkflowDeployments = useMemo(() => messages
    .filter((item) => item.workflowDone && item.error && item.deployment)
    .map((item) => `${item.deployment}:${item.autoRetryCount || 0}`), [messages]);
  useEffect(() => {
    failedWorkflowDeployments.forEach((entry) => {
      const [deploymentId, retryCountText] = entry.split(":"), retryCount = Number(retryCountText || 0);
      if (!deploymentId || autoDiagnosisRef.current.has(deploymentId)) return;
      autoDiagnosisRef.current.add(deploymentId);
      const storedMessage = messagesRef.current.find((item) => item.deployment === deploymentId),
        persist = (content, action, nextDeploymentId = deploymentId) => {
          if (!storedMessage?.workflowMessageId || !storedMessage?.workflowProjectId) return Promise.resolve();
          return api("/chat/workflow", {
            method: "POST",
            body: JSON.stringify({
              session_id: storedMessage.workflowSessionId,
              message_id: storedMessage.workflowMessageId,
              project_id: storedMessage.workflowProjectId,
              node_id: node || undefined,
              content,
              action,
              deployment_id: nextDeploymentId,
            }),
          }).then(() => loadSessions(false)).catch(() => {});
        };
      const diagnosingText = "部署失败，AI 正在自动分析完整日志并判断是否可以安全重新发布…";
      setMessages((items) => items.map((item) => item.deployment === deploymentId
        ? { ...item, text: diagnosingText, error: false, autoDiagnosing: true }
        : item));
      persist(diagnosingText, `workflow_diagnosing${retryCount ? `_retry_${retryCount}` : ""}`);
      (async () => {
        try {
          const diagnosis = await api(`/deployments/${deploymentId}/ai-followup`),
            summary = diagnosis.summary || "已读取失败日志，但暂未形成明确结论。";
          if (diagnosis.retry_safe === true && retryCount < 1) {
            const deployment = await api(`/deployments/${deploymentId}/retry`, { method: "POST" });
            const retryText = `AI 已确认问题可以安全重试：${summary}\n平台已自动重新发布，正在等待执行。`;
            setMessages((items) => items.map((item) => item.deployment === deploymentId
              ? {
                ...item,
                text: retryText,
                deployment: deployment.id,
                action: "existing_deployment",
                workflowDone: false,
                error: false,
                autoDiagnosing: false,
                autoRetryCount: retryCount + 1,
              }
              : item));
            persist(retryText, "workflow_running_retry_1", deployment.id);
            return;
          }
          const nextStep = diagnosis.next_step || diagnosis.advice || "请根据失败原因处理后重新发布。",
            prefix = retryCount > 0 ? "自动重新发布后仍未成功。" : "平台已完成自动诊断。",
            resultText = `${prefix}\n结论：${summary}\n下一步：${nextStep}`;
          setMessages((items) => items.map((item) => item.deployment === deploymentId
            ? { ...item, text: resultText, error: true, autoDiagnosing: false }
            : item));
          persist(resultText, `workflow_failed${retryCount ? `_retry_${retryCount}` : ""}`);
        } catch (error) {
          const failureText = `部署失败，自动诊断暂未完成：${error.message}`;
          setMessages((items) => items.map((item) => item.deployment === deploymentId
            ? { ...item, text: failureText, error: true, autoDiagnosing: false }
            : item));
          persist(failureText, `workflow_failed${retryCount ? `_retry_${retryCount}` : ""}`);
        }
      })();
    });
  }, [failedWorkflowDeployments.join("|")]);
  useEffect(() => {
    if (!busy) {
      setAiElapsed(0);
      return undefined;
    }
    const started = Date.now();
    const timer = setInterval(() => setAiElapsed(Math.floor((Date.now() - started) / 1000)), 1000);
    return () => clearInterval(timer);
  }, [busy]);
  const loadSessions = (archived = showArchived) =>
    api(`/chat/sessions?archived=${archived}`).then(setSessions);
  useEffect(() => {
    Promise.all([
      api("/projects"),
      api("/nodes"),
      api("/settings/ai/configs"),
    ]).then(([p, n, a]) => {
      setProjects(p);
      setNodes(n);
      setNode(n.find((item) => item.is_default)?.id || n[0]?.id || "");
      const enabled = a.filter((x) => x.enabled);
      const preferred = enabled.find((x) => x.is_default) || enabled[0];
      setAiConfigs(enabled);
      setDefaultAiConfig(preferred?.id || "");
      setAiConfig(preferred?.id || "");
    });
    loadSessions(false);
  }, []);
  const hasActiveSessionTask = sessions.some((item) => item.has_active_task);
  useEffect(() => {
    if (showArchived || !hasActiveSessionTask) return undefined;
    const timer = setInterval(() => loadSessions(false).catch(() => {}), 3000);
    return () => clearInterval(timer);
  }, [showArchived, hasActiveSessionTask]);
  useEffect(() => {
    let stopped = false;
    const resume = async () => {
      let pending;
      try {
        pending = JSON.parse(localStorage.getItem(pendingAutoDeployKey) || "null");
      } catch {
        localStorage.removeItem(pendingAutoDeployKey);
        return;
      }
      if (!pending?.projectId || !pending?.nodeId) return;
      setProject(pending.projectId);
      setNode(pending.nodeId);
      setMessages((items) => [...items, {
        who: "ai",
        text: `已恢复项目“${pending.projectName || "未命名项目"}”的自动部署，正在等待源码分析完成。`,
        workflowProjectId: pending.projectId,
      }]);
      try {
        while (!stopped) {
          const current = await api(`/projects/${pending.projectId}`),
            analysis = current.source_analysis || {},
            status = analysis.status || analysis.phase || "queued";
          if (status === "failed") throw new Error(analysis.error || analysis.message || "源码分析失败");
          const progress = Number(analysis.progress || 0),
            progressText = status === "completed"
              ? `项目“${pending.projectName || current.name}”分析完成，正在启动部署…`
              : `项目“${pending.projectName || current.name}”正在后台分析${progress ? `（${progress}%）` : ""}，完成后将自动部署。`;
          setMessages((items) => items.map((item) => item.workflowProjectId === pending.projectId
            ? { ...item, text: progressText }
            : item));
          if (status === "completed") {
            const deployments = await api(`/deployments?project_id=${pending.projectId}`),
              active = deployments.find((item) => item.node_id === pending.nodeId && ["queued", "running"].includes(item.status));
            const deployment = active || await api(`/projects/${pending.projectId}/deploy`, {
              method: "POST",
              body: JSON.stringify({ node_id: pending.nodeId }),
            });
            if (stopped) return;
            localStorage.removeItem(pendingAutoDeployKey);
            setMessages((items) => [...items, {
              who: "ai",
              text: active ? "已接回原来的部署任务，可继续查看实时进度。" : "源码分析完成，已自动开始部署。",
              deployment: deployment.id,
              action: active ? "existing_deployment" : "deploy",
            }]);
            return;
          }
          await new Promise((resolve) => setTimeout(resolve, 2000));
        }
      } catch (error) {
        if (stopped) return;
        localStorage.removeItem(pendingAutoDeployKey);
        setMessages((items) => [...items, {
          who: "ai",
          text: `自动部署未能继续：${error.message}`,
          error: true,
        }]);
      }
    };
    resume();
    return () => { stopped = true; };
  }, []);
  const newConversation = () => {
    // A session request or answer can finish after the user presses “new
    // conversation”.  Invalidate those stale callbacks so their session never
    // replaces this freshly created conversation.
    conversationEpochRef.current += 1;
    sessionLoadRef.current += 1;
    // The request belongs to the old conversation.  Abort it before clearing
    // the screen so its loading indicator (or a late error) cannot leak into
    // the new conversation.
    answerAbortRef.current?.abort();
    answerAbortRef.current = null;
    activeRequestSessionRef.current = null;
    setPendingReplySessionId(null);
    setBusy(false);
    setAiElapsed(0);
    setSessionId(null);
    setForceNewSession(true);
    setMessages([{ who: "ai", text: greeting }]);
    setIntent(null);
    setProject("");
    setNode("");
    setAiConfig(defaultAiConfig);
  };
  const openSession = async (id) => {
    const loadId = ++sessionLoadRef.current;
    // Switch the request target immediately, before the message request
    // finishes.  A late answer from the prior session must not render here.
    selectedSessionRef.current = id;
    setSessionBusy(true);
    try {
      const data = await api(`/chat/sessions/${id}/messages`);
      if (loadId !== sessionLoadRef.current) return;
      setSessionId(id);
      setProject(data.session.project_id || "");
      setNode(data.session.node_id || "");
      const restoredModel = aiConfigs.some((item) => item.id === data.session.ai_config_id)
        ? data.session.ai_config_id
        : defaultAiConfig;
      setAiConfig(restoredModel || "");
      setIntent(data.session.pending_intent || null);
      setMessages(data.messages.map((item) => {
        const isWorkflow = item.action?.startsWith("workflow_");
        const isTrackableDeployment = Boolean(
          item.deployment_id
          && data.session.project_id
          && ["deploy", "existing_deployment", "repair_deploy"].includes(item.action),
        );
        const tracksWorkflow = isWorkflow || isTrackableDeployment;
        return {
          id: item.id,
          who: item.role === "assistant" ? "ai" : "user",
          text: item.content,
          images: item.images || [],
          deployment: item.deployment_id,
          action: item.action,
          projectId: data.session.project_id,
          workflowProjectId: tracksWorkflow ? data.session.project_id : undefined,
          workflowSessionId: tracksWorkflow ? id : undefined,
          workflowMessageId: tracksWorkflow ? item.id : undefined,
          workflowDone: item.action?.startsWith("workflow_success") || item.action?.startsWith("workflow_failed"),
          error: item.action?.startsWith("workflow_failed"),
          autoRetryCount: Number(item.action?.match(/_retry_(\d+)/)?.[1] || 0),
          elapsedMs: item.elapsed_ms,
          createdAt: item.created_at,
        };
      }));
    } finally {
      if (loadId === sessionLoadRef.current) setSessionBusy(false);
    }
  };
  useEffect(() => {
    // A browser refresh must restore the latest conversation from the API,
    // rather than leave the user with only the messages generated after this
    // page was opened.  "New conversation" deliberately opts out.
    if (showArchived || initialSessionRestoreRef.current || sessionId || forceNewSession || !sessions.length) return;
    initialSessionRestoreRef.current = true;
    openSession(sessions[0].id).catch(() => { initialSessionRestoreRef.current = false; });
  }, [showArchived, sessions, sessionId, forceNewSession]);
  const archiveSession = async (id) => {
    if (!id) return;
    await api(`/chat/sessions/${id}/archive`, { method: "POST" });
    if (sessionId === id) newConversation();
    await loadSessions(false);
  };
  const restoreSession = async (id) => {
    await api(`/chat/sessions/${id}/restore`, { method: "POST" });
    await loadSessions(true);
  };
  const deleteSession = async () => {
    if (!deleteTarget) return;
    const id = deleteTarget.id;
    setSessionBusy(true);
    try {
      await api(`/chat/sessions/${id}`, { method: "DELETE" });
      setDeleteTarget(null);
      if (sessionId === id) newConversation();
      await loadSessions();
    } finally {
      setSessionBusy(false);
    }
  };
  const changeArchiveView = (value) => {
    setShowArchived(value);
    setSessionBusy(true);
    api(`/chat/sessions?archived=${value}`).then(setSessions).finally(() => setSessionBusy(false));
  };
  const purgeArchived = async () => {
    setSessionBusy(true);
    try {
      await api("/chat/sessions/purge", {
        method: "POST",
        body: JSON.stringify({ scope: "mine", archived_only: true, confirm: "永久清理对话" }),
      });
      setCleanupOpen(false);
      await loadSessions(true);
    } finally {
      setSessionBusy(false);
    }
  };
  const addChatImages = async (files) => {
    const selected = Array.from(files || []);
    for (const file of selected) {
      if (!/^image\/(png|jpeg|webp)$/i.test(file.type) || file.size > 3 * 1024 * 1024) {
        setMessages((items) => [...items, { who: "ai", text: "截图仅支持 PNG、JPG 或 WebP，且单张不能超过 3MB。", error: true }]);
        continue;
      }
      const image = await new Promise((resolve, reject) => { const reader = new FileReader(); reader.onload = () => resolve(String(reader.result)); reader.onerror = reject; reader.readAsDataURL(file); });
      setImages((current) => [...current, image]);
    }
  };
  const send = async (messageOverride = null, intentOverride = intent, replaceMessageId = null, queuedImages = null, queuedMessageId = null) => {
    const msg = String(messageOverride ?? text).trim();
    const pendingImages = queuedImages || images;
    if (!msg && !pendingImages.length) return;
    // A screenshot is a complete user turn on its own.  Keep its visible
    // message empty rather than adding an artificial “please analyse this
    // image”; the API already marks attached images as evidence for the model.
    const effectiveMessage = msg;
    const outgoingImages = replaceMessageId ? [] : pendingImages;
    // Codex-style conversations accept the next user turn while the current
    // answer is still streaming.  The platform API is request/response based,
    // so preserve order locally and submit each later turn only after the
    // preceding response has bound the real session id.
    if (busy && !replaceMessageId && !queuedMessageId) {
      const localId = `queued-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      queuedMessagesRef.current.push({
        message: effectiveMessage,
        intent: intentOverride,
        images: outgoingImages,
        localId,
      });
      setText("");
      setImages([]);
      setMessages((items) => [...items, {
        id: localId,
        who: "user",
        text: effectiveMessage,
        images: outgoingImages,
        queued: true,
        createdAt: new Date().toISOString(),
      }]);
      setQueuedMessageTick((value) => value + 1);
      return;
    }
    const conversationEpoch = conversationEpochRef.current;
    const requestedSessionId = sessionId;
    const controller = new AbortController();
    answerAbortRef.current = controller;
    activeRequestSessionRef.current = requestedSessionId;
    setPendingReplySessionId(requestedSessionId);
    const requestIsVisible = () => (
      conversationEpoch === conversationEpochRef.current
      && selectedSessionRef.current === requestedSessionId
    );
    setText("");
    setImages([]);
    if (replaceMessageId) {
      setMessages((items) => {
        const index = items.findIndex((item) => item.id === replaceMessageId);
        if (index < 0) return items;
        return items.slice(0, index + 1).map((item, itemIndex) => itemIndex === index ? { ...item, text: effectiveMessage } : item);
      });
    } else if (queuedMessageId) {
      setMessages((items) => items.map((item) => item.id === queuedMessageId ? { ...item, queued: false } : item));
    } else {
      setMessages((x) => [...x, { who: "user", text: effectiveMessage, images: outgoingImages, createdAt: new Date().toISOString() }]);
    }
    setBusy(true);
    try {
      const r = await api("/chat", {
        method: "POST",
        signal: controller.signal,
        body: JSON.stringify({
          message: effectiveMessage,
          images: outgoingImages,
          project_id: project || null,
          node_id: node || null,
          ai_config_id: aiConfig || null,
          intent: intentOverride,
          session_id: sessionId,
          force_new_session: forceNewSession,
          replace_message_id: replaceMessageId,
          history: messages.slice(-10).map((item) => ({
            role: item.who === "ai" ? "assistant" : "user",
            content: item.text,
          })),
        }),
      });
      // The API persists both sides of the exchange.  When the user changed
      // sessions while it was answering, refresh the sidebar but never append
      // this answer, intent, or loading state into the newly visible session.
      if (!requestIsVisible()) {
        loadSessions();
        return;
      }
      if (r.project_id) setProject(r.project_id);
      if (r.node_id) setNode(r.node_id);
      if (r.session_id) setSessionId(r.session_id);
      setForceNewSession(false);
      setIntent(r.intent || null);
      // A request may resume an existing server-side conversation after a
      // reload.  The model already receives its history, but the browser used
      // to show only messages created since this page was opened.  Hydrate the
      // complete session once so scrolling upward exposes the older messages.
      if (r.session_id && r.session_id !== requestedSessionId) {
        await openSession(r.session_id);
        loadSessions();
        return;
      }
      const responseProjectId = r.project_id || project;
      const tracksDeployment = Boolean(
        r.deployment_id
        && responseProjectId
        && ["deploy", "existing_deployment", "repair_deploy"].includes(r.action),
      );
      setMessages((x) => [
        ...x.map((item) => (!replaceMessageId && item.who === "user" && (
          (queuedMessageId && item.id === queuedMessageId)
          || (!queuedMessageId && !item.id && item.text === effectiveMessage)
        )
          ? { ...item, id: r.user_message_id || item.id }
          : item)),
        {
          who: "ai",
          text: r.reply,
          deployment: r.deployment_id,
          action: r.action,
          intent: r.intent,
          projectId: responseProjectId,
          elapsedMs: r.elapsed_ms,
          workflowProjectId: tracksDeployment ? responseProjectId : undefined,
          workflowSessionId: tracksDeployment ? r.session_id : undefined,
          workflowMessageId: tracksDeployment ? r.message_id : undefined,
          workflowDone: false,
        },
      ]);
      loadSessions();
    } catch (e) {
      if (!requestIsVisible()) return;
      setMessages((x) => [...x, {
        who: "ai",
        text: e.name === "AbortError" ? "已停止本次回答。" : e.message,
        error: e.name !== "AbortError",
      }]);
    } finally {
      if (answerAbortRef.current === controller) {
        answerAbortRef.current = null;
        activeRequestSessionRef.current = null;
        setPendingReplySessionId(null);
        setBusy(false);
        if (requestIsVisible()) requestAnimationFrame(() => textareaRef.current?.focus());
      }
    }
  };
  useEffect(() => {
    if (busy || !queuedMessagesRef.current.length) return;
    const next = queuedMessagesRef.current.shift();
    if (!next) return;
    send(next.message, next.intent, null, next.images, next.localId);
  }, [busy, queuedMessageTick]);
  const sessionTitle = (value) => {
    const title = typeof value === "string" ? value.trim() : "";
    return title && title !== "[object Object]" ? title : "历史对话";
  };
  const stopAnswer = () => answerAbortRef.current?.abort();
  const beginEditMessage = (message) => {
    if (!message.id || busy) return;
    setEditingMessageId(message.id);
    setEditingText(message.text);
  };
  const submitEditedMessage = () => {
    const messageId = editingMessageId;
    const next = editingText.trim();
    if (!messageId || !next || busy) return;
    setEditingMessageId(null);
    setEditingText("");
    send(next, null, messageId);
  };
  const openDeployment = async (id) => {
    try {
      setSelectedDeployment(await api(`/deployments/${id}`));
    } catch (error) {
      setMessages((current) => [...current, {
        who: "ai",
        text: `无法打开发布记录：${error.message || "记录可能已被删除"}`,
        error: true,
      }]);
    }
  };
  const openDeleteProject = async (projectId) => {
    try {
      const target = projects.find((item) => item.id === projectId) || await api(`/projects/${projectId}`);
      setDeleteProject(target);
    } catch (error) {
      setMessages((items) => [...items, { who: "ai", text: `无法打开项目删除确认：${error.message}`, error: true }]);
    }
  };
  const registerAiWorkflow = async (pendingProject, nodeId, closeModal = false) => {
    if (closeModal) setShowUpload(false);
    if (!pendingProject?.id) return;
    setProject(pendingProject.id);
    if (nodeId) setNode(nodeId);
    if (workflowRegistrationRef.current.has(pendingProject.id)) return workflowRegistrationRef.current.get(pendingProject.id);
    const localKey = `workflow-${pendingProject.id}-${Date.now()}`;
    setMessages((items) => items.some((item) => item.workflowProjectId === pendingProject.id)
      ? items
      : [...items, {
        who: "ai",
        text: `项目“${pendingProject.name || "未命名项目"}”正在后台分析，完成后将自动部署。`,
        workflowProjectId: pendingProject.id,
        workflowLocalKey: localKey,
      }]);
    const registration = api("/chat/workflow", {
      method: "POST",
      body: JSON.stringify({
        session_id: sessionId || undefined,
        project_id: pendingProject.id,
        node_id: nodeId || undefined,
        ai_config_id: aiConfig || undefined,
        content: `项目“${pendingProject.name || "未命名项目"}”正在后台分析，完成后将自动部署。`,
        action: "workflow_analyzing",
      }),
    }).then((stored) => {
      setSessionId(stored.session.id);
      setMessages((items) => items.map((item) => item.workflowProjectId === pendingProject.id
        ? { ...item, workflowSessionId: stored.session.id, workflowMessageId: stored.message.id }
        : item));
      loadSessions(false);
      return stored;
    }).catch(() => null);
    workflowRegistrationRef.current.set(pendingProject.id, registration);
    return registration;
  };
  return (
    <>
      <div className="chat-layout">
        <div className="chat-main">
          {sessionId && <div className="chat-history-loaded">当前对话已加载 {messages.length} 条消息</div>}
          <div className="chat-messages">
            {messages.map((m, i) => (
              <div
                className={"message " + m.who + (m.error ? " error" : "") + (editingMessageId === m.id ? " editing" : "")}
                key={m.id || `${m.who}-${i}`}
              >
                {m.who === "ai" && (
                  <div className="avatar">
                    <Bot />
                  </div>
                )}
                {m.who === "user" ? <UserChatMessage
                  message={m}
                  canEdit={Boolean(sessionId && m.id) && !busy}
                  editing={editingMessageId === m.id}
                  editText={editingMessageId === m.id ? editingText : m.text}
                  onEditText={setEditingText}
                  onEdit={() => editingMessageId === m.id ? submitEditedMessage() : beginEditMessage(m)}
                  onCancelEdit={() => { setEditingMessageId(null); setEditingText(""); }}
                  onCopy={() => copyText(m.text).catch(() => {})}
                  onPreviewImage={setPreviewImage}
                /> : <div>
                  {m.who === "ai" && m.elapsedMs > 0 && (
                    <details className="chat-answer-meta">
                      <summary>用时 {formatElapsed(m.elapsedMs)}</summary>
                      <div>已读取当前会话上下文，完成意图识别并保存本次回答{m.action && m.action !== "answer" && m.action !== "none" ? "；同时调用了受控平台操作" : ""}。</div>
                    </details>
                  )}
                  {m.workflowProjectId && !m.workflowDone && <div className="workflow-live"><LoaderCircle className="spin" />正在同步任务状态</div>}
                  <MemoChatMessageContent text={m.text} />
                  {m.deployment && (
                    <button type="button" className="chat-deployment-link" onClick={() => openDeployment(m.deployment)}>
                      <Activity />
                      {m.action === "deploy"
                        ? "任务已进入部署队列"
                        : m.action === "existing_deployment"
                          ? "查看进行中的部署任务"
                          : "查看发布记录"}
                    </button>
                  )}
                  {m.action === "confirm_delete_project" && m.projectId && (
                    <button type="button" className="chat-deployment-link danger-text" onClick={() => openDeleteProject(m.projectId)}>
                      <Trash2 />
                      查看并确认删除
                    </button>
                  )}
                  {m.action?.startsWith("confirm_") && m.intent && (() => {
                    const confirmation = m.action === "confirm_high_risk_migration" ? "确认执行高风险表结构"
                      : m.action === "confirm_migration" ? "确认执行表结构"
                        : m.action === "confirm_high_risk_data_change" ? "确认执行高风险数据变更"
                          : m.action === "confirm_data_change" ? "确认执行数据变更" : "确认";
                    const label = m.action === "confirm_config" ? "确认保存配置" : "确认执行";
                    return <button type="button" className="chat-deployment-link" disabled={busy} onClick={() => send(confirmation, m.intent)}>
                      <CheckCircle2 />{label}
                    </button>;
                  })()}
                </div>}
              </div>
            ))}
            {currentSessionBusy && (
              <div className="message ai">
                <div className="avatar">
                  <Bot />
                </div>
                <div>
                  <LoaderCircle className="spin" /> {aiElapsed < 2
                    ? "正在整理项目上下文..."
                    : aiElapsed < 8
                      ? "AI 正在分析并生成回答..."
                      : "AI 上游响应较慢，仍在等待..."}{aiElapsed > 0 ? ` · ${aiElapsed}秒` : ""}
                </div>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>
          <div className="composer">
            {images.length > 0 && <div className="chat-image-drafts">{images.map((image, index) => <span key={index}><img src={image} alt={`待发送截图 ${index + 1}`} /><button type="button" onClick={() => setImages((items) => items.filter((_, itemIndex) => itemIndex !== index))}><X /></button></span>)}</div>}
            <textarea
              ref={textareaRef}
              placeholder="例如：把这个项目部署到测试服务器"
              value={text}
              onChange={(e) => setText(e.target.value)}
              onPaste={(event) => {
                const screenshots = Array.from(event.clipboardData?.items || [])
                  .filter((item) => item.kind === "file" && /^image\//i.test(item.type))
                  .map((item) => item.getAsFile())
                  .filter(Boolean);
                if (screenshots.length) {
                  event.preventDefault();
                  addChatImages(screenshots).catch(() => {});
                }
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  send();
                }
              }}
            />
            <button
              className={`primary ${currentSessionBusy && !text.trim() && !images.length ? "is-stop" : ""}`}
              disabled={busy && !currentSessionBusy ? true : (!text.trim() && !images.length && !currentSessionBusy)}
              title={text.trim() || images.length ? (currentSessionBusy ? "加入发送队列" : "发送") : currentSessionBusy ? "停止回答" : busy ? "其他会话正在回答" : "发送"}
              onClick={text.trim() || images.length ? () => send() : currentSessionBusy ? stopAnswer : () => send()}
            >
              {currentSessionBusy && !text.trim() && !images.length ? <Square /> : <ArrowUp />}
            </button>
            <small>AI 只能调用受控发布动作，不会执行任意服务器命令</small>
          </div>
        </div>
        <aside className="context">
          <div className="chat-history-head">
            <h3>对话记录 <span>{sessions.length}</span></h3>
            <button className="icon" title="新对话" onClick={newConversation}><Plus /></button>
          </div>
          <div className="chat-history-tabs">
            <button className={!showArchived ? "active" : ""} onClick={() => changeArchiveView(false)}>最近</button>
            <button className={showArchived ? "active" : ""} onClick={() => changeArchiveView(true)}>已归档</button>
          </div>
          <div className="chat-session-list">
            {sessionBusy && <div className="chat-session-empty"><LoaderCircle className="spin" /> 正在读取...</div>}
            {!sessionBusy && !sessions.length && <div className="chat-session-empty">{showArchived ? "没有已归档对话" : "还没有保存的对话"}</div>}
            {!sessionBusy && sessions.map((item) => (
              <div className={`chat-session-item ${sessionId === item.id ? "active" : ""}`} key={item.id}>
                {(() => {
                  const sessionResponding = busy && pendingReplySessionId === item.id;
                  const sessionBusy = item.has_active_task || sessionResponding;
                  const busyLabel = sessionResponding ? "AI 正在回答" : (item.active_task_label || "正在处理");
                  return <>
                <button className="chat-session-open" onClick={() => openSession(item.id)}>
                  <b>{sessionTitle(item.title)}</b>
                  <span>{item.project_name} · {item.message_count} 条</span>
                </button>
                {sessionBusy
                  && <span
                    className="chat-session-running"
                    title={busyLabel}
                    aria-label={busyLabel}
                    role="status"
                  />}
                <div className="chat-session-actions">
                  {showArchived
                    ? <button title="恢复到最近" onClick={() => restoreSession(item.id)}><RefreshCw /></button>
                    : <button title="归档" onClick={() => archiveSession(item.id)}><FileArchive /></button>}
                  <button
                    title={sessionBusy ? `${busyLabel}，暂时不能删除` : "永久删除"}
                    disabled={sessionBusy}
                    onClick={() => setDeleteTarget(item)}
                  ><Trash2 /></button>
                </div>
                  </>;
                })()}
              </div>
            ))}
          </div>
          {showArchived && (
            <div className="chat-history-tools">
              <button className="ghost danger-text" disabled={!sessions.length} onClick={() => setCleanupOpen(true)}><Trash2 />清理归档</button>
            </div>
          )}
          <div className="context-divider" />
          <h3>对话设置</h3>
          <Field label="AI 模型">
            <select
              value={aiConfig}
              onChange={(e) => setAiConfig(e.target.value)}
            >
              <option value="">系统默认</option>
              {aiConfigs.map((x) => (
                <option value={x.id} key={x.id}>
                  {x.provider_name} · {x.model}{x.is_default ? "（默认）" : ""}
                </option>
              ))}
            </select>
          </Field>
          <div className="chat-context-grid">
            <Field label="关联项目">
              <select value={project} onChange={(e) => setProject(e.target.value)}>
                <option value="">请选择</option>
                {projects.map((x) => <option value={x.id} key={x.id}>{x.name}</option>)}
              </select>
            </Field>
            <Field label="目标服务器">
              <select value={node} onChange={(e) => setNode(e.target.value)}>
                <option value="">请选择</option>
                {nodes.map((x) => <option value={x.id} key={x.id}>{x.name} · {x.last_status}</option>)}
              </select>
            </Field>
          </div>
          <button className="ghost full chat-upload-project" onClick={() => setShowUpload(true)}>
            <Upload />上传新项目交给 AI
          </button>
        </aside>
      </div>
      {previewImage && <Modal className="chat-image-preview-modal" title="截图预览" onClose={() => setPreviewImage(null)}>
        <img src={previewImage} alt="聊天截图大图预览" />
      </Modal>}
      {showUpload && (
        <ProjectModal
          deployImmediately={false}
          guidedActions
          onClose={() => setShowUpload(false)}
          onWorkflowStart={({ project: pendingProject, nodeId }) => registerAiWorkflow(pendingProject, nodeId)}
          onBackground={({ project: pendingProject, nodeId }) => registerAiWorkflow(pendingProject, nodeId, true)}
          onProgress={({ project: progressProject, text: progressText }) => {
            setMessages((items) => items.map((item) => item.workflowProjectId === progressProject.id
              ? { ...item, text: `项目“${progressProject.name}” ${progressText}` }
              : item));
          }}
          onDone={({ project: p, deployment, nodeId, autoDeploy }) => {
            setShowUpload(false);
            if (nodeId) setNode(nodeId);
            setProject(p.id);
            api("/projects").then(setProjects);
            setMessages((items) => {
              if (!autoDeploy) return [...items, {
                who: "ai",
                text: `项目“${p.name}”上传完成，AI 正在分析源码。分析完成后可选择服务器直接部署。`,
              }];
              const found = items.some((item) => item.workflowProjectId === p.id);
              const updated = items.map((item) => item.workflowProjectId === p.id
                ? { ...item, text: `项目“${p.name}”正在部署，可查看实时进度。`, deployment: deployment?.id, action: "deploy" }
                : item);
              return found ? updated : [...updated, {
                who: "ai",
                text: `项目“${p.name}”正在部署，可查看实时进度。`,
                workflowProjectId: p.id,
                deployment: deployment?.id,
                action: "deploy",
              }];
            });
          }}
        />
      )}
      {deleteProject && (
        <ProjectDeleteDialog
          project={deleteProject}
          copyText={copyText}
          onClose={() => setDeleteProject(null)}
          onDone={() => {
            const deletedId = deleteProject.id;
            const deletedName = deleteProject.name;
            setDeleteProject(null);
            setProjects((items) => items.filter((item) => item.id !== deletedId));
            if (project === deletedId) setProject("");
            setIntent(null);
            setMessages((items) => [...items, { who: "ai", text: `项目“${deletedName}”已删除并完成资源复查。` }]);
          }}
          onReset={() => {
            setDeleteProject(null);
            api("/projects").then(setProjects);
          }}
        />
      )}
      {cleanupOpen && (
        <Modal title="永久清理已归档对话" onClose={() => setCleanupOpen(false)}>
          <div className="chat-cleanup-copy">
            <p>确定清空你账号下的全部已归档对话吗？删除后无法恢复，最近对话、项目和发布记录不会受影响。</p>
          </div>
          <div className="modal-actions">
            <button className="ghost" onClick={() => setCleanupOpen(false)}>取消</button>
            <button className="danger-button" disabled={sessionBusy} onClick={purgeArchived}>
              {sessionBusy ? <LoaderCircle className="spin" /> : <Trash2 />}永久清理
            </button>
          </div>
        </Modal>
      )}
      {deleteTarget && (
        <ConfirmDialog
          title="永久删除对话"
          text={`确定删除“${deleteTarget.title}”？`}
          description="该对话及其中的全部消息会被永久删除，无法恢复；项目和部署记录不受影响。"
          confirmText="永久删除"
          danger
          busy={sessionBusy}
          onClose={() => setDeleteTarget(null)}
          onConfirm={deleteSession}
        />
      )}
      {selectedDeployment && (
        <DeploymentDetail
          item={selectedDeployment}
          onChanged={() => openDeployment(selectedDeployment.id)}
          onClose={() => setSelectedDeployment(null)}
        />
      )}
    </>
  );
}


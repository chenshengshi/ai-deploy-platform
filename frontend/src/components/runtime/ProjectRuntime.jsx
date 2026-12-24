import React, { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  Activity, ArrowUp, Bot, Boxes, CheckCircle2, ChevronRight, CircleAlert, CircleUserRound, CloudCog,
  Code2, Copy, Database, Download, ExternalLink, FileArchive, FolderGit2, Gauge, KeyRound,
  LoaderCircle, LogOut, MessageSquareText, Network, Play, Plus, RefreshCw, Search, Server,
  Settings, ShieldCheck, Star, Square, Tag, Terminal, Trash2, Upload, Users, X,
} from "lucide-react";
import { api, token } from "../../api";
import { stripTerminalAnsi } from "../../formatters";
import ConfirmDialog from "../ConfirmDialog";
import Modal from "../Modal";
import { Badge, Empty } from "../Primitives";
import ServiceScaleControl from "./ServiceScaleControl";
import { containerFileSize, containerFileTime, dataContainerPattern, shortRelease } from "./runtimeUtils";

function HighlightedLogs({ text, query }) {
  if (!query) return text || "当前没有日志输出";
  const escaped = query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const matcher = new RegExp(`(${escaped})`, "ig");
  const lower = query.toLowerCase();
  const lines = String(text || "").split("\n").filter((line) => line.toLowerCase().includes(lower));
  if (!lines.length) return "没有找到匹配日志";
  return lines.map((line, lineIndex) => <Fragment key={`${lineIndex}-${line.slice(0, 30)}`}>{line.split(matcher).map((part, partIndex) => part.toLowerCase() === lower ? <mark key={partIndex}>{part}</mark> : part)}{lineIndex < lines.length - 1 ? "\n" : ""}</Fragment>);
}

// Keep terminal-only helpers in this feature module.  The runtime terminal was
// split out of main.jsx, so referring to the former global helper made Tab
// completion fail at runtime with "longestCommonPrefix is not defined".
function longestCommonPrefix(values) {
  if (!Array.isArray(values) || !values.length) return "";
  let prefix = String(values[0] || "");
  for (const rawValue of values.slice(1)) {
    const value = String(rawValue || "");
    while (prefix && !value.startsWith(prefix)) prefix = prefix.slice(0, -1);
  }
  return prefix;
}

export default function ProjectRuntime({ projectId, canEdit, runtime, refreshing, onRefresh, onGateway, gatewayLoading, onOpen, notify, scope = "application" }) {
  const [restarting, setRestarting] = useState("");
  const [logTarget, setLogTarget] = useState(null);
  const [containerLogs, setContainerLogs] = useState("");
  const [logsLoading, setLogsLoading] = useState(false);
  const [autoLogs, setAutoLogs] = useState(true);
  const [followLogs, setFollowLogs] = useState(true);
  const [logQuery, setLogQuery] = useState("");
  const [logScreenCleared, setLogScreenCleared] = useState(false);
  const [logSince, setLogSince] = useState("");
  const [restartConfirm, setRestartConfirm] = useState(null);
  const [containerTab, setContainerTab] = useState("logs");
  const [containerPath, setContainerPath] = useState("/");
  const [containerPathDraft, setContainerPathDraft] = useState("/");
  const [containerFiles, setContainerFiles] = useState([]);
  const [filesLoading, setFilesLoading] = useState(false);
  const [filesUploading, setFilesUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(null);
  const [downloadProgress, setDownloadProgress] = useState(null);
  const [fileMenu, setFileMenu] = useState(null);
  const [deleteFileConfirm, setDeleteFileConfirm] = useState(null);
  const [fileDeleting, setFileDeleting] = useState(false);
  const [terminalCommand, setTerminalCommand] = useState("");
  const [terminalOutput, setTerminalOutput] = useState("容器终端已就绪。命令将在当前目录执行并记录审计日志。\n");
  const [terminalBusy, setTerminalBusy] = useState(false);
  const [terminalConnected, setTerminalConnected] = useState(false);
  const [terminalHistory, setTerminalHistory] = useState([]);
  const [terminalSearchActive, setTerminalSearchActive] = useState(false);
  const [terminalSearchQuery, setTerminalSearchQuery] = useState("");
  const [terminalSearchMatch, setTerminalSearchMatch] = useState("");
  const terminalInputRef = useRef(null);
  const runtimeLogRef = useRef(null);
  const fileUploadRef = useRef(null);
  const uploadRequestRef = useRef(null);
  const downloadRequestRef = useRef(null);
  const fileCacheRef = useRef(new Map());
  const fileRequestRef = useRef(0);
  const terminalOutputRef = useRef(null);
  const terminalSocketRef = useRef(null);
  const terminalHoveredRef = useRef(false);
  const terminalHistoryIndexRef = useRef(-1);
  const terminalHistoryDraftRef = useRef("");
  const terminalSearchIndexRef = useRef(-1);
  const terminalSearchQueryRef = useRef("");
  const terminalSearchDraftRef = useRef("");
  const focusTerminalIfHovered = () => {
    if (terminalHoveredRef.current) terminalInputRef.current?.focus();
  };
  const loadContainerLogs = async (target, quiet = false, sinceValue = logSince) => {
    if (!target) return;
    if (!quiet) setLogsLoading(true);
    try {
      const result = await api(`/deployments/${target.deploymentId}/containers/${encodeURIComponent(target.container.name)}/logs${sinceValue ? `?since=${encodeURIComponent(sinceValue)}` : ""}`);
      if (sinceValue) {
        setContainerLogs(result.logs || "");
        setLogScreenCleared(!result.logs);
      } else {
        setContainerLogs(result.logs || "当前没有日志输出");
        setLogScreenCleared(false);
      }
    } catch (e) {
      setContainerLogs(`日志读取失败：${e.message}`);
    } finally {
      if (!quiet) setLogsLoading(false);
    }
  };
  const openContainer = (deploymentId, container) => {
    terminalSocketRef.current?.close();
    terminalSocketRef.current = null;
    setTerminalConnected(false);
    const target = { deploymentId, container };
    setLogTarget(target);
    setAutoLogs(true);
    setContainerTab("logs");
    setContainerPath("/");
    setContainerPathDraft("/");
    setContainerFiles([]);
    fileCacheRef.current.clear();
    fileRequestRef.current += 1;
    setTerminalCommand("");
    setTerminalOutput("容器终端已就绪。命令将在当前目录执行并记录审计日志。\n");
    setContainerLogs("");
    setLogQuery("");
    setFollowLogs(true);
    setLogScreenCleared(false);
    setLogSince("");
    loadContainerLogs(target, false, "");
  };
  const connectTerminal = (target = logTarget, cwd = containerPath) => {
    if (!target || [WebSocket.OPEN, WebSocket.CONNECTING].includes(terminalSocketRef.current?.readyState)) return;
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${protocol}//${window.location.host}/api/deployments/${target.deploymentId}/containers/${encodeURIComponent(target.container.name)}/terminal/ws?cwd=${encodeURIComponent(cwd || "/")}`;
    const legacyToken = token();
    const socket = new WebSocket(url, legacyToken ? ["yunzhou-terminal", `bearer.${legacyToken}`] : ["yunzhou-terminal"]);
    terminalSocketRef.current = socket;
    socket.onopen = () => { setTerminalConnected(true); setTerminalBusy(false); setTimeout(focusTerminalIfHovered, 0); };
    socket.onmessage = (event) => setTerminalOutput((value) => `${value}${stripTerminalAnsi(event.data)}`);
    socket.onerror = () => setTerminalOutput((value) => `${value}\n[实时终端连接异常，将在重新打开时重连]\n`);
    socket.onclose = () => { if (terminalSocketRef.current === socket) terminalSocketRef.current = null; setTerminalConnected(false); setTerminalBusy(false); };
  };
  const loadContainerFiles = async (path = containerPath, options = {}) => {
    if (!logTarget) return false;
    const requested = path || "/";
    const requestId = ++fileRequestRef.current;
    const cached = fileCacheRef.current.get(requested);
    if (cached) {
      setContainerPath(requested);
      setContainerPathDraft(requested);
      setContainerFiles(cached);
    }
    setFilesLoading(!cached);
    try {
      const result = await api(`/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/files?path=${encodeURIComponent(requested)}`);
      const resolved = result.path || requested;
      fileCacheRef.current.set(resolved, result.entries || []);
      if (requestId !== fileRequestRef.current) return;
      setContainerPath(resolved);
      setContainerPathDraft(resolved);
      setContainerFiles(result.entries || []);
      return true;
    } catch (e) {
      if (requestId === fileRequestRef.current) {
        notify?.(e.message, "error");
        if (options.terminal) setTerminalOutput((value) => `${value}${e.message}\n`);
      }
      return false;
    } finally {
      if (requestId === fileRequestRef.current) setFilesLoading(false);
    }
  };
  const changeContainerTab = async (tab) => {
    setContainerTab(tab);
    if (tab === "terminal") {
      // This UI is a command box rather than a full xterm emulator. Use the
      // audited command endpoint so minimal Alpine/BusyBox shells cannot leak
      // PTY control sequences into commands or corrupt the rendered output.
      terminalSocketRef.current?.close();
      terminalSocketRef.current = null;
      setTerminalConnected(false);
      // A container's root is useful for inspection, but it is rarely where
      // the application lives.  Start in its declared Docker WORKDIR instead.
      // The API verifies that directory and safely falls back to / when absent.
      let startPath = containerPath;
      if (!containerFiles.length || containerPath === "/") {
        try {
          const workspace = await api(`/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/workspace`);
          startPath = workspace.path || "/";
        } catch (e) {
          // Listing / remains a safe fallback if a minimal image has no
          // declared working directory or the metadata lookup is unavailable.
          startPath = "/";
        }
      }
      const ready = await loadContainerFiles(startPath, { terminal: true });
      setTerminalConnected(Boolean(ready));
      setTimeout(focusTerminalIfHovered, 0);
    }
  };
  const runContainerCommand = async () => {
    const command = terminalCommand.trim();
    if (!logTarget || terminalBusy) return;
    if (!command) {
      setTerminalOutput((value) => `${value}${value.endsWith("\n") ? "" : "\n"}${containerPath} # \n`);
      setTimeout(focusTerminalIfHovered, 0);
      return;
    }
    const nextHistory = [...terminalHistory, command].slice(-100);
    setTerminalHistory(nextHistory);
    terminalHistoryIndexRef.current = -1;
    terminalHistoryDraftRef.current = "";
    terminalSearchIndexRef.current = -1;
    terminalSearchQueryRef.current = "";
    if (/^(?:clear|reset)$/i.test(command)) {
      setTerminalCommand("");
      setTerminalOutput("");
      setTimeout(focusTerminalIfHovered, 0);
      return;
    }
    if (/^history$/i.test(command)) {
      setTerminalCommand("");
      setTerminalOutput((value) => `${value}${value.endsWith("\n") ? "" : "\n"}${containerPath} # ${command}\n${nextHistory.map((item, index) => `${String(index + 1).padStart(4, " ")}  ${item}`).join("\n")}\n`);
      setTimeout(focusTerminalIfHovered, 0);
      return;
    }
    setTerminalBusy(true);
    setTerminalCommand("");
    try {
      const cdMatch = command.match(/^cd(?:\s+(.+))?$/);
      setTerminalOutput((value) => `${value}${value.endsWith("\n") ? "" : "\n"}${containerPath} # ${command}\n`);
      if (cdMatch) {
        const rawPath = (cdMatch[1] || "/").trim().replace(/^['"]|['"]$/g, "");
        const parts = (rawPath.startsWith("/") ? rawPath : `${containerPath}/${rawPath}`).split("/");
        const normalized = [];
        parts.forEach((part) => { if (!part || part === ".") return; if (part === "..") normalized.pop(); else normalized.push(part); });
        await loadContainerFiles(`/${normalized.join("/")}`, { terminal: true });
        return;
      }
      const result = await api(`/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/terminal`, {
        method: "POST", body: JSON.stringify({ command, cwd: containerPath }),
      });
      const cleanOutput = stripTerminalAnsi(result.output || "");
      setTerminalOutput((value) => `${value}${cleanOutput}${cleanOutput.endsWith("\n") || !cleanOutput ? "" : "\n"}${result.exit_code ? `[退出码 ${result.exit_code}]\n` : ""}`);
    } catch (e) {
      setTerminalOutput((value) => `${value}执行失败：${e.message}\n`);
    } finally {
      setTerminalBusy(false);
      setTimeout(focusTerminalIfHovered, 0);
    }
  };
  const clearTerminalScreen = () => {
    setTerminalOutput("");
    setTimeout(focusTerminalIfHovered, 0);
  };
  const findTerminalHistoryMatch = (query, beforeIndex = terminalHistory.length) => {
    const normalized = query.trim().toLowerCase();
    for (let index = Math.min(beforeIndex - 1, terminalHistory.length - 1); index >= 0; index -= 1) {
      if (!normalized || terminalHistory[index].toLowerCase().includes(normalized)) return { index, value: terminalHistory[index] };
    }
    return { index: -1, value: "" };
  };
  const updateTerminalReverseSearch = (query, beforeIndex = terminalHistory.length) => {
    const found = findTerminalHistoryMatch(query, beforeIndex);
    terminalSearchQueryRef.current = query;
    terminalSearchIndexRef.current = found.index;
    setTerminalSearchQuery(query);
    setTerminalSearchMatch(found.value);
  };
  const finishTerminalReverseSearch = (accept = true) => {
    setTerminalSearchActive(false);
    setTerminalSearchQuery("");
    setTerminalSearchMatch("");
    terminalSearchQueryRef.current = "";
    terminalSearchIndexRef.current = -1;
    setTerminalCommand(accept && terminalSearchMatch ? terminalSearchMatch : terminalSearchDraftRef.current);
    setTimeout(focusTerminalIfHovered, 0);
  };
  const handleTerminalKeyDown = (event) => {
    const clearShortcut = event.ctrlKey && !event.altKey && !event.metaKey
      && (event.key.toLowerCase() === "l" || event.key === "/");
    const reverseSearchShortcut = event.ctrlKey && !event.altKey && !event.metaKey
      && event.key.toLowerCase() === "r";
    if (clearShortcut) {
      event.preventDefault();
      event.stopPropagation();
      clearTerminalScreen();
    } else if (reverseSearchShortcut) {
      event.preventDefault();
      event.stopPropagation();
      if (!terminalHistory.length) return;
      if (!terminalSearchActive) {
        terminalSearchDraftRef.current = terminalCommand;
        setTerminalSearchActive(true);
        updateTerminalReverseSearch("", terminalHistory.length);
      } else {
        const before = terminalSearchIndexRef.current < 0 ? terminalHistory.length : terminalSearchIndexRef.current;
        const found = findTerminalHistoryMatch(terminalSearchQueryRef.current, before);
        if (found.index >= 0) {
          terminalSearchIndexRef.current = found.index;
          setTerminalSearchMatch(found.value);
        }
      }
    } else if (terminalSearchActive && event.key === "Escape") {
      event.preventDefault();
      finishTerminalReverseSearch(false);
    } else if (terminalSearchActive && event.key === "Enter") {
      event.preventDefault();
      finishTerminalReverseSearch(true);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      event.stopPropagation();
      if (!terminalHistory.length) return;
      if (terminalHistoryIndexRef.current < 0) {
        terminalHistoryDraftRef.current = terminalCommand;
        terminalHistoryIndexRef.current = terminalHistory.length - 1;
      } else if (terminalHistoryIndexRef.current > 0) {
        terminalHistoryIndexRef.current -= 1;
      }
      terminalSearchIndexRef.current = -1;
      setTerminalCommand(terminalHistory[terminalHistoryIndexRef.current]);
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      event.stopPropagation();
      if (terminalHistoryIndexRef.current < 0) return;
      if (terminalHistoryIndexRef.current < terminalHistory.length - 1) {
        terminalHistoryIndexRef.current += 1;
        setTerminalCommand(terminalHistory[terminalHistoryIndexRef.current]);
      } else {
        terminalHistoryIndexRef.current = -1;
        setTerminalCommand(terminalHistoryDraftRef.current);
      }
      terminalSearchIndexRef.current = -1;
    } else if (event.key === "Tab") {
      event.preventDefault();
      event.stopPropagation();
      completeTerminalCommand();
    } else if (event.key === "Enter") {
      event.preventDefault();
      runContainerCommand();
    }
  };
  const completeTerminalCommand = async () => {
    if (!logTarget || !terminalCommand) return;
    const match = terminalCommand.match(/(^|\s)([^\s]*)$/);
    if (!match) return;
    const rawToken = match[2].replace(/^['"]|['"]$/g, "");
    const slash = rawToken.lastIndexOf("/");
    const dirPart = slash >= 0 ? rawToken.slice(0, slash + 1) : "";
    const prefix = slash >= 0 ? rawToken.slice(slash + 1) : rawToken;
    const rawParent = rawToken.startsWith("/") ? (dirPart || "/") : `${containerPath}/${dirPart}`;
    const normalized = [];
    rawParent.split("/").forEach((part) => { if (!part || part === ".") return; if (part === "..") normalized.pop(); else normalized.push(part); });
    const parent = `/${normalized.join("/")}`;
    try {
      let entries = fileCacheRef.current.get(parent);
      if (!entries) {
        const result = await api(`/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/files?path=${encodeURIComponent(parent)}`);
        entries = result.entries || [];
        fileCacheRef.current.set(result.path || parent, entries);
      }
      const isCommandToken = !dirPart && terminalCommand.slice(0, (match.index || 0) + match[1].length).trim() === "";
      const commonCommands = [
        "cat", "cd", "chmod", "chown", "cp", "curl", "date", "df", "du", "echo", "env",
        "find", "grep", "head", "id", "less", "ls", "mkdir", "mv", "netstat", "ping",
        "printenv", "ps", "pwd", "redis-cli", "rm", "sed", "sh", "tail", "tar", "top",
        "touch", "uname", "vi", "wget", "which", "whoami",
      ];
      const fileMatches = entries.filter((entry) => entry.name.startsWith(prefix));
      const commandMatches = isCommandToken
        ? commonCommands.filter((name) => name.startsWith(prefix)).map((name) => ({ name, type: "command" }))
        : [];
      const matches = [...commandMatches, ...fileMatches]
        .filter((entry, index, all) => all.findIndex((candidate) => candidate.name === entry.name) === index);
      if (!matches.length) return;
      const common = longestCommonPrefix(matches.map((entry) => entry.name));
      const unique = matches.length === 1;
      const suffix = unique ? (matches[0].type === "directory" ? "/" : " ") : "";
      const replacement = `${dirPart}${common}${suffix}`;
      const tokenStart = (match.index || 0) + match[1].length;
      setTerminalCommand(`${terminalCommand.slice(0, tokenStart)}${replacement}`);
      if (!unique && common === prefix) setTerminalOutput((value) => `${value}${value.endsWith("\n") ? "" : "\n"}${matches.map((entry) => entry.name + (entry.type === "directory" ? "/" : "")).join("  ")}\n`);
    } catch (e) {
      setTerminalOutput((value) => `${value}${value.endsWith("\n") ? "" : "\n"}[补全失败] ${e.message}\n`);
    } finally {
      setTimeout(focusTerminalIfHovered, 0);
    }
  };
  useEffect(() => {
    if (containerTab === "terminal" && terminalOutputRef.current) terminalOutputRef.current.scrollTop = terminalOutputRef.current.scrollHeight;
  }, [terminalOutput, containerTab]);
  const downloadContainerPath = async (entry, archive = false) => {
    if (!logTarget || downloadProgress) return;
    const controller = new AbortController();
    downloadRequestRef.current = controller;
    const fileName = (archive || entry.type === "directory") ? `${entry.name}.tar.gz` : entry.name;
    setDownloadProgress({ name: fileName, loaded: 0, total: 0, percent: null });
    try {
      const currentToken = token();
      const response = await fetch(`/api/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/files/download?path=${encodeURIComponent(entry.path)}&archive=${archive || entry.type === "directory"}`, { headers: currentToken ? { Authorization: `Bearer ${currentToken}` } : {}, credentials: "same-origin", signal: controller.signal });
      if (!response.ok) throw new Error(`下载失败 (${response.status})`);
      const total = Number(response.headers.get("content-length")) || 0;
      let loaded = 0;
      let blob;
      if (response.body?.getReader) {
        const reader = response.body.getReader();
        const chunks = [];
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          loaded += value.byteLength;
          setDownloadProgress({ name: fileName, loaded, total, percent: total ? Math.min(99, Math.round((loaded / total) * 100)) : null });
        }
        blob = new Blob(chunks, { type: response.headers.get("content-type") || "application/octet-stream" });
      } else {
        blob = await response.blob();
        loaded = blob.size;
      }
      setDownloadProgress({ name: fileName, loaded, total: total || loaded, percent: 100 });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = fileName; a.click(); URL.revokeObjectURL(url);
    } catch (e) { if (e.name !== "AbortError") notify?.(e.message, "error"); }
    finally { downloadRequestRef.current = null; setTimeout(() => setDownloadProgress(null), 600); }
  };
  const uploadContainerFiles = async (fileList) => {
    const selected = Array.from(fileList || []);
    if (!logTarget || !selected.length || filesUploading) return;
    const existing = selected.filter((file) => containerFiles.some((entry) => entry.name === file.name));
    const overwrite = existing.length > 0;
    if (overwrite && !window.confirm(`${existing.map((file) => file.name).join("、")} 已存在，是否覆盖？`)) return;
    setFilesUploading(true);
    setUploadProgress({ percent: 0, name: selected.length === 1 ? selected[0].name : `${selected.length} 个文件` });
    try {
      const body = new FormData();
      body.append("path", containerPath);
      body.append("overwrite", String(overwrite));
      selected.forEach((file) => body.append("files", file));
      const result = await new Promise((resolve, reject) => {
        const request = new XMLHttpRequest();
        uploadRequestRef.current = request;
        request.open("POST", `/api/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/files/upload`);
        const currentToken = token();
        if (currentToken) request.setRequestHeader("Authorization", `Bearer ${currentToken}`);
        request.upload.onprogress = (event) => {
          if (event.lengthComputable) setUploadProgress((value) => ({ ...value, percent: Math.min(99, Math.round((event.loaded / event.total) * 100)) }));
        };
        request.onerror = () => reject(new Error("上传连接中断"));
        request.onabort = () => reject(Object.assign(new Error("上传已取消"), { name: "AbortError" }));
        request.onload = () => {
          let payload = {};
          try { payload = JSON.parse(request.responseText || "{}"); } catch { payload = {}; }
          if (request.status < 200 || request.status >= 300) reject(new Error(payload.detail || `上传失败 (${request.status})`));
          else resolve(payload);
        };
        request.send(body);
      });
      setUploadProgress((value) => ({ ...value, percent: 100 }));
      notify?.(result.message || "上传完成", "success");
      fileCacheRef.current.delete(containerPath);
      await loadContainerFiles(containerPath);
    } catch (e) { if (e.name !== "AbortError") notify?.(e.message, "error"); }
    finally { uploadRequestRef.current = null; setFilesUploading(false); setTimeout(() => setUploadProgress(null), 500); if (fileUploadRef.current) fileUploadRef.current.value = ""; }
  };
  const deleteContainerPath = async () => {
    if (!logTarget || !deleteFileConfirm || fileDeleting) return;
    setFileDeleting(true);
    try {
      const entry = deleteFileConfirm;
      const result = await api(`/deployments/${logTarget.deploymentId}/containers/${encodeURIComponent(logTarget.container.name)}/files?path=${encodeURIComponent(entry.path)}`, { method: "DELETE" });
      notify?.(result.message || "删除完成", "success");
      fileCacheRef.current.delete(containerPath);
      setDeleteFileConfirm(null);
      await loadContainerFiles(containerPath);
    } catch (e) { notify?.(e.message, "error"); }
    finally { setFileDeleting(false); }
  };
  useEffect(() => {
    if (!fileMenu) return undefined;
    const close = () => setFileMenu(null);
    const keydown = (event) => { if (event.key === "Escape") close(); };
    window.addEventListener("click", close);
    window.addEventListener("keydown", keydown);
    return () => { window.removeEventListener("click", close); window.removeEventListener("keydown", keydown); };
  }, [fileMenu]);
  useEffect(() => {
    if (!logTarget || !autoLogs) return undefined;
    const timer = setInterval(() => loadContainerLogs(logTarget, true), 5000);
    return () => clearInterval(timer);
  }, [logTarget, autoLogs, logSince]);
  const logMatchCount = logQuery ? String(containerLogs || "").split("\n").filter((line) => line.toLowerCase().includes(logQuery.toLowerCase())).length : 0;
  useEffect(() => {
    if (followLogs && runtimeLogRef.current) runtimeLogRef.current.scrollTop = runtimeLogRef.current.scrollHeight;
  }, [containerLogs, logQuery, followLogs, containerTab]);
  const restart = async (deploymentId, containerName = "") => {
    const key = containerName || deploymentId;
    setRestarting(key);
    setRestartConfirm(null);
    try {
      const result = await api(`/deployments/${deploymentId}/restart`, { method: "POST", body: JSON.stringify({ container_name: containerName || null }) });
      notify?.(result.message, "success");
      onRefresh?.(true);
    } catch (e) {
      notify?.(e.message, "error");
    } finally {
      setRestarting("");
    }
  };
  const startStopped = async (deploymentId) => {
    setRestarting(deploymentId);
    try {
      await api(`/deployments/${deploymentId}/start`, { method: "POST" });
      notify?.("服务已重新启用", "success");
      onRefresh?.(true);
    } catch (e) {
      notify?.(e.message, "error");
      onRefresh?.(true);
    } finally {
      setRestarting("");
    }
  };
  if (!runtime)
    return (
      <div className="center">
        <LoaderCircle className="spin" />
      </div>
    );
  if (runtime.error)
    return (
      <div className="empty">
        <Boxes />
        <h3>运行状态读取失败</h3>
        <button className="ghost" onClick={() => onRefresh?.()}>
          <RefreshCw />
          重试
        </button>
      </div>
    );
  if (!runtime.environments?.length)
    return <Empty icon={Boxes} text="这个项目还没有运行环境" />;
  const allRuntimeContainers = runtime.environments.flatMap((environment) => environment.containers || []);
  const allDataContainers = allRuntimeContainers.filter((container) =>
    dataContainerPattern.test(`${container.service || ""} ${container.name || ""} ${container.image || ""}`),
  );
  const allApplicationContainers = allRuntimeContainers.filter((container) => !allDataContainers.includes(container));
  const visibleEnvironments = runtime.environments
    .map((env) => ({
      ...env,
      containers: (env.containers || []).filter((container) => {
        const isData = dataContainerPattern.test(`${container.service || ""} ${container.name || ""} ${container.image || ""}`);
        return scope === "data" ? isData : !isData;
      }),
    }))
    .filter((env) => scope !== "data" || env.containers.length);
  if (!visibleEnvironments.length)
    return <Empty icon={Boxes} text={scope === "data" ? "当前版本没有数据库或中间件容器" : "当前版本没有应用容器"} />;
  return (
    <div className={`project-runtime ${scope === "data" ? "data-runtime" : "application-runtime"}`}>
      <div className="runtime-toolbar">
        <div>
          <b>{scope === "data" ? "数据容器" : "应用容器"}</b>
          <span>{scope === "data" ? "数据库、中间件及其他非应用容器集中管理" : "前端、后端及业务进程"}</span>
        </div>
        <div className="runtime-toolbar-actions">
          {scope !== "data" && <button className="ghost" disabled={gatewayLoading} onClick={onGateway}>
            {gatewayLoading ? <LoaderCircle className="spin" /> : <Code2 />}
            平台网关
          </button>}
          <button className="ghost" disabled={refreshing} onClick={onRefresh}>
            <RefreshCw className={refreshing ? "spin" : ""} />
            {refreshing ? "刷新中" : "刷新状态"}
          </button>
        </div>
      </div>
      {scope !== "data" && (
        <div className="runtime-composition">
          <span><Boxes /><b>共 {allRuntimeContainers.length} 个容器</b></span>
          <span>应用 {allApplicationContainers.length}</span>
          <span>数据资源 {allDataContainers.length}</span>
        </div>
      )}
      {runtime.refresh_error && (
        <div className="alert warning runtime-refresh-error">
          实时状态读取失败，当前展示基础信息。
          <button className="ghost" onClick={onRefresh}><RefreshCw />重新读取</button>
        </div>
      )}
      {visibleEnvironments.map((env) => (
        <div className="panel runtime-environment" key={env.deployment_id}>
          <div className="runtime-environment-head">
            <div>
              <Server />
              <span>
                <b>{env.node?.name || "未知服务器"}</b>
                <small>
                  {env.node?.address || "—"} ·{" "}
                  {env.release ? `版本 ${shortRelease(env.release)}` : "正在准备版本"}
                </small>
              </span>
            </div>
            <div>
              {restarting === env.deployment_id ? (
                <span className="badge info"><LoaderCircle className="spin" />启动中</span>
              ) : <Badge status={env.status} />}
              {scope !== "data" && env.containers?.length > 0 && <button
                className="ghost"
                disabled={!!restarting}
                onClick={() => setRestartConfirm({ deploymentId: env.deployment_id, containerName: "", label: `${env.node?.name || "当前服务器"}的全部应用服务`, risky: true })}
              >
                {restarting === env.deployment_id ? <LoaderCircle className="spin" /> : <RefreshCw />}
                {restarting === env.deployment_id ? "重启中" : "重启应用"}
              </button>}
              <button
                className="ghost"
                onClick={() => onOpen(env.deployment_id)}
              >
                查看部署详情
                <ChevronRight />
              </button>
            </div>
          </div>
          <div className="runtime-summary">
            <span>
              内网实例端口
              <b>{["success", "running"].includes(env.status) ? (env.host_port || "识别中") : "启动时自动分配"}</b>
            </span>
            <span>
              访问地址
              <b>{["success", "running"].includes(env.status) ? (env.access_url || "部署完成后生成") : "应用已停止"}</b>
            </span>
            <span>
              运行服务<b>{env.containers?.length || 0} 个</b>
            </span>
            <span>
              CPU 使用<b>{env.resources?.cpu || "0%"}</b>
            </span>
            <span>
              内存使用<b>{env.resources?.memory_usage || "0 B"}</b>
            </span>
          </div>
          {env.containers?.length ? (
            <div className="service-grid project-service-grid">
              {env.containers.map((c) => (
                <div className="service-card runtime-clickable-card" key={c.name} role="button" tabIndex={0} onClick={() => openContainer(env.deployment_id, c)} onKeyDown={(event) => { if (event.key === "Enter") openContainer(env.deployment_id, c); }}>
                  <div className="service-title">
                    <Boxes />
                    <div>
                      <b>{c.name}</b>
                      <small>{c.image || "容器"}</small>
                    </div>
                    <div className="service-title-tools">
                      {scope !== "data" && <ServiceScaleControl
                        projectId={projectId}
                        container={c}
                        containers={env.containers}
                        servicePools={env.service_pools || env.services || []}
                        enabled={canEdit && env.status === "success"}
                        notify={notify}
                        onDone={() => onRefresh?.(true)}
                      />}
                      <i
                        className={
                          String(c.state).toLowerCase().includes("running") ||
                          String(c.status).toLowerCase().includes("up")
                            ? "up"
                            : "down"
                        }
                      />
                    </div>
                  </div>
                  <div className="service-data">
                    <span>镜像</span>
                    <b>{c.image || "—"}</b>
                    <span>状态</span>
                    <b>{c.status || c.state}</b>
                    <span>端口</span>
                    <b>
                      {typeof c.ports === "string"
                        ? c.ports || "内部服务"
                        : JSON.stringify(c.ports)}
                    </b>
                    <span>CPU</span>
                    <b>{c.resources?.cpu || "0%"}</b>
                    <span>内存</span>
                    <b>
                      {c.resources
                        ? `${c.resources.memory_usage} / ${c.resources.memory_limit}`
                        : "0 B"}
                    </b>
                  </div>
                  <div className="depends">
                    <span>依赖</span>
                    {(env.dependencies?.[c.service] || []).length ? (
                      env.dependencies[c.service].map((x) => (
                        <em key={x}>{x}</em>
                      ))
                    ) : (
                      <small>无明确依赖</small>
                    )}
                  </div>
                  <div className="service-card-actions">
                    <button className="ghost" onClick={(event) => { event.stopPropagation(); openContainer(env.deployment_id, c); }}>
                      <Terminal />
                      查看日志
                    </button>
                    <button className="ghost" disabled={!!restarting} onClick={(event) => { event.stopPropagation(); setRestartConfirm({ deploymentId: env.deployment_id, containerName: c.name, label: `容器“${c.name}”`, risky: /mysql|redis|postgres|mongo/i.test(`${c.service} ${c.name} ${c.image}`) }); }}>
                      {restarting === c.name ? <LoaderCircle className="spin" /> : <RefreshCw />}
                      重启此容器
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="runtime-empty">
              {["queued", "running"].includes(env.status) ? (
                <>
                  <LoaderCircle className="spin" />
                  部署进行中，服务启动后显示
                </>
              ) : (
                <>当前发布没有运行中的容器</>
              )}
            </div>
          )}
        </div>
      ))}
      {logTarget && (
        <Modal className="container-workspace-modal" closeOnMask={false} title={`${logTarget.container.name} · 容器详情`} onClose={() => { terminalSocketRef.current?.close(); terminalSocketRef.current = null; setLogTarget(null); setAutoLogs(false); }} wide>
          <div className="container-log-summary">
            <span>容器<b>{logTarget.container.name}</b></span>
            <span>镜像<b>{logTarget.container.image || "—"}</b></span>
            <span>状态<b>{logTarget.container.status || logTarget.container.state}</b></span>
            <span>CPU<b>{logTarget.container.resources?.cpu || "0%"}</b></span>
            <span>内存<b>{logTarget.container.resources?.memory_usage || "0 B"}</b></span>
          </div>
          <div className="container-console-tabs">
            <button className={containerTab === "logs" ? "active" : ""} onClick={() => changeContainerTab("logs")}><Terminal />运行日志</button>
            {canEdit && <button className={containerTab === "terminal" ? "active" : ""} onClick={() => changeContainerTab("terminal")}><Code2 />进入终端</button>}
          </div>
          {containerTab === "logs" && <>
            <div className="container-log-toolbar">
              <div className="container-log-options">
                <button className={`ghost log-refresh-toggle ${autoLogs ? "active" : ""}`} onClick={() => setAutoLogs((value) => !value)}>{autoLogs ? <Square /> : <Play />}{autoLogs ? "暂停刷新" : "自动刷新"}</button>
                <button
                  className={`ghost log-follow-toggle ${followLogs ? "active" : ""}`}
                  onClick={() => {
                    const next = !followLogs;
                    setFollowLogs(next);
                    if (next) requestAnimationFrame(() => {
                      if (runtimeLogRef.current) runtimeLogRef.current.scrollTop = runtimeLogRef.current.scrollHeight;
                    });
                  }}
                >{followLogs ? "保持最新" : "跟随已暂停"}</button>
              </div>
              <label className="container-log-search"><Search /><input value={logQuery} onChange={(event) => setLogQuery(event.target.value)} placeholder="搜索当前日志" />{logQuery && <span>{logMatchCount} 条</span>}</label>
              <div>
                <button className="ghost" onClick={() => { setContainerLogs(""); setLogSince(new Date().toISOString()); setLogScreenCleared(true); setAutoLogs(true); setLogQuery(""); }} title="清空旧日志显示并继续等待新日志"><X />清空屏幕</button>
                <button className="ghost" disabled={logsLoading} onClick={() => loadContainerLogs(logTarget)}>{logsLoading ? <LoaderCircle className="spin" /> : <RefreshCw />}立即刷新</button>
                <button className="ghost" onClick={() => { const blob = new Blob([containerLogs], { type: "text/plain;charset=utf-8" }); const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = `${logTarget.container.name}.log`; a.click(); URL.revokeObjectURL(url); }}><Download />下载日志</button>
                <button className="ghost" disabled={!!restarting} onClick={() => setRestartConfirm({ deploymentId: logTarget.deploymentId, containerName: logTarget.container.name, label: `容器“${logTarget.container.name}”`, risky: /mysql|redis|postgres|mongo/i.test(`${logTarget.container.service} ${logTarget.container.name} ${logTarget.container.image}`) })}><RefreshCw />重启此容器</button>
              </div>
            </div>
            <pre
              ref={runtimeLogRef}
              onScroll={(event) => {
                const element = event.currentTarget;
                setFollowLogs(element.scrollHeight - element.scrollTop - element.clientHeight < 36);
              }}
              className={`logs runtime-container-log ${logScreenCleared ? "is-cleared" : ""}`}
            >{logScreenCleared ? "屏幕已清空，正在等待新日志…" : logsLoading && !containerLogs ? "正在读取容器日志..." : <HighlightedLogs text={containerLogs} query={logQuery} />}</pre>
          </>}
          {containerTab === "terminal" && <div className="container-workbench">
            <div className="container-terminal-panel" onMouseEnter={() => { terminalHoveredRef.current = true; terminalInputRef.current?.focus(); }} onMouseLeave={() => { terminalHoveredRef.current = false; terminalInputRef.current?.blur(); }} onClick={() => { terminalHoveredRef.current = true; terminalInputRef.current?.focus(); }}>
              <div className="terminal-cwd"><span><i className={terminalConnected ? "terminal-online" : "terminal-offline"} />{terminalConnected ? "已连接" : "连接中…"}</span><code>{containerPath}</code></div>
              <div className="terminal-output-shell">
                <pre ref={terminalOutputRef} className="logs container-terminal-output">{terminalOutput}{terminalSearchActive ? <span className="terminal-reverse-search"><b>(reverse-i-search)`{terminalSearchQuery}`: </b>{terminalSearchMatch || "没有匹配命令"}<i /></span> : <span className="terminal-live-prompt"><b>{containerPath} # </b>{terminalCommand}<i /></span>}</pre>
                <input className="terminal-key-capture" aria-label="容器终端命令" title="↑↓ 历史命令；Ctrl+R 搜索历史；Tab 补全；Ctrl+L 或 Ctrl+/ 清屏" ref={terminalInputRef} value={terminalSearchActive ? terminalSearchQuery : terminalCommand} disabled={terminalBusy} autoFocus onChange={(event) => { if (terminalSearchActive) updateTerminalReverseSearch(event.target.value, terminalHistory.length); else { setTerminalCommand(event.target.value); terminalHistoryIndexRef.current = -1; terminalSearchIndexRef.current = -1; terminalSearchQueryRef.current = ""; } }} onKeyDown={handleTerminalKeyDown} />
                {terminalBusy && <LoaderCircle className="spin terminal-inline-busy" />}
              </div>
            </div>
            <aside className="terminal-file-pane">
              <div className="container-pathbar">
                <button className="ghost" disabled={containerPath === "/"} onClick={() => loadContainerFiles(containerPath.split("/").slice(0, -1).join("/") || "/")}><ChevronRight className="back-chevron" /></button>
                <input className="terminal-path-input" value={containerPathDraft} spellCheck="false" aria-label="容器目录" title="输入目录后按 Enter 跳转" onChange={(event) => setContainerPathDraft(event.target.value)} onKeyDown={async (event) => { if (event.key === "Enter") { event.preventDefault(); const ok = await loadContainerFiles(containerPathDraft.trim() || "/"); if (!ok) setContainerPathDraft(containerPath); } }} />
                <input ref={fileUploadRef} className="terminal-file-upload" type="file" multiple onChange={(event) => uploadContainerFiles(event.target.files)} />
                <button className="ghost" disabled={filesUploading} title="上传到当前目录" onClick={() => fileUploadRef.current?.click()}>{filesUploading ? <LoaderCircle className="spin" /> : <Upload />}</button>
                <button className="ghost" onClick={() => loadContainerFiles(containerPath)}>{filesLoading ? <LoaderCircle className="spin" /> : <RefreshCw />}</button>
              </div>
              {uploadProgress && <div className="container-upload-progress"><span><b>{uploadProgress.name}</b><span><em>{uploadProgress.percent}%</em>{filesUploading && <button type="button" title="取消上传" onClick={() => uploadRequestRef.current?.abort()}><X />取消</button>}</span></span><i><u style={{ width: `${uploadProgress.percent}%` }} /></i></div>}
              {downloadProgress && <div className="container-upload-progress"><span><b>下载：{downloadProgress.name}</b><span><em>{downloadProgress.percent == null ? containerFileSize(downloadProgress.loaded, "file") : `${downloadProgress.percent}%`}</em>{downloadProgress.percent !== 100 && <button type="button" title="取消下载" onClick={() => downloadRequestRef.current?.abort()}><X />取消</button>}</span></span><i><u className={downloadProgress.percent == null ? "indeterminate" : ""} style={downloadProgress.percent == null ? undefined : { width: `${downloadProgress.percent}%` }} /></i></div>}
              <div className="container-file-list terminal-file-list" onDragOver={(event) => { event.preventDefault(); event.dataTransfer.dropEffect = "copy"; }} onDrop={(event) => { event.preventDefault(); uploadContainerFiles(event.dataTransfer.files); }}>
                <div className="terminal-file-header"><span>名称</span><span>大小</span><span>上次修改</span><span>所有者</span></div>
                {containerFiles.map((entry) => <div key={entry.path} className="container-file-row terminal-file-row" title="右键查看更多操作" onContextMenu={(event) => { event.preventDefault(); event.stopPropagation(); setFileMenu({ entry, x: Math.min(event.clientX, window.innerWidth - 170), y: Math.min(event.clientY, window.innerHeight - 110) }); }}>
                  <button className="container-file-name" title={entry.type === "directory" ? `进入 ${entry.name}` : `${entry.name} 是文件，不能作为目录进入`} onClick={() => entry.type === "directory" ? loadContainerFiles(entry.path) : notify?.("这是文件，不能作为目录进入；可右键下载", "error")}>
                    {entry.type === "directory" ? <FolderGit2 /> : <FileArchive />}
                    <span>{entry.name}</span>
                  </button>
                  <span>{containerFileSize(entry.size, entry.type)}</span>
                  <span>{containerFileTime(entry.modified)}</span>
                  <span>{entry.owner || "-"}</span>
                </div>)}
                {filesLoading && !containerFiles.length && <div className="center"><LoaderCircle className="spin" /></div>}
                {!filesLoading && !containerFiles.length && <Empty icon={FolderGit2} text="这个目录为空" />}
              </div>
            </aside>
          </div>}
          {fileMenu && createPortal(<div className="terminal-file-menu" style={{ left: fileMenu.x, top: fileMenu.y }} onClick={(event) => event.stopPropagation()}>
            {fileMenu.entry.type === "file" && <button onClick={() => { downloadContainerPath(fileMenu.entry, false); setFileMenu(null); }}><Download />直接下载</button>}
            <button onClick={() => { downloadContainerPath(fileMenu.entry, true); setFileMenu(null); }}><FileArchive />打包下载</button>
            <button className="danger" onClick={() => { setDeleteFileConfirm(fileMenu.entry); setFileMenu(null); }}><Trash2 />删除</button>
          </div>, document.body)}
        </Modal>
      )}
      {restartConfirm && (
        <ConfirmDialog
          title="确认重启服务"
          text={`确定重启${restartConfirm.label}？`}
          description={`${restartConfirm.risky ? "重启期间相关服务会短暂不可用。" : "服务会短暂中断。"} 本操作不会应用尚未生效的新配置，也不会重新构建镜像。`}
          confirmText="确认重启"
          busy={!!restarting}
          onClose={() => !restarting && setRestartConfirm(null)}
          onConfirm={() => restart(restartConfirm.deploymentId, restartConfirm.containerName)}
        />
      )}
      {deleteFileConfirm && (
        <ConfirmDialog
          title={`删除${deleteFileConfirm.type === "directory" ? "文件夹" : "文件"}`}
          text={`确定永久删除“${deleteFileConfirm.name}”？`}
          description={deleteFileConfirm.type === "directory" ? "该文件夹及其全部内容都会被删除，此操作无法撤销。" : "该文件会从正在运行的容器中永久删除，此操作无法撤销。"}
          confirmText="确认删除"
          danger
          busy={fileDeleting}
          onClose={() => !fileDeleting && setDeleteFileConfirm(null)}
          onConfirm={deleteContainerPath}
        />
      )}
    </div>
  );
}


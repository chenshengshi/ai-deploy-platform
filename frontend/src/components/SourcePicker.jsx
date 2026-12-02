import { FileArchive, FolderGit2, Upload } from "lucide-react";
import React, { useState } from "react";

export async function readDroppedSourceFiles(dataTransfer) {
  const entries = [...(dataTransfer?.items || [])].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  const fallback = [...(dataTransfer?.files || [])].map((file) => ({ file, path: file.webkitRelativePath || file.name }));
  if (!entries.length) return fallback;
  const readDirectory = (entry) => new Promise((resolve, reject) => {
    const reader = entry.createReader(), all = [];
    const next = () => reader.readEntries((batch) => {
      if (!batch.length) resolve(all);
      else { all.push(...batch); next(); }
    }, reject);
    next();
  });
  const visit = async (entry, prefix = "") => {
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isFile) return new Promise((resolve, reject) => entry.file((file) => resolve([{ file, path }]), reject));
    return (await Promise.all((await readDirectory(entry)).map((child) => visit(child, path)))).flat();
  };
  return (await Promise.all(entries.map((entry) => visit(entry)))).flat();
}

export default function SourcePicker({ files, onChange, compact = false, disabled = false, selectedLabel, idleLabel, description, className = "" }) {
  const [dragging, setDragging] = useState(false);
  const selectFiles = (event) => onChange([...event.target.files].map((file) => ({ file, path: file.name })));
  const selectFolder = (event) => onChange([...event.target.files].map((file) => ({ file, path: file.webkitRelativePath || file.name })));
  const drop = async (event) => {
    event.preventDefault();
    setDragging(false);
    const dropped = await readDroppedSourceFiles(event.dataTransfer);
    if (dropped.length) onChange(dropped);
  };
  return (
    <div className={`source-picker upload-zone${compact ? " is-compact" : ""}${dragging ? " is-dragging" : ""} ${className}`.trim()}
      onDragEnter={(event) => { event.preventDefault(); if (!disabled) setDragging(true); }}
      onDragOver={(event) => event.preventDefault()}
      onDragLeave={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) setDragging(false); }}
      onDrop={disabled ? undefined : drop}>
      <div className="upload-zone-icon"><Upload /></div>
      <b>{files.length ? (selectedLabel || `已选择 ${files.length.toLocaleString()} 个文件`) : (dragging ? "松开即可加入源码" : idleLabel)}</b>
      <p>{description}</p>
      <div className="upload-zone-actions">
        <label className="ghost"><FolderGit2 />选择文件夹
          <input type="file" webkitdirectory="" directory="" multiple hidden disabled={disabled} onChange={selectFolder} />
        </label>
        <label className="ghost"><FileArchive />选择文件 / ZIP
          <input type="file" multiple hidden disabled={disabled} onChange={selectFiles} />
        </label>
      </div>
    </div>
  );
}

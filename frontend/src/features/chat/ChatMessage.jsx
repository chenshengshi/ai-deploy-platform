import React, { memo } from "react";
import { Copy, Pencil } from "lucide-react";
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

export const MemoChatMessageContent = memo(ChatMessageContent);

export function UserChatMessage({ message, canEdit, editing, editText, onEditText, onEdit, onCancelEdit, onCopy, onPreviewImage }) {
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


import React from "react";
import { ArrowUp, Square, X } from "lucide-react";

/** Input, Ctrl+V screenshot capture and queue/stop affordance for AI chat. */
export default function ChatComposer({
  images, setImages, text, setText, textareaRef,
  addChatImages, send, currentSessionBusy, busy, stopAnswer,
}) {
  const hasDraft = Boolean(text.trim() || images.length);
  return (
    <div className="composer">
      {images.length > 0 && <div className="chat-image-drafts">{images.map((image, index) => <span key={index}><img src={image} alt={`待发送截图 ${index + 1}`} /><button type="button" onClick={() => setImages((items) => items.filter((_, itemIndex) => itemIndex !== index))}><X /></button></span>)}</div>}
      <textarea
        ref={textareaRef}
        placeholder="例如：把这个项目部署到测试服务器"
        value={text}
        onChange={(event) => setText(event.target.value)}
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
        onKeyDown={(event) => {
          if (event.key === "Enter" && !event.shiftKey) {
            event.preventDefault();
            send();
          }
        }}
      />
      <button
        className={`primary ${currentSessionBusy && !hasDraft ? "is-stop" : ""}`}
        disabled={busy && !currentSessionBusy ? true : (!hasDraft && !currentSessionBusy)}
        title={hasDraft ? (currentSessionBusy ? "加入发送队列" : "发送") : currentSessionBusy ? "停止回答" : busy ? "其他会话正在回答" : "发送"}
        onClick={hasDraft ? () => send() : currentSessionBusy ? stopAnswer : () => send()}
      >
        {currentSessionBusy && !hasDraft ? <Square /> : <ArrowUp />}
      </button>
      <small>AI 只能调用受控发布动作，不会执行任意服务器命令</small>
    </div>
  );
}

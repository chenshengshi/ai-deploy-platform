import React from "react";
import { Activity, LoaderCircle } from "lucide-react";
import Modal from "./Modal";

export default function ConfirmDialog({
  title,
  text,
  description = "操作后将立即生效，请确认后继续。",
  confirmText = "确认",
  danger = false,
  busy = false,
  onConfirm,
  onClose,
}) {
  return (
    <Modal title={title} onClose={onClose}>
      <div className="confirm-body">
        <div className={danger ? "confirm-icon danger" : "confirm-icon"}>
          <Activity />
        </div>
        <div>
          <h4>{text}</h4>
          <p>{description}</p>
        </div>
      </div>
      <div className="modal-actions">
        <button className="ghost" disabled={busy} onClick={onClose}>
          取消
        </button>
        <button
          className={danger ? "danger-button" : "primary"}
          disabled={busy}
          onClick={onConfirm}
        >
          {busy && <LoaderCircle className="spin" />}
          {confirmText}
        </button>
      </div>
    </Modal>
  );
}


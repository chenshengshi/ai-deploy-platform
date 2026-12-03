import React from "react";
import { RefreshCw } from "lucide-react";

/** Keep project-card actions consistent across every card state. */
export default function ProjectCardActions({
  secondaryAction,
  onSecondary,
  canUpdate,
  updateLoading,
  onUpdate,
  primary,
  primaryDisabled,
  onPrimary,
}) {
  return (
    <div className="project-card-actions">
      {secondaryAction && (
        <button className="ghost compact danger-text" onClick={onSecondary}>
          {secondaryAction}
        </button>
      )}
      {canUpdate && (
        <button className="ghost compact update-version-button" onClick={onUpdate}>
          <RefreshCw className={updateLoading ? "spin" : ""} />
          {updateLoading ? "进度" : "更新"}
        </button>
      )}
      <button className={primary.kind === "online" ? "primary compact" : "ghost compact"} disabled={primaryDisabled} onClick={onPrimary}>
        {primary.label}
      </button>
    </div>
  );
}

export const dataContainerPattern = /mysql|mariadb|postgres|redis|mongo|oracle|sqlserver|elasticsearch|opensearch|minio|rabbitmq|kafka|zookeeper|activemq|nacos|consul|etcd/i;

export function containerFileSize(bytes, type) {
  if (type === "directory") return "—";
  const value = Number(bytes || 0);
  if (value < 1024) return `${value} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(value < 10240 ? 1 : 0)} KB`;
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(value < 10 * 1024 ** 2 ? 1 : 0)} MB`;
  return `${(value / 1024 ** 3).toFixed(1)} GB`;
}

export function containerFileTime(seconds) {
  if (!seconds) return "时间未知";
  return new Date(Number(seconds) * 1000).toLocaleString("zh-CN", {
    timeZone: "Asia/Shanghai", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
  });
}

export function shortRelease(value) {
  const raw = String(value || "");
  return raw.length > 18 ? raw.slice(0, 18) : raw;
}

export const defaultDoHURL = "https://1.1.1.1/dns-query";

export function isInstallDNSFailure(message = "") {
  const text = String(message || "");
  if (!text) return false;
  return (
    text.includes("APT 无法解析下载服务器域名") ||
    text.includes("加密 DNS") ||
    text.includes("节点 DNS") ||
    text.includes("DNS 解析") ||
    /No address associated with hostname|Something wicked happened resolving|Could not resolve host|Temporary failure resolving|Guest DNS could not resolve/i.test(text)
  );
}

export function cleanFallbackLines(lines) {
  if (!Array.isArray(lines)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of lines) {
    const item = String(raw || "").trim();
    if (item && !seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

export function dnsFallbackPlaceholder(draft) {
  return draft.dns_url === defaultDoHURL && !usesCustomDoH(draft)
    ? "https://cloudflare-dns.com/dns-query"
    : "https://…/dns-query";
}

export function usesCustomDoH(settings) {
  const url = settings?.dns_url?.trim();
  return Boolean(settings?.dns_use_custom_doh || (url && url !== defaultDoHURL) ||
    cleanFallbackLines(settings?.dns_fallback_urls).length || settings?.dns_public_fallback);
}

export function dnsModeFields(custom) {
  return custom ? { dns_use_custom_doh: true } : {
    dns_use_custom_doh: false,
    dns_url: defaultDoHURL,
    dns_fallback_urls: [],
    dns_public_fallback: false,
  };
}

export function dnsUsesNode(saved, draft) {
  return !usesCustomDoH(draft) && ["node", "upstream"].includes(saved?.dns_effective_mode);
}

export function showsGlobalDoH(saved, draft) {
  return usesCustomDoH(draft) || (!usesCustomDoH(saved) && !dnsUsesNode(saved, draft));
}

export function dnsModeSummary(saved, draft, tr) {
  if (dnsUsesNode(saved, draft)) {
    if (saved.dns_effective_mode === "upstream") return tr("本机代理解析");
    return saved.dns_node_host || tr("节点 DNS");
  }
  return showsGlobalDoH(saved, draft) ? dnsHostSummary(draft?.dns_url) : tr("自动");
}

export function dnsHostSummary(raw = "") {
  const text = String(raw || "").trim();
  if (!text) return "";
  try {
    return new URL(text).host;
  } catch {
    return text.replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
  }
}

export function dnsEndpointStatusText(endpoint, tr, showAddress = true) {
  if (!endpoint) return "";
  if (endpoint.status === "ok") {
    const address = showAddress && Array.isArray(endpoint.addresses) ? endpoint.addresses[0] : "";
    return address ? tr("可用 · {0}", address) : tr("已通过");
  }
  if (endpoint.status === "connection") {
    if (endpoint.detail === "tls") return tr("TLS 握手失败");
    if (endpoint.detail === "timeout") return tr("连接超时");
    return tr("连接失败");
  }
  if (endpoint.status === "response") {
    return tr("返回错误 · {0}", endpoint.detail || "ERROR");
  }
  if (endpoint.status === "no_address") {
    return tr("未返回可用地址");
  }
  return tr("连接失败");
}

export function dnsDraftEqual(a, b) {
  if (!a || !b) return true;
  if (Boolean(a.dns_use_custom_doh) !== Boolean(b.dns_use_custom_doh)) return false;
  if ((a.dns_url || "").trim() !== (b.dns_url || "").trim()) return false;
  if (Boolean(a.dns_public_fallback) !== Boolean(b.dns_public_fallback)) return false;
  const fa = cleanFallbackLines(a.dns_fallback_urls);
  const fb = cleanFallbackLines(b.dns_fallback_urls);
  return fa.length === fb.length && fa.every((value, i) => value === fb[i]);
}

export function buildSettingsPayload(saved, draft) {
  const payload = {
    ...saved,
    dns_use_custom_doh: Boolean(draft.dns_use_custom_doh),
    dns_url: (draft.dns_url || "").trim(),
    dns_fallback_urls: cleanFallbackLines(draft.dns_fallback_urls),
    dns_public_fallback: Boolean(draft.dns_public_fallback),
  };
  delete payload.dns_effective_mode;
  delete payload.dns_node_host;
  return payload;
}

// Centralized mapping from audit issue codes to authoritative IETF RFC sections.

export const RFC_BY_ISSUE_CODE = {
  // SPF (RFC 7208)
  MISSING_SPF: { label: "RFC 7208 §4.5", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.5" },
  MULTIPLE_SPF_RECORDS: { label: "RFC 7208 §4.5", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.5" },
  LOOKUP_LIMIT_EXCEEDED: { label: "RFC 7208 §4.6.4", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4" },
  LOOKUP_CLIFF: { label: "RFC 7208 §4.6.4", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4" },
  VOID_LOOKUP: { label: "RFC 7208 §4.6.4", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4" },
  VOID_LOOKUP_LIMIT_EXCEEDED: { label: "RFC 7208 §4.6.4", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4" },
  INCLUDE_NO_SPF: { label: "RFC 7208 §4.6.4", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4" },
  CIRCULAR_INCLUDE: { label: "RFC 7208 §4.6.4", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4" },
  DEAD_AFTER_ALL: { label: "RFC 7208 §5.1", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-5.1" },
  PLUS_ALL: { label: "RFC 7208 §5.1", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-5.1" },
  NEUTRAL_ALL: { label: "RFC 7208 §5.1", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-5.1" },
  MISSING_MX_PROVIDER_IN_SPF: { label: "RFC 7208 §5.2", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-5.2" },
  PTR_DEPRECATED: { label: "RFC 7208 §5.5", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-5.5" },
  REDIRECT_IGNORED_WITH_ALL: { label: "RFC 7208 §6.1", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-6.1" },
  UNKNOWN_MECHANISM: { label: "RFC 7208 §4.6.1", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.1" },
  INVALID_SPF_IP: { label: "RFC 7208 §5.6", url: "https://datatracker.ietf.org/doc/html/rfc7208#section-5.6" },

  // Null MX / Non-sending domains (RFC 7505)
  PARKED_NO_SPF: { label: "RFC 7505", url: "https://datatracker.ietf.org/doc/html/rfc7505" },
  PARKED_DMARC_NOT_REJECT: { label: "RFC 7505", url: "https://datatracker.ietf.org/doc/html/rfc7505" },

  // DMARC (RFC 7489)
  MULTIPLE_DMARC_RECORDS: { label: "RFC 7489 §6.6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.6.3" },
  MISSING_DMARC: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  INVALID_DMARC_POLICY: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  DMARC_NONE_NO_RUA: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  DMARC_MONITORING_ONLY: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  DMARC_PARTIAL_PCT: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  INVALID_DMARC_PCT: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  INVALID_DMARC_ALIGNMENT: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },
  DUPLICATE_DMARC_TAG: { label: "RFC 7489 §6.3", url: "https://datatracker.ietf.org/doc/html/rfc7489#section-6.3" },

  // DKIM (RFC 6376)
  M365_MISSING_DKIM: { label: "RFC 6376", url: "https://datatracker.ietf.org/doc/html/rfc6376" },
  DKIM_KEY_REVOKED: { label: "RFC 6376 §3.6.1", url: "https://datatracker.ietf.org/doc/html/rfc6376#section-3.6.1" },

  // Transport DNS (RFC 8659, 8461, 8460)
  NO_CAA_RECORD: { label: "RFC 8659", url: "https://datatracker.ietf.org/doc/html/rfc8659" },
  CAA_NO_ISSUE_TAG: { label: "RFC 8659 §4", url: "https://datatracker.ietf.org/doc/html/rfc8659#section-4" },
  CAA_ISSUEWILD_ONLY: { label: "RFC 8659 §4.3", url: "https://datatracker.ietf.org/doc/html/rfc8659#section-4.3" },
  NO_MTA_STS: { label: "RFC 8461", url: "https://datatracker.ietf.org/doc/html/rfc8461" },
  INVALID_MTA_STS: { label: "RFC 8461", url: "https://datatracker.ietf.org/doc/html/rfc8461" },
  MTA_STS_TESTING_MODE: { label: "RFC 8461 §3.2", url: "https://datatracker.ietf.org/doc/html/rfc8461#section-3.2" },
  MTA_STS_NONE_MODE: { label: "RFC 8461 §3.2", url: "https://datatracker.ietf.org/doc/html/rfc8461#section-3.2" },
  MTA_STS_POLICY_FETCH_FAILED: { label: "RFC 8461 §3.2", url: "https://datatracker.ietf.org/doc/html/rfc8461#section-3.2" },
  NO_TLS_RPT: { label: "RFC 8460", url: "https://datatracker.ietf.org/doc/html/rfc8460" },
  INVALID_TLS_RPT: { label: "RFC 8460", url: "https://datatracker.ietf.org/doc/html/rfc8460" },

  // HTTP & TLS (RFC 6797, 8446, 6125, 9110, 6265, 9111)
  MISSING_HSTS: { label: "RFC 6797", url: "https://datatracker.ietf.org/doc/html/rfc6797" },
  WEAK_HSTS_MAX_AGE: { label: "RFC 6797", url: "https://datatracker.ietf.org/doc/html/rfc6797" },
  TLS_LEGACY_VERSION: { label: "RFC 8446", url: "https://datatracker.ietf.org/doc/html/rfc8446" },
  TLS_NOT_1_3: { label: "RFC 8446", url: "https://datatracker.ietf.org/doc/html/rfc8446" },
  TLS_SAN_MISMATCH: { label: "RFC 6125", url: "https://datatracker.ietf.org/doc/html/rfc6125" },
  NO_HTTPS_REDIRECT: { label: "RFC 9110 §15.4", url: "https://datatracker.ietf.org/doc/html/rfc9110#section-15.4" },
  TEMPORARY_HTTPS_REDIRECT: { label: "RFC 9110 §15.4", url: "https://datatracker.ietf.org/doc/html/rfc9110#section-15.4" },
  DOUBLE_REDIRECT_HOP: { label: "RFC 9110 §15.4", url: "https://datatracker.ietf.org/doc/html/rfc9110#section-15.4" },
  COOKIE_MISSING_SECURE: { label: "RFC 6265", url: "https://datatracker.ietf.org/doc/html/rfc6265" },
  COOKIE_MISSING_HTTPONLY: { label: "RFC 6265", url: "https://datatracker.ietf.org/doc/html/rfc6265" },
  COOKIE_MISSING_SAMESITE: { label: "RFC 6265", url: "https://datatracker.ietf.org/doc/html/rfc6265" },
  HOME_CACHE_NO_STORE: { label: "RFC 9111 §5.2.2", url: "https://datatracker.ietf.org/doc/html/rfc9111#section-5.2.2" },
};

export function getRfcRef(issueCode) {
  return RFC_BY_ISSUE_CODE[issueCode] ?? null;
}

export function createRfcLink(issueCode) {
  const ref = getRfcRef(issueCode);
  if (!ref) return null;

  const a = document.createElement("a");
  a.className = "rfc-link";
  a.href = ref.url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  a.textContent = ref.label;
  a.title = `Open ${ref.label} specification on IETF Datatracker`;
  return a;
}

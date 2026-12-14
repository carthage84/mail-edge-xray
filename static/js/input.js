// Client-side domain input normalization (strips pasted URL schemes, userinfo, paths, and ports).
// Strict FQDN/SSRF validation remains enforced server-side in `src/domain.rs`.

export function sanitizeDomainInput(raw) {
  let s = String(raw ?? "").trim();
  if (!s) return "";

  // Strip URL scheme (e.g. https://, http://).
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  // Strip path, query string, and fragment.
  s = s.split(/[/?#]/)[0];
  // Strip userinfo (user:pass@).
  const atIdx = s.lastIndexOf("@");
  if (atIdx !== -1) {
    s = s.slice(atIdx + 1);
  }
  // Strip :port while leaving bracketed IPv6 literals intact for backend rejection.
  if (!s.startsWith("[")) {
    const colonIdx = s.indexOf(":");
    if (colonIdx !== -1) {
      s = s.slice(0, colonIdx);
    }
  }
  return s.trim().replace(/\.+$/, "").toLowerCase();
}

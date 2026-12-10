// Atlas as the New Tab page: open the first Atlas address that answers, else show the
// search page in newtab.html.
//
// trusted: the address has a valid certificate (Tailscale Serve), so any fetch error
//   means Atlas is down.
// not trusted: the LAN IP's self-signed certificate makes Chrome refuse the fetch even
//   when Atlas is up, so a fast refusal counts as up; only a timeout or being offline
//   counts as down.
const ATLAS_URLS = [
  { url: "https://sirius.TAILNET.ts.net/", trusted: true }, // replace TAILNET: `sudo atlas tailscale` prints the address
  { url: "https://10.10.10.50:8443/", trusted: false },
];
const TIMEOUT_MS = 1500;

async function reachable({ url, trusted }) {
  if (!navigator.onLine) return false;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    // /healthz is public, holds no data and allows this cross-origin probe.
    await fetch(new URL("healthz", url), { mode: "no-cors", cache: "no-store", credentials: "omit", signal: ctl.signal });
    return true;
  } catch (e) {
    return !trusted && !ctl.signal.aborted;
  } finally {
    clearTimeout(timer);
  }
}

// A typed address -> its URL; anything else -> null (Google search). Same rules as Atlas.
function addressOf(text) {
  const t = text.trim();
  if (!t || /\s/.test(t)) return null;
  if (/^https?:\/\/[^\/\s]/i.test(t)) return t;
  const m = /^([a-z0-9.-]+)(:\d{1,5})?([\/?#]\S*)?$/i.exec(t);
  if (!m) return null;
  const host = m[1].toLowerCase();
  const ip = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ip) return ip.slice(1).every((n) => +n < 256) ? "http://" + t : null;
  if (host === "localhost" || (m[2] && /^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(host))) return "http://" + t;
  return /^([a-z0-9-]+\.)+[a-z]{2,}$/.test(host) ? "https://" + t : null;
}

function showFallback() {
  document.getElementById("open").href = ATLAS_URLS[0].url;
  document.getElementById("retry").addEventListener("click", (e) => { e.preventDefault(); location.reload(); });
  document.getElementById("search").addEventListener("submit", (e) => {
    const url = addressOf(document.getElementById("q").value);
    if (url) { e.preventDefault(); location.assign(url); }
  });
  document.getElementById("fallback").hidden = false;
  document.getElementById("q").focus();
}

(async () => {
  // Probe all at once (one timeout at most), then prefer the list order.
  const up = await Promise.all(ATLAS_URLS.map(reachable));
  const i = up.indexOf(true);
  if (i >= 0) location.replace(ATLAS_URLS[i].url);
  else showFallback();
})();

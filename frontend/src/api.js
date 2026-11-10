// Thin wrapper around fetch for the FastAPI backend.
export const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

const TOKEN_KEY = "thesis_token";

export const getToken = () => {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
};
export const setToken = (token) => {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* storage unavailable: the session just won't survive a reload */ }
};

export class ApiError extends Error {
  constructor(status, detail) {
    super(typeof detail === "string" ? detail : "Request failed");
    this.status = status;
    this.detail = detail; // string, or an object (e.g. the access_denied details)
  }
}

// FastAPI validation errors (422) come as a list; turn them into one readable line.
function readableDetail(detail) {
  if (Array.isArray(detail)) {
    return detail.map((d) => d.msg?.replace(/^Value error, /, "")).filter(Boolean).join("; ");
  }
  return detail;
}

export async function api(path, { method = "GET", json, form, raw = false } = {}) {
  const headers = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  let body;
  if (json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  } else if (form) {
    body = form; // FormData: the browser sets the multipart boundary itself
  }

  let res;
  try {
    res = await fetch(`${API_URL}${path}`, { method, headers, body });
  } catch {
    throw new ApiError(0, "Cannot reach the server. Is the backend running?");
  }

  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail ?? detail; } catch { /* not JSON */ }
    throw new ApiError(res.status, readableDetail(detail));
  }
  if (raw) return res;                 // e.g. the PDF download
  if (res.status === 204) return null;
  return res.json();
}
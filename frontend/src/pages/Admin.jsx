import { Fragment, useEffect, useState } from "react";
import { api } from "../api";
import AdminManuscripts from "./AdminManuscripts";

const short = (addr) => (addr ? `${addr.slice(0, 6)}...${addr.slice(-4)}` : "-");

// "Role=Reviewer, JournalID=JIKI" -> ["Role=Reviewer", "JournalID=JIKI"]
const parseAttributes = (text) => text.split(/[,\n]/).map((a) => a.trim()).filter(Boolean);

function KeyEditor({ user, onDone }) {
  const [text, setText] = useState(user.attributes.length ? user.attributes.join(", ") : "Role=Reviewer, JournalID=");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function issue(e) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await api(`/api/admin/users/${user.id}/key`, { method: "POST", json: { attributes: parseAttributes(text) } });
      onDone(true);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={issue} className="editor">
      <label>
        Attributes for {user.username} <span className="muted">(comma separated, Key=Value)</span>
        <input value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} autoFocus />
      </label>
      <p className="muted small">
        Example: <code>Role=Reviewer, JournalID=JIKI</code>. The reviewer can open a manuscript only if these
        attributes satisfy the manuscript's access policy. Issuing again replaces the old key.
      </p>
      {error && <p className="error">{error}</p>}
      <div className="row">
        <button className="primary" disabled={busy}>{busy ? "Issuing..." : "Issue key"}</button>
        <button type="button" onClick={() => onDone(false)} disabled={busy}>Cancel</button>
      </div>
    </form>
  );
}

function UsersPanel() {
  const [users, setUsers] = useState(null);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState(null); // user id whose editor is open

  const [reloadKey, setReloadKey] = useState(0);
  const load = () => setReloadKey((k) => k + 1);

  useEffect(() => {
    let alive = true;
    api("/api/admin/users")
      .then((data) => { if (alive) { setUsers(data); setError(""); } })
      .catch((err) => { if (alive) setError(err.message); });
    return () => { alive = false; };
  }, [reloadKey]);

  async function revoke(user) {
    if (!window.confirm(`Revoke the attribute key of ${user.username}? They will no longer be able to open any manuscript.`)) return;
    try {
      await api(`/api/admin/users/${user.id}/key`, { method: "DELETE" });
      load();
    } catch (err) {
      setError(err.message);
    }
  }

  function closeEditor(changed) {
    setEditing(null);
    if (changed) load();
  }

  return (
    <div className="card">
      <div className="row">
        <h2>Users and attribute keys</h2>
        <span className="spacer" />
        <button onClick={load}>Refresh</button>
      </div>
      <p className="muted">
        You are the Attribute Authority: issue each reviewer a CP-ABE key that carries their attributes.
        Keys are never shown here; they stay on the server.
      </p>

      {error && <p className="error">{error}</p>}
      {!users && !error && <p className="muted">Loading...</p>}

      {users && (
        <table>
          <thead>
            <tr><th>User</th><th>Role</th><th>Wallet</th><th>Attribute key</th><th /></tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <Fragment key={u.id}>
                <tr>
                  <td>{u.username}</td>
                  <td><span className="tag">{u.role}</span></td>
                  <td className="mono">{short(u.wallet_address)}</td>
                  <td>
                    {u.role !== "reviewer" && <span className="muted">n/a</span>}
                    {u.role === "reviewer" && !u.has_key && <span className="muted">No key issued</span>}
                    {u.role === "reviewer" && u.has_key && (
                      <div className="tags">{u.attributes.map((a) => <span className="tag" key={a}>{a}</span>)}</div>
                    )}
                  </td>
                  <td className="actions">
                    {u.role === "reviewer" && (
                      <>
                        <button onClick={() => setEditing(u.id)}>{u.has_key ? "Change" : "Issue key"}</button>
                        {u.has_key && <button onClick={() => revoke(u)}>Revoke</button>}
                      </>
                    )}
                  </td>
                </tr>
                {editing === u.id && (
                  <tr>
                    <td colSpan={5}><KeyEditor user={u} onDone={closeEditor} /></td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export default function Admin() {
  return (
    <>
      <UsersPanel />
      <AdminManuscripts />
    </>
  );
}
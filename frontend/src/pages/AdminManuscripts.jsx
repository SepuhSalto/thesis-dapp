import { useEffect, useState } from "react";
import { api } from "../api";
import { assignOnChain } from "../contract";
import { formatTime, shortHash, txUrl } from "../format";

export default function AdminManuscripts() {
  const [items, setItems] = useState(null);
  const [reviewers, setReviewers] = useState([]);
  const [choice, setChoice] = useState({}); // cid -> reviewer id selected in the dropdown
  const [working, setWorking] = useState("");
  const [error, setError] = useState("");
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    let alive = true;
    Promise.all([api("/api/manuscripts"), api("/api/admin/users")])
      .then(([manuscripts, users]) => {
        if (!alive) return;
        setItems(manuscripts);
        setReviewers(users.filter((u) => u.role === "reviewer"));
      })
      .catch((err) => { if (alive) setError(err.message); });
    return () => { alive = false; };
  }, [reloadKey]);

  async function assign(m) {
    const reviewer = reviewers.find((r) => String(r.id) === String(choice[m.cid]));
    if (!reviewer) { setError("Choose a reviewer first."); return; }
    setWorking(m.cid);
    setError("");
    try {
      // the on-chain record first; only a confirmed transaction is mirrored in the backend
      const { txHash } = await assignOnChain(m, reviewer.wallet_address);
      await api(`/api/manuscripts/${m.cid}/assign`, { method: "POST", json: { reviewer_id: reviewer.id, tx_hash: txHash } });
      setReloadKey((k) => k + 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setWorking("");
    }
  }

  return (
    <div className="card">
      <div className="row">
        <h2>Manuscripts and reviewer assignment</h2>
        <span className="spacer" />
        <button onClick={() => setReloadKey((k) => k + 1)}>Refresh</button>
      </div>
      <p className="muted">
        Assigning writes <code>assignReviewer</code> to the smart contract, so MetaMask must use the admin wallet
        (the account that deployed the contract).
      </p>
      {error && <p className="error">{error}</p>}
      {!items && !error && <p className="muted">Loading...</p>}
      {items && items.length === 0 && <p className="muted">No manuscripts have been submitted yet.</p>}

      {items && items.length > 0 && (
        <table>
          <thead><tr><th>Manuscript</th><th>On-chain</th><th>Assigned reviewers</th><th>Assign</th></tr></thead>
          <tbody>
            {items.map((m) => (
              <tr key={m.cid}>
                <td>
                  <strong>{m.title}</strong>
                  <div className="muted small">{m.owner} · {formatTime(m.created_at)}</div>
                  <div className="mono muted">{shortHash(m.cid, 10, 6)}</div>
                </td>
                <td>
                  {m.tx_hash
                    ? <a href={txUrl(m.tx_hash)} target="_blank" rel="noreferrer">Anchored</a>
                    : <span className="muted">Not anchored</span>}
                </td>
                <td>
                  {m.reviewers.length === 0 && <span className="muted">None</span>}
                  <div className="tags">
                    {m.reviewers.map((r) => (
                      <span className="tag" key={r.id}>
                        {r.tx_hash ? <a href={txUrl(r.tx_hash)} target="_blank" rel="noreferrer">{r.username}</a> : r.username}
                      </span>
                    ))}
                  </div>
                </td>
                <td>
                  <div className="row">
                    <select value={choice[m.cid] || ""} onChange={(e) => setChoice({ ...choice, [m.cid]: e.target.value })}
                            disabled={!m.tx_hash || !m.commitment || working === m.cid}>
                      <option value="">Reviewer...</option>
                      {reviewers.map((r) => (
                        <option key={r.id} value={r.id} disabled={!r.wallet_address}>
                          {r.username}{r.wallet_address ? "" : " (no wallet)"}
                        </option>
                      ))}
                    </select>
                    <button onClick={() => assign(m)} disabled={!m.tx_hash || !m.commitment || !choice[m.cid] || working === m.cid}>
                      {working === m.cid ? "Waiting..." : "Assign"}
                    </button>
                  </div>
                  {m.tx_hash && !m.commitment && <div className="muted small">Old contract: the researcher must upload it again.</div>}
                  {!m.tx_hash && <div className="muted small">The researcher must anchor it first.</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import WalletBanner from "../components/WalletBanner";
import { formatTime } from "../format";

export default function Reviewer() {
  const { user, refresh } = useAuth();
  const [items, setItems] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    refresh().catch(() => {}); // pick up a key the admin issued after this reviewer logged in
    let alive = true;
    api("/api/manuscripts")
      .then((data) => { if (alive) setItems(data); })
      .catch((err) => { if (alive) setError(err.message); });
    return () => { alive = false; };
  }, [refresh]);

  return (
    <>
      <WalletBanner />

      <div className="card">
        <h2>My attribute key</h2>
        {user.has_key ? (
          <div className="tags">{user.attributes.map((a) => <span className="tag" key={a}>{a}</span>)}</div>
        ) : (
          <p className="muted">No key has been issued to you yet. Ask the administrator; without a key no manuscript can be opened.</p>
        )}
      </div>

      <div className="card">
        <h2>Assigned manuscripts</h2>
        {error && <p className="error">{error}</p>}
        {!items && !error && <p className="muted">Loading...</p>}
        {items && items.length === 0 && <p className="muted">No manuscripts have been assigned to you yet.</p>}
        {items && items.length > 0 && (
          <table>
            <thead><tr><th>Title</th><th>Researcher</th><th>Access policy</th><th>Attributes</th><th>Submitted</th><th /></tr></thead>
            <tbody>
              {items.map((m) => (
                <tr key={m.cid}>
                  <td>{m.title}</td>
                  <td>{m.owner}</td>
                  <td>{m.policy}</td>
                  <td><span className={`tag ${m.match ? "tag-ok" : "tag-bad"}`}>{m.match ? "Match" : "No match"}</span></td>
                  <td>{formatTime(m.created_at)}</td>
                  <td className="actions"><Link to={`/reviewer/manuscript/${m.cid}`}><button>Open</button></Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
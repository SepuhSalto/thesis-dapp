import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import WalletBanner from "../components/WalletBanner";
import { anchorAndRecord, checkIntegrity, saveReceipt } from "../contract";
import { formatTime, shortHash, txUrl } from "../format";

export default function Researcher() {
  const [items, setItems] = useState(null);
  const [error, setError] = useState("");
  const [reloadKey, setReloadKey] = useState(0);
  const [working, setWorking] = useState(""); // cid being anchored/verified
  const [proof, setProof] = useState({});     // cid -> verification result or error text

  useEffect(() => {
    let alive = true;
    api("/api/manuscripts")
      .then((data) => { if (alive) { setItems(data); setError(""); } })
      .catch((err) => { if (alive) setError(err.message); });
    return () => { alive = false; };
  }, [reloadKey]);

  async function anchor(m) {
    setWorking(m.cid);
    setError("");
    try {
      await anchorAndRecord(m);
      setReloadKey((k) => k + 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setWorking("");
    }
  }

  async function verify(m) {
    setWorking(m.cid);
    try {
      const r = await checkIntegrity(m); // hashes the file that is really on IPFS
      setProof((p) => ({ ...p, [m.cid]: r }));
    } catch (err) {
      setProof((p) => ({ ...p, [m.cid]: { error: err.message } }));
    } finally {
      setWorking("");
    }
  }

  const receipt = (m) => saveReceipt(m).catch((err) => setError(err.message));

  const anchored = items ? items.filter((m) => m.tx_hash).length : 0;

  return (
    <>
      <WalletBanner />
      <div className="stats">
        <div className="card"><span className="muted">Manuscripts</span><strong>{items ? items.length : "-"}</strong></div>
        <div className="card"><span className="muted">Anchored on blockchain</span><strong>{items ? anchored : "-"}</strong></div>
        <div className="card"><span className="muted">Awaiting transaction</span><strong>{items ? items.length - anchored : "-"}</strong></div>
      </div>

      <div className="card">
        <div className="row">
          <h2>My submissions</h2>
          <span className="spacer" />
          <Link to="/researcher/upload"><button className="primary">Upload manuscript</button></Link>
        </div>
        {error && <p className="error">{error}</p>}
        {!items && !error && <p className="muted">Loading...</p>}
        {items && items.length === 0 && <p className="muted">Nothing here yet. Upload your first manuscript.</p>}

        {items && items.length > 0 && (
          <table>
            <thead><tr><th>Title</th><th>IPFS CID</th><th>Policy</th><th>Blockchain</th><th>Submitted</th></tr></thead>
            <tbody>
              {items.map((m) => {
                const p = proof[m.cid];
                return (
                  <tr key={m.cid}>
                    <td>{m.title}</td>
                    <td className="mono" title={m.cid}>{shortHash(m.cid, 10, 6)}</td>
                    <td>{m.policy}</td>
                    <td>
                      {m.tx_hash && m.commitment ? (
                        <div className="stack">
                          <a href={txUrl(m.tx_hash)} target="_blank" rel="noreferrer">Anchored</a>
                          <button disabled={working === m.cid} onClick={() => verify(m)}>
                            {working === m.cid ? "Checking..." : "Verify IPFS file"}
                          </button>
                          {p?.error && <span className="error small">{p.error}</span>}
                          {p?.ok && <span className="ok small">File matches the blockchain, registered {formatTime(p.timestamp)}</span>}
                          {p?.reason === "mismatch" && <span className="error small">The file on IPFS does not match the blockchain</span>}
                          {p?.reason === "not_registered" && <span className="error small">Not found on-chain</span>}
                          {m.commitment && <button onClick={() => receipt(m)}>Receipt</button>}
                        </div>
                      ) : !m.commitment ? (
                        <span className="muted small">Old contract: please upload again</span>
                      ) : (
                        <button disabled={working === m.cid} onClick={() => anchor(m)}>
                          {working === m.cid ? "Waiting..." : "Anchor now"}
                        </button>
                      )}
                    </td>
                    <td>{formatTime(m.created_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
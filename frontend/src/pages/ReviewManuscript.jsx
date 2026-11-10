import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import AccessDenied from "../components/AccessDenied";
import { checkIntegrity } from "../contract";
import { formatTime, shortHash } from "../format";

export default function ReviewManuscript() {
  const { cid } = useParams();
  const [m, setM] = useState(null);
  const [error, setError] = useState("");
  const [stage, setStage] = useState("idle"); // idle | verifying | decrypting | ready | failed
  const [integrity, setIntegrity] = useState(null);
  const [denied, setDenied] = useState(null);
  const [pdfUrl, setPdfUrl] = useState(null);

  useEffect(() => {
    let alive = true;
    api(`/api/manuscripts/${cid}`)
      .then((data) => { if (alive) setM(data); })
      .catch((err) => { if (alive) setError(err.message); });
    return () => { alive = false; };
  }, [cid]);

  // free the in-memory PDF when leaving the page or opening another one
  useEffect(() => () => { if (pdfUrl) URL.revokeObjectURL(pdfUrl); }, [pdfUrl]);

  async function open() {
    setError("");
    setDenied(null);
    setIntegrity(null);
    setPdfUrl(null);
    try {
      if (m.match) {
        // 1) compare the file on IPFS with the hash recorded on the blockchain
        setStage("verifying");
        const result = await checkIntegrity(m);
        setIntegrity(result);
        if (!result.ok) { setStage("failed"); return; }
      }
      // 2) the backend decrypts with this reviewer's CP-ABE key (or refuses)
      setStage("decrypting");
      const res = await api(`/api/manuscripts/${cid}/download`, { raw: true });
      setPdfUrl(URL.createObjectURL(await res.blob()));
      setStage("ready");
    } catch (err) {
      if (err.status === 403 && err.detail?.error === "access_denied") setDenied(err.detail);
      else setError(err.message);
      setStage("idle");
    }
  }

  const busy = stage === "verifying" || stage === "decrypting";

  return (
    <>
      <div><Link to="/reviewer">&larr; Back to assigned manuscripts</Link></div>

      {!m && !error && <p className="muted">Loading...</p>}
      {!m && error && <div className="card"><p className="error">{error}</p></div>}

      {m && (
        <div className="card">
          <h2>{m.title}</h2>
          <table>
            <tbody>
              <tr><th>Researcher</th><td>{m.owner}</td></tr>
              <tr><th>Submitted</th><td>{formatTime(m.created_at)}</td></tr>
              <tr><th>Access policy</th><td>{m.policy}</td></tr>
              <tr><th>IPFS CID</th><td className="mono">{m.cid}</td></tr>
              <tr><th>Recorded hash</th><td className="mono">{shortHash(m.doc_hash, 14, 10)}</td></tr>
            </tbody>
          </table>

          <div className="row">
            <button className="primary" onClick={open} disabled={busy || stage === "ready"}>
              {busy ? "Working..." : "Verify and open"}
            </button>
            {stage === "verifying" && <span className="muted">Checking the file against the blockchain...</span>}
            {stage === "decrypting" && <span className="muted">Decrypting... this can take a while for large files.</span>}
          </div>

          {integrity?.ok && (
            <p className="ok">
              Integrity verified: the file on IPFS matches the hash registered on the blockchain
              {integrity.timestamp ? ` (registered ${formatTime(integrity.timestamp)})` : ""}.
            </p>
          )}
          {integrity && !integrity.ok && integrity.reason === "mismatch" && (
            <p className="error">
              Integrity check failed: the file on IPFS is different from the one the researcher registered on the
              blockchain. It may have been modified, so it was not decrypted. Computed hash: <span className="mono">{integrity.hash}</span>
            </p>
          )}
          {integrity && !integrity.ok && integrity.reason === "not_registered" && (
            <p className="error">
              This manuscript has no record on the blockchain, so its integrity cannot be verified. The researcher may
              not have completed the transaction yet.
            </p>
          )}
          {error && <p className="error">{error}</p>}
        </div>
      )}

      {denied && <AccessDenied policy={denied.required_policy} attributes={denied.your_attributes} />}

      {pdfUrl && (
        <div className="card">
          <h2>Manuscript</h2>
          <iframe className="pdf" src={pdfUrl} title="Decrypted manuscript" />
          <p className="muted small">The decrypted file exists only in this browser tab and is released when you leave the page.</p>
        </div>
      )}
    </>
  );
}
import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import WalletBanner from "../components/WalletBanner";
import { anchorAndRecord, saveReceipt } from "../contract";
import { formatSize, shortHash, txUrl } from "../format";

const MAX_BYTES = 30 * 1024 * 1024;

export default function Upload() {
  const { user } = useAuth();
  const [title, setTitle] = useState("");
  const [policy, setPolicy] = useState("Role=Reviewer AND JournalID=JIKI");
  const [file, setFile] = useState(null);
  const [step, setStep] = useState("idle"); // idle | encrypting | anchoring | done
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(null);   // the manuscript, once the backend has stored it
  const [result, setResult] = useState(null); // { manuscript, from } once anchored

  const getReceipt = (m) => saveReceipt(m).catch((err) => setError(err.message));

  const busy = step === "encrypting" || step === "anchoring";

  function pickFile(e) {
    const f = e.target.files[0] || null;
    setError("");
    if (f && f.size > MAX_BYTES) { setError("The file is larger than 30 MB."); setFile(null); return; }
    setFile(f);
  }

  async function submit(e) {
    e.preventDefault();
    if (!file) { setError("Choose a PDF file first."); return; }
    setError("");

    // Step 1: backend encrypts (AES-256-GCM + CP-ABE), pins to IPFS, records it
    let manuscript = saved;
    if (!manuscript) {
      setStep("encrypting");
      try {
        const form = new FormData();
        form.append("title", title.trim());
        form.append("policy", policy.trim());
        form.append("file", file);
        manuscript = await api("/api/manuscripts", { method: "POST", form });
        setSaved(manuscript);
      } catch (err) {
        setError(err.message);
        setStep("idle");
        return;
      }
    }

    // Step 2: MetaMask signs the transaction that anchors CID + hash on Sepolia
    setStep("anchoring");
    try {
      setResult(await anchorAndRecord(manuscript));
      setStep("done");
    } catch (err) {
      setError(err.message);
      setStep("idle");
    }
  }

  if (step === "done" && result) {
    const m = result.manuscript;
    return (
      <div className="card">
        <h2 className="ok">Manuscript protected</h2>
        <p>"{m.title}" is encrypted, stored on IPFS, and its fingerprint is anchored on the blockchain.</p>
        <table>
          <tbody>
            <tr><th>CID</th><td className="mono">{m.cid}</td></tr>
            <tr><th>SHA-256</th><td className="mono">{m.doc_hash}</td></tr>
            <tr><th>Policy</th><td>{m.policy}</td></tr>
            <tr><th>Transaction</th><td><a href={txUrl(m.tx_hash)} target="_blank" rel="noreferrer" className="mono">{shortHash(m.tx_hash, 12, 8)}</a></td></tr>
          </tbody>
        </table>
        <p>
          Keep the receipt together with your original PDF. Anyone can check them against the blockchain to see
          that your wallet had exactly this PDF at this time.
        </p>
        {error && <p className="error">{error}</p>}
        <div className="row">
          <button className="primary" onClick={() => getReceipt(m)}>Download receipt</button>
          <Link to="/researcher"><button>Go to dashboard</button></Link>
          <button onClick={() => { setSaved(null); setResult(null); setFile(null); setTitle(""); setStep("idle"); }}>Upload another</button>
        </div>
      </div>
    );
  }

  if (!user.wallet_address) return <WalletBanner />;

  return (
    <form className="card" onSubmit={submit}>
      <h2>Upload manuscript</h2>
      <p className="muted">
        The PDF is encrypted before it leaves the server's memory; only the encrypted package goes to IPFS.
        Afterwards MetaMask asks you to sign one transaction that records the proof of priority
        for <span className="mono">{shortHash(user.wallet_address, 8, 6)}</span>.
      </p>

      <label>Title
        <input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} required disabled={busy || Boolean(saved)} />
      </label>

      <label>Access policy
        <input value={policy} onChange={(e) => setPolicy(e.target.value)} spellCheck={false} required disabled={busy || Boolean(saved)} />
      </label>
      <p className="muted small">
        Attributes are <code>Key=Value</code>, combined with <code>AND</code> / <code>OR</code> and parentheses, e.g.{" "}
        <code>Role=Reviewer AND (JournalID=JIKI OR JournalID=JTECH)</code>.
        A reviewer can open the manuscript only if their key satisfies this policy.
      </p>

      <label>PDF file <span className="muted">(max 30 MB)</span>
        <input type="file" accept="application/pdf,.pdf" onChange={pickFile} disabled={busy || Boolean(saved)} />
      </label>
      {file && <p className="muted small">{file.name} · {formatSize(file.size)}</p>}

      {saved && !busy && (
        <p className="muted">
          Your manuscript is already encrypted and stored on IPFS. Only the blockchain transaction is left;
          press the button to try it again.
        </p>
      )}
      {step === "encrypting" && <p className="muted">Encrypting and uploading to IPFS... this can take a while for large files.</p>}
      {step === "anchoring" && <p className="muted">Waiting for MetaMask and the Sepolia transaction to confirm...</p>}
      {error && <p className="error">{error}</p>}

      <div className="row">
        <button className="primary" disabled={busy}>{saved ? "Retry blockchain transaction" : "Encrypt and submit"}</button>
        {saved && !busy && <Link to="/researcher"><button type="button">Finish later from the dashboard</button></Link>}
      </div>
    </form>
  );
}
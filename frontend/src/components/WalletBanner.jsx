import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { connectAccount } from "../contract";

// Lets a user link the MetaMask account they are currently using to their profile.
export default function WalletBanner() {
  const { user, refresh } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function connect() {
    setBusy(true);
    setError("");
    try {
      const address = await connectAccount();
      await api("/api/auth/wallet", { method: "PUT", json: { wallet_address: address } });
      await refresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      {user.wallet_address ? (
        <div className="row">
          <span className="muted">Linked wallet</span>
          <span className="mono">{user.wallet_address}</span>
          <span className="spacer" />
          <button onClick={connect} disabled={busy}>{busy ? "Waiting..." : "Use the selected MetaMask account"}</button>
        </div>
      ) : (
        <div className="row">
          <span>{user.role === "researcher"
            ? "Link your wallet first. The proof of priority of every upload is tied to it."
            : "Your wallet is not linked yet. The administrator needs it to assign manuscripts to you."}</span>
          <span className="spacer" />
          <button className="primary" onClick={connect} disabled={busy}>{busy ? "Waiting..." : "Connect MetaMask"}</button>
        </div>
      )}
      {error && <p className="error">{error}</p>}
    </div>
  );
}
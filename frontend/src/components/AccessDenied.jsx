// Shown when the reviewer's attributes do not satisfy the policy embedded in the manuscript.
export default function AccessDenied({ policy, attributes }) {
  const required = [...new Set(policy.match(/[A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+/g) || [])];
  const held = new Set(attributes);
  return (
    <div className="card denied">
      <h2 className="error">Access denied</h2>
      <p>Your attributes do not satisfy the access policy of this manuscript, so it cannot be decrypted for you.</p>
      <div className="compare">
        <div>
          <h3>Required policy</h3>
          <p className="mono">{policy}</p>
          <ul className="plain">
            {required.map((a) => (
              <li key={a}>
                <span className={held.has(a) ? "ok" : "error"}>{held.has(a) ? "✓" : "✗"}</span> <code>{a}</code>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>Your attributes</h3>
          {attributes.length === 0 ? <p className="muted">None</p> : (
            <div className="tags">{attributes.map((a) => <span className="tag" key={a}>{a}</span>)}</div>
          )}
        </div>
      </div>
      <p className="muted small">If you think this is a mistake, ask the administrator to review your attributes.</p>
    </div>
  );
}
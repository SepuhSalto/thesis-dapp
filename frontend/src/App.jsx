import { Link, Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth";
import Admin from "./pages/Admin";
import Login from "./pages/Login";

const HOME = { admin: "/admin", researcher: "/researcher", reviewer: "/reviewer" };

function Layout({ children }) {
  const { user, logout } = useAuth();
  return (
    <>
      <header className="bar">
        <Link to="/" className="brand">Manuscript Vault</Link>
        <span className="spacer" />
        <span className="muted">{user.username} · {user.role}</span>
        <button onClick={logout}>Log out</button>
      </header>
      <main className="page">{children}</main>
    </>
  );
}

// Only lets the listed roles in; everyone else goes to the login page or their own home.
function RequireRole({ roles, children }) {
  const { user, loading } = useAuth();
  if (loading) return <p className="center muted">Loading...</p>;
  if (!user) return <Navigate to="/login" replace />;
  if (!roles.includes(user.role)) return <Navigate to={HOME[user.role]} replace />;
  return <Layout>{children}</Layout>;
}

function Home() {
  const { user, loading } = useAuth();
  if (loading) return <p className="center muted">Loading...</p>;
  return <Navigate to={user ? HOME[user.role] : "/login"} replace />;
}

const Placeholder = ({ title }) => <div className="card"><h2>{title}</h2><p className="muted">Coming next.</p></div>;

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/login" element={<Login />} />
      <Route path="/researcher" element={<RequireRole roles={["researcher"]}><Placeholder title="Researcher dashboard" /></RequireRole>} />
      <Route path="/reviewer" element={<RequireRole roles={["reviewer"]}><Placeholder title="Reviewer dashboard" /></RequireRole>} />
      <Route path="/admin" element={<RequireRole roles={["admin"]}><Admin /></RequireRole>} />
      <Route path="*" element={<Home />} />
    </Routes>
  );
}
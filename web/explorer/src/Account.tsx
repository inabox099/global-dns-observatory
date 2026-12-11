import {useEffect, useState, type FormEvent} from "react";
import {message, send, type Me} from "./api";

export function SignIn({onDone, title = "Sign in to manage zones"}: {onDone: () => void; title?: string}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState(""), [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError("");
    try { await send(`auth/${mode}`, "POST", {email, password}); onDone(); }
    catch (err) { setError(message(err)); }
    finally { setBusy(false); }
  }
  return <section className="account-form" aria-label={title}>
    <h2>{title}</h2>
    <div role="tablist" aria-label="Account action">
      {(["login", "register"] as const).map(m => <button key={m} type="button" role="tab" aria-selected={mode === m}
        onClick={() => {setMode(m); setError("");}}>{m === "login" ? "Sign in" : "Create account"}</button>)}
    </div>
    <form onSubmit={submit}>
      <label className="query">Email<input type="email" autoComplete="email" required maxLength={254} value={email}
        onChange={e => setEmail(e.target.value)}/></label>
      <label className="query">Password<input type="password" required autoComplete={mode === "login" ? "current-password" : "new-password"}
        minLength={mode === "register" ? 12 : 1} maxLength={256} value={password} onChange={e => setPassword(e.target.value)}/></label>
      <button className="primary" disabled={busy}>{mode === "login" ? "Sign in" : "Create account"}</button>
    </form>
    {mode === "register" && <p className="hint">Passwords need at least 12 characters. Accounts only manage zone lists; observations stay public.</p>}
    {error && <p className="alert" role="alert">{error}</p>}
  </section>;
}

export function AccountMenu({me, managed, signIn, signedOut}: {me?: Me; managed: boolean; signIn: () => void; signedOut: () => void}) {
  const [error, setError] = useState("");
  if (!me) return null;
  if (!me.user) return <nav className="account" aria-label="Account"><button onClick={signIn}>Sign in</button></nav>;
  return <nav className="account" aria-label="Account">
    <a href="#view=managed" aria-current={managed ? "page" : undefined}>Managed zones</a>
    <span className="who" title="Signed in">{me.user.email}</span>
    <button onClick={() => send("auth/logout", "POST").then(signedOut, e => setError(message(e)))}>Sign out</button>
    {error && <span role="alert">{error}</span>}
  </nav>;
}

export function InviteView({token, me, refresh}: {token: string; me?: Me; refresh: () => void}) {
  const [invite, setInvite] = useState<{organization: string; role: string; expires_at: string}>();
  const [error, setError] = useState(""), [busy, setBusy] = useState(false);
  useEffect(() => {
    send<typeof invite>("invitations/preview", "POST", {token}).then(setInvite, e => setError(message(e)));
  }, [token]);
  async function accept() {
    setBusy(true); setError("");
    try {
      const {org_id} = await send<{org_id: string}>("invitations/accept", "POST", {token});
      refresh(); location.hash = new URLSearchParams({view: "managed", org: org_id}).toString();
    } catch (e) { setError(message(e)); } finally { setBusy(false); }
  }
  return <section className="snapshot"><div className="eyebrow">Invitation</div>
    {error ? <p className="alert" role="alert">{error}</p> : !invite ? <p role="status">Checking invitation…</p> : <>
      <h2>Join {invite.organization}</h2>
      <p>You are invited as <strong>{invite.role}</strong>. The invitation expires at {invite.expires_at}.</p>
      {me?.user ? <button className="primary" disabled={busy} onClick={() => void accept()}>Accept as {me.user.email}</button> :
        me && <SignIn onDone={refresh} title="Sign in or create an account to accept"/>}</>}
  </section>;
}

export function PasswordForm() {
  const [current, setCurrent] = useState(""), [next, setNext] = useState("");
  const [state, setState] = useState<{ok?: string; error?: string}>({});
  async function submit(e: FormEvent) {
    e.preventDefault(); setState({});
    try {
      await send("auth/password", "POST", {current_password: current, new_password: next});
      setCurrent(""); setNext(""); setState({ok: "Password changed. Other sessions were signed out."});
    } catch (err) { setState({error: message(err)}); }
  }
  return <section aria-label="Change password"><h3>Change password</h3><form onSubmit={submit}>
    <label className="query">Current password<input type="password" autoComplete="current-password" required value={current}
      onChange={e => setCurrent(e.target.value)}/></label>
    <label className="query">New password<input type="password" autoComplete="new-password" required minLength={12} value={next}
      onChange={e => setNext(e.target.value)}/></label>
    <button>Change password</button></form>
    {state.ok && <p className="notice" role="status">{state.ok}</p>}{state.error && <p className="alert" role="alert">{state.error}</p>}
  </section>;
}

import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function Register() {
  const navigate = useNavigate();
  const { register } = useAuth();

  const [form, setForm] = useState({
    fullName: '',
    email: '',
    password: '',
    confirmPassword: '',
  });
  const [errors, setErrors] = useState({});
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [apiError, setApiError] = useState('');

  const validate = () => {
    const e = {};
    if (!form.fullName.trim()) e.fullName = 'Full name is required';
    if (!form.email.trim()) e.email = 'Email is required';
    else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email))
      e.email = 'Enter a valid email';
    if (!form.password) e.password = 'Password is required';
    else if (form.password.length < 8) e.password = 'Minimum 8 characters';
    else if (!/[A-Z]/.test(form.password)) e.password = 'Need 1 uppercase letter';
    else if (!/[a-z]/.test(form.password)) e.password = 'Need 1 lowercase letter';
    else if (!/[0-9]/.test(form.password)) e.password = 'Need 1 number';
    if (!form.confirmPassword) e.confirmPassword = 'Please confirm your password';
    else if (form.password !== form.confirmPassword)
      e.confirmPassword = 'Passwords do not match';
    return e;
  };

  const handleChange = (e) => {
    const { name, value } = e.target;
    setForm((prev) => ({ ...prev, [name]: value }));
    if (errors[name]) setErrors((prev) => ({ ...prev, [name]: '' }));
    if (apiError) setApiError('');
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const errs = validate();
    if (Object.keys(errs).length) {
      setErrors(errs);
      return;
    }
    setLoading(true);
    setApiError('');
    try {
      await register(form.fullName, form.email, form.password);
      alert('Account created! Please login.');
      navigate('/login');
    } catch (err) {
      console.error('Register error:', err);
      setApiError(err.message || 'Registration failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const INFO = [
    ['Scope', 'C / C++ source code'],
    ['Validation', 'Symbolic execution (KLEE)'],
    ['Patches', 'LLM-generated, trust-scored'],
    ['Reports', 'Evidence-based, PDF export'],
  ];

  return (
    <div className="xvr-page">
      <style>{CSS}</style>

      <svg className="xvr-watermark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <path d="M16 1.5l12.6 7.25v14.5L16 30.5 3.4 23.25V8.75L16 1.5z" stroke="#2BE37C" strokeWidth="0.35" />
        <path d="M10.5 10.5l11 11M21.5 10.5l-11 11" stroke="#2BE37C" strokeWidth="0.35" />
        <circle cx="16" cy="16" r="3.2" stroke="#2BE37C" strokeWidth="0.35" />
      </svg>

      <header className="xvr-top">
        <Link to="/login" className="xvr-brand" style={{ textDecoration: 'none', color: 'inherit' }}>
          <LogoMark />
          <span className="xvr-word">X-<b>VISER</b></span>
        </Link>
        <Link to="/login" className="xvr-ghostbtn">Sign in <span aria-hidden="true">↗</span></Link>
      </header>

      <div className="xvr-body">
        <section className="xvr-hero">
          <p className="xvr-kicker">Join X-VISER</p>
          <h1 className="xvr-headline">
            <span>Create</span>
            <span>Your</span>
            <span className="xvr-outline">Account</span>
          </h1>
          <div className="xvr-rule" />
          <p className="xvr-with">Start analysing vulnerabilities</p>
          <p className="xvr-sub">
            One account gives you detection, validation, patch generation and evidence-based reports.
          </p>
          <ul className="xvr-info">
            {INFO.map(([k, v]) => (
              <li key={k}><span>{k}</span><b>{v}</b></li>
            ))}
          </ul>
        </section>

        <main className="xvr-cardwrap">
          <div className="xvr-card">
            <h2 className="xvr-title">Create account</h2>
            <p className="xvr-desc">Fill in all fields to continue.</p>

            {apiError && <div className="xvr-error" role="alert">{apiError}</div>}

            <form onSubmit={handleSubmit}>
              <div className="xvr-group">
                <label htmlFor="fullName">Full name</label>
                <input
                  id="fullName"
                  name="fullName"
                  type="text"
                  autoComplete="name"
                  className={errors.fullName ? 'xvr-invalid' : ''}
                  placeholder="Enter your full name"
                  value={form.fullName}
                  onChange={handleChange}
                />
                {errors.fullName && <p className="xvr-fielderr">{errors.fullName}</p>}
              </div>

              <div className="xvr-group">
                <label htmlFor="email">Email address</label>
                <input
                  id="email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  className={errors.email ? 'xvr-invalid' : ''}
                  placeholder="you@example.com"
                  value={form.email}
                  onChange={handleChange}
                />
                {errors.email && <p className="xvr-fielderr">{errors.email}</p>}
              </div>

              <div className="xvr-group">
                <label htmlFor="password">Password</label>
                <div style={{ position: 'relative' }}>
                  <input
                    id="password"
                    name="password"
                    type={showPw ? 'text' : 'password'}
                    autoComplete="new-password"
                    className={errors.password ? 'xvr-invalid' : ''}
                    style={{ paddingRight: 46 }}
                    placeholder="Create a password"
                    value={form.password}
                    onChange={handleChange}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw(!showPw)}
                    className="xvr-eye"
                    aria-label={showPw ? 'Hide password' : 'Show password'}
                  >
                    <EyeIcon off={showPw} />
                  </button>
                </div>
                {errors.password
                  ? <p className="xvr-fielderr">{errors.password}</p>
                  : <p className="xvr-hint">Min. 8 chars, 1 upper, 1 lower, 1 number</p>}
              </div>

              <div className="xvr-group">
                <label htmlFor="confirmPassword">Confirm password</label>
                <input
                  id="confirmPassword"
                  name="confirmPassword"
                  type="password"
                  autoComplete="new-password"
                  className={errors.confirmPassword ? 'xvr-invalid' : ''}
                  placeholder="Re-enter your password"
                  value={form.confirmPassword}
                  onChange={handleChange}
                />
                {errors.confirmPassword && <p className="xvr-fielderr">{errors.confirmPassword}</p>}
              </div>

              <button type="submit" disabled={loading} className="xvr-submit">
                {loading ? 'Creating account…' : <>Create account <span aria-hidden="true">→</span></>}
              </button>
            </form>

            <p className="xvr-switch">
              Already have an account?{' '}
              <Link to="/login" className="xvr-link" style={{ fontWeight: 700 }}>Sign in</Link>
            </p>
          </div>
        </main>
      </div>
    </div>
  );
}

function LogoMark({ size = 34 }) {
  return (
    <svg className="xvr-logo" width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path d="M16 1.5l12.6 7.25v14.5L16 30.5 3.4 23.25V8.75L16 1.5z" stroke="#2BE37C" strokeWidth="1.8" strokeLinejoin="round" fill="rgba(43,227,124,0.08)" />
      <path d="M10.6 10.6l4 4M17.4 17.4l4 4M21.4 10.6l-4 4M14.6 17.4l-4 4" stroke="#2BE37C" strokeWidth="2" strokeLinecap="round" />
      <circle cx="16" cy="16" r="2.6" fill="#2BE37C" />
    </svg>
  );
}
function EyeIcon({ off }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {off
        ? <path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24M1 1l22 22" />
        : <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 9a3 3 0 100 6 3 3 0 000-6z" />}
    </svg>
  );
}

/* Styles: sirf is page tak mehdood. Fonts Google Fonts se aate hain (internet chahiye). */
const CSS = `

.xvr-page, .xvr-page * { box-sizing: border-box; }
.xvr-page {
  --g: #2BE37C; --g-dim: #123A27; --g-deep: #06281A; --ink: #020403; --mute: #8FA399;
  --sans: 'Space Grotesk', 'Segoe UI', system-ui, sans-serif;
  --mono: 'Space Mono', Consolas, 'Courier New', monospace;
  position: relative; min-height: 100vh; overflow: hidden; color: #fff; font-family: var(--sans);
  background:
    radial-gradient(760px 420px at 18% 52%, rgba(43,227,124,0.14), transparent 65%),
    radial-gradient(520px 360px at 85% 8%, rgba(43,227,124,0.06), transparent 70%),
    var(--ink);
  -webkit-font-smoothing: antialiased;
}
.xvr-page h1, .xvr-page h2, .xvr-page p, .xvr-page ol, .xvr-page ul { margin: 0; padding: 0; }

.xvr-watermark { position: absolute; right: -6%; top: 50%; width: 760px; transform: translateY(-50%); opacity: 0.14; pointer-events: none; }

/* top bar */
.xvr-top { position: relative; z-index: 2; display: flex; align-items: center; justify-content: space-between; padding: 22px 48px; }
.xvr-brand { display: flex; align-items: center; gap: 12px; }
.xvr-logo { filter: drop-shadow(0 0 8px rgba(43,227,124,0.45)); }
.xvr-word { font-size: 25px; font-weight: 700; letter-spacing: -0.02em; display: inline-block; transform: skewX(-8deg); }
.xvr-word b { color: var(--g); font-weight: 700; }
.xvr-ghostbtn {
  font-family: var(--mono); font-weight: 700; font-size: 13px; letter-spacing: 0.16em; text-transform: uppercase;
  color: var(--g); text-decoration: none; padding: 13px 22px; border: 1px solid var(--g); background: transparent;
  transition: background .15s, color .15s;
}
.xvr-ghostbtn:hover { background: var(--g-deep); }

/* body */
.xvr-body { position: relative; z-index: 2; display: flex; align-items: center; justify-content: space-between; gap: 48px; padding: 24px 48px 56px; min-height: calc(100vh - 90px); }
.xvr-hero { display: none; flex: 1 1 56%; min-width: 0; }
@media (min-width: 1000px) { .xvr-hero { display: block; } }
.xvr-kicker { font-family: var(--mono); font-size: 13px; letter-spacing: 0.32em; text-transform: uppercase; color: var(--g); margin-bottom: 26px; }
.xvr-headline { display: flex; flex-direction: column; font-size: clamp(40px, 5.2vw, 84px); line-height: 0.98; font-weight: 700; letter-spacing: -0.025em; text-transform: uppercase; }
.xvr-outline { color: transparent; -webkit-text-stroke: 2px var(--g); }
.xvr-rule { width: 120px; height: 1px; background: var(--g); margin: 30px 0 22px; }
.xvr-with { font-family: var(--sans); font-size: 24px; font-weight: 500; letter-spacing: -0.01em; color: #fff; }
.xvr-sub { font-size: 16.5px; line-height: 1.6; color: var(--mute); max-width: 540px; margin-top: 12px !important; }
.xvr-info { list-style: none; margin-top: 36px !important; max-width: 560px; border-top: 1px solid var(--g-dim); }
.xvr-info li { display: flex; gap: 18px; padding: 13px 0; border-bottom: 1px solid var(--g-dim); font-size: 15.5px; }
.xvr-info span { flex: 0 0 120px; font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: 0.2em; text-transform: uppercase; color: var(--g); padding-top: 3px; }
.xvr-info b { font-weight: 500; color: #fff; }
.xvr-hint { font-family: var(--mono); font-size: 11.5px; letter-spacing: 0.06em; color: #5E7267; margin-top: 7px !important; }

/* card */
.xvr-cardwrap { flex: 1 1 44%; display: flex; justify-content: center; min-width: 0; }
@media (min-width: 1000px) { .xvr-cardwrap { justify-content: flex-end; flex: 0 0 440px; } }
.xvr-card { width: 100%; max-width: 440px; padding: 38px 34px; background: rgba(4,9,6,0.82); border: 1px solid var(--g-dim); box-shadow: 0 0 0 1px rgba(43,227,124,0.04), 0 30px 80px rgba(0,0,0,0.6); backdrop-filter: blur(6px); }
.xvr-title { font-size: 34px; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 8px !important; }
.xvr-desc { font-size: 15px; color: var(--mute); margin-bottom: 30px !important; }
.xvr-group { margin-bottom: 20px; }
.xvr-group label { display: block; font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: 0.2em; text-transform: uppercase; color: var(--mute); margin-bottom: 9px; }
.xvr-row { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 9px; }
.xvr-row label { margin-bottom: 0 !important; }
.xvr-group input {
  width: 100%; padding: 14px 16px; font-size: 15.5px; font-family: var(--sans); color: #fff;
  background: #030705; border: 1px solid var(--g-dim); border-radius: 0; outline: none; transition: border-color .15s, box-shadow .15s;
}
.xvr-group input::placeholder { color: #4D5F56; }
.xvr-group input:focus { border-color: var(--g); box-shadow: 0 0 0 3px rgba(43,227,124,0.14); }
.xvr-group input.xvr-invalid { border-color: #FF5A6A; }
.xvr-group input:-webkit-autofill, .xvr-group input:-webkit-autofill:hover, .xvr-group input:-webkit-autofill:focus {
  -webkit-text-fill-color: #fff; caret-color: #fff; -webkit-box-shadow: 0 0 0 1000px #030705 inset; box-shadow: 0 0 0 1000px #030705 inset; transition: background-color 9999s ease-out 0s;
}
.xvr-eye { position: absolute; right: 8px; top: 50%; transform: translateY(-50%); background: none; border: none; cursor: pointer; padding: 7px; color: var(--mute); display: flex; }
.xvr-eye:hover { color: var(--g); }
.xvr-eye:focus-visible, .xvr-submit:focus-visible, .xvr-link:focus-visible, .xvr-ghostbtn:focus-visible { outline: 2px solid rgba(43,227,124,0.7); outline-offset: 2px; }
.xvr-fielderr { font-size: 13px; color: #FF5A6A; margin-top: 7px !important; }
.xvr-error { font-size: 14px; color: #FF5A6A; background: rgba(255,90,106,0.08); border: 1px solid rgba(255,90,106,0.35); padding: 11px 14px; margin-bottom: 20px; }
.xvr-submit {
  width: 100%; margin-top: 10px; padding: 16px; display: flex; align-items: center; justify-content: center; gap: 10px;
  font-family: var(--mono); font-weight: 700; font-size: 14px; letter-spacing: 0.18em; text-transform: uppercase;
  color: #02110A; background: var(--g); border: 1px solid var(--g); border-radius: 0; cursor: pointer; transition: filter .15s, box-shadow .15s;
}
.xvr-submit:hover:not(:disabled) { filter: brightness(1.08); box-shadow: 0 0 24px rgba(43,227,124,0.35); }
.xvr-submit:disabled { opacity: 0.6; cursor: not-allowed; }
.xvr-link { color: var(--g); text-decoration: none; font-size: 13.5px; }
.xvr-link:hover { text-decoration: underline; }
.xvr-switch { font-size: 14.5px; color: var(--mute); margin-top: 26px !important; }

@media (max-width: 999px) {
  .xvr-top { padding: 18px 20px; }
  .xvr-body { padding: 12px 20px 40px; min-height: auto; }
  .xvr-card { padding: 30px 22px; }
  .xvr-watermark { width: 520px; right: -30%; }
}
`;
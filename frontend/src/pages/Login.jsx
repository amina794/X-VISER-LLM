import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function Login() {
  const navigate = useNavigate();
  const { login } = useAuth();

  const [form, setForm] = useState({ email: '', password: '' });
  const [errors, setErrors] = useState({});
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [apiError, setApiError] = useState('');

  const validate = () => {
    const e = {};
    if (!form.email.trim()) e.email = 'Email is required';
    if (!form.password) e.password = 'Password is required';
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
      await login(form.email, form.password);
      navigate('/dashboard');
    } catch (err) {
      console.error('Login error:', err);
      setApiError(err.message || 'Invalid email or password');
    } finally {
      setLoading(false);
    }
  };

  const STEPS = ['Detect', 'Validate', 'Patch', 'Verify', 'Report'];

  return (
    <div className="xvl-page">
      <style>{CSS}</style>

      {/* Watermark: bada outlined hexagon */}
      <svg className="xvl-watermark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <path d="M16 1.5l12.6 7.25v14.5L16 30.5 3.4 23.25V8.75L16 1.5z" stroke="#2BE37C" strokeWidth="0.35" />
        <path d="M10.5 10.5l11 11M21.5 10.5l-11 11" stroke="#2BE37C" strokeWidth="0.35" />
        <circle cx="16" cy="16" r="3.2" stroke="#2BE37C" strokeWidth="0.35" />
      </svg>

      {/* Top bar */}
      <header className="xvl-top">
        <div className="xvl-brand">
          <LogoMark />
          <span className="xvl-word">X-<b>VISER</b></span>
        </div>
        <Link to="/register" className="xvl-ghostbtn">Create account <span aria-hidden="true">↗</span></Link>
      </header>

      <div className="xvl-body">
        {/* Left: headline */}
        <section className="xvl-hero">
          <p className="xvl-kicker">C/C++ vulnerability detection, validation and repair</p>
          <h1 className="xvl-headline">
            <span>Explainable</span>
            <span>Vulnerability</span>
            <span className="xvl-outline">Intelligence</span>
            <span className="xvl-outline">System</span>
          </h1>
          <div className="xvl-rule" />
          <p className="xvl-with">with Evidence-based Reasoning</p>
          <p className="xvl-sub">
            Every finding is validated by symbolic execution, and every patch carries a trust score.
          </p>
          <ol className="xvl-steps">
            {STEPS.map((s, i) => (
              <li key={s}><em>{String(i + 1).padStart(2, '0')}</em>{s}</li>
            ))}
          </ol>
        </section>

        {/* Right: form */}
        <main className="xvl-cardwrap">
          <div className="xvl-card">
            <h2 className="xvl-title">Sign in</h2>
            <p className="xvl-desc">Use your X-VISER account to continue.</p>

            {apiError && <div className="xvl-error" role="alert">{apiError}</div>}

            <form onSubmit={handleSubmit}>
              <div className="xvl-group">
                <label htmlFor="email">Email address</label>
                <input
                  id="email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  className={errors.email ? 'xvl-invalid' : ''}
                  placeholder="you@example.com"
                  value={form.email}
                  onChange={handleChange}
                />
                {errors.email && <p className="xvl-fielderr">{errors.email}</p>}
              </div>

              <div className="xvl-group">
                <div className="xvl-row">
                  <label htmlFor="password">Password</label>
                  <Link to="/forgot-password" className="xvl-link">Forgot password?</Link>
                </div>
                <div style={{ position: 'relative' }}>
                  <input
                    id="password"
                    name="password"
                    type={showPw ? 'text' : 'password'}
                    autoComplete="current-password"
                    className={errors.password ? 'xvl-invalid' : ''}
                    style={{ paddingRight: 46 }}
                    placeholder="Enter your password"
                    value={form.password}
                    onChange={handleChange}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw(!showPw)}
                    className="xvl-eye"
                    aria-label={showPw ? 'Hide password' : 'Show password'}
                  >
                    <EyeIcon off={showPw} />
                  </button>
                </div>
                {errors.password && <p className="xvl-fielderr">{errors.password}</p>}
              </div>

              <button type="submit" disabled={loading} className="xvl-submit">
                {loading ? 'Signing in…' : <>Sign in <span aria-hidden="true">→</span></>}
              </button>
            </form>

            <p className="xvl-switch">
              Don't have an account?{' '}
              <Link to="/register" className="xvl-link" style={{ fontWeight: 700 }}>Create one free</Link>
            </p>
          </div>
        </main>
      </div>
    </div>
  );
}

/* Logo: hexagon + X + visor lens */
function LogoMark({ size = 34 }) {
  return (
    <svg className="xvl-logo" width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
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

/* Styles: sirf is page tak mehdood. Fonts Google Fonts se aate hain (internet chahiye);
   internet na ho to Segoe UI / Consolas par fallback ho jata hai. */
const CSS = `

.xvl-page, .xvl-page * { box-sizing: border-box; }
.xvl-page {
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
.xvl-page h1, .xvl-page h2, .xvl-page p, .xvl-page ol { margin: 0; padding: 0; }

.xvl-watermark { position: absolute; right: -6%; top: 50%; width: 760px; transform: translateY(-50%); opacity: 0.14; pointer-events: none; }

/* top bar */
.xvl-top { position: relative; z-index: 2; display: flex; align-items: center; justify-content: space-between; padding: 22px 48px; }
.xvl-brand { display: flex; align-items: center; gap: 12px; }
.xvl-logo { filter: drop-shadow(0 0 8px rgba(43,227,124,0.45)); }
.xvl-word { font-size: 25px; font-weight: 700; letter-spacing: -0.02em; display: inline-block; transform: skewX(-8deg); }
.xvl-word b { color: var(--g); font-weight: 700; }
.xvl-ghostbtn {
  font-family: var(--mono); font-weight: 700; font-size: 13px; letter-spacing: 0.16em; text-transform: uppercase;
  color: var(--g); text-decoration: none; padding: 13px 22px; border: 1px solid var(--g); background: transparent;
  transition: background .15s, color .15s;
}
.xvl-ghostbtn:hover { background: var(--g-deep); }

/* body */
.xvl-body { position: relative; z-index: 2; display: flex; align-items: center; justify-content: space-between; gap: 48px; padding: 24px 48px 56px; min-height: calc(100vh - 90px); }
.xvl-hero { display: none; flex: 1 1 56%; min-width: 0; }
@media (min-width: 1000px) { .xvl-hero { display: block; } }
.xvl-kicker { font-family: var(--mono); font-size: 13px; letter-spacing: 0.32em; text-transform: uppercase; color: var(--g); margin-bottom: 26px; }
.xvl-headline { display: flex; flex-direction: column; font-size: clamp(40px, 5.6vw, 92px); line-height: 0.98; font-weight: 700; letter-spacing: -0.025em; text-transform: uppercase; }
.xvl-outline { color: transparent; -webkit-text-stroke: 2px var(--g); }
.xvl-rule { width: 120px; height: 1px; background: var(--g); margin: 30px 0 22px; }
.xvl-with { font-family: var(--sans); font-size: 24px; font-weight: 500; letter-spacing: -0.01em; color: #fff; }
.xvl-sub { font-size: 16.5px; line-height: 1.6; color: var(--mute); max-width: 540px; margin-top: 12px !important; }
.xvl-steps { list-style: none; display: flex; flex-wrap: nowrap; gap: 8px; margin-top: 38px !important; padding: 0; }
.xvl-steps li { display: flex; flex-direction: column; gap: 5px; padding: 10px 14px 12px; border: 1px solid rgba(43,227,124,0.45); background: rgba(43,227,124,0.07); font-family: var(--sans); font-size: clamp(14px, 1.2vw, 18px); font-weight: 700; letter-spacing: 0.03em; text-transform: uppercase; color: #fff; }
.xvl-steps em { font-family: var(--mono); font-style: normal; font-size: 12px; font-weight: 700; letter-spacing: 0.2em; color: var(--g); }

/* card */
.xvl-cardwrap { flex: 1 1 44%; display: flex; justify-content: center; min-width: 0; }
@media (min-width: 1000px) { .xvl-cardwrap { justify-content: flex-end; flex: 0 0 440px; } }
.xvl-card { width: 100%; max-width: 440px; padding: 38px 34px; background: rgba(4,9,6,0.82); border: 1px solid var(--g-dim); box-shadow: 0 0 0 1px rgba(43,227,124,0.04), 0 30px 80px rgba(0,0,0,0.6); backdrop-filter: blur(6px); }
.xvl-title { font-size: 34px; font-weight: 700; letter-spacing: -0.02em; margin-bottom: 8px !important; }
.xvl-desc { font-size: 15px; color: var(--mute); margin-bottom: 30px !important; }
.xvl-group { margin-bottom: 20px; }
.xvl-group label { display: block; font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: 0.2em; text-transform: uppercase; color: var(--mute); margin-bottom: 9px; }
.xvl-row { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 9px; }
.xvl-row label { margin-bottom: 0 !important; }
.xvl-group input {
  width: 100%; padding: 14px 16px; font-size: 15.5px; font-family: var(--sans); color: #fff;
  background: #030705; border: 1px solid var(--g-dim); border-radius: 0; outline: none; transition: border-color .15s, box-shadow .15s;
}
.xvl-group input::placeholder { color: #4D5F56; }
.xvl-group input:focus { border-color: var(--g); box-shadow: 0 0 0 3px rgba(43,227,124,0.14); }
.xvl-group input.xvl-invalid { border-color: #FF5A6A; }
.xvl-group input:-webkit-autofill, .xvl-group input:-webkit-autofill:hover, .xvl-group input:-webkit-autofill:focus {
  -webkit-text-fill-color: #fff; caret-color: #fff; -webkit-box-shadow: 0 0 0 1000px #030705 inset; box-shadow: 0 0 0 1000px #030705 inset; transition: background-color 9999s ease-out 0s;
}
.xvl-eye { position: absolute; right: 8px; top: 50%; transform: translateY(-50%); background: none; border: none; cursor: pointer; padding: 7px; color: var(--mute); display: flex; }
.xvl-eye:hover { color: var(--g); }
.xvl-eye:focus-visible, .xvl-submit:focus-visible, .xvl-link:focus-visible, .xvl-ghostbtn:focus-visible { outline: 2px solid rgba(43,227,124,0.7); outline-offset: 2px; }
.xvl-fielderr { font-size: 13px; color: #FF5A6A; margin-top: 7px !important; }
.xvl-error { font-size: 14px; color: #FF5A6A; background: rgba(255,90,106,0.08); border: 1px solid rgba(255,90,106,0.35); padding: 11px 14px; margin-bottom: 20px; }
.xvl-submit {
  width: 100%; margin-top: 10px; padding: 16px; display: flex; align-items: center; justify-content: center; gap: 10px;
  font-family: var(--mono); font-weight: 700; font-size: 14px; letter-spacing: 0.18em; text-transform: uppercase;
  color: #02110A; background: var(--g); border: 1px solid var(--g); border-radius: 0; cursor: pointer; transition: filter .15s, box-shadow .15s;
}
.xvl-submit:hover:not(:disabled) { filter: brightness(1.08); box-shadow: 0 0 24px rgba(43,227,124,0.35); }
.xvl-submit:disabled { opacity: 0.6; cursor: not-allowed; }
.xvl-link { color: var(--g); text-decoration: none; font-size: 13.5px; }
.xvl-link:hover { text-decoration: underline; }
.xvl-switch { font-size: 14.5px; color: var(--mute); margin-top: 26px !important; }

@media (max-width: 999px) {
  .xvl-top { padding: 18px 20px; }
  .xvl-body { padding: 12px 20px 40px; min-height: auto; }
  .xvl-card { padding: 30px 22px; }
  .xvl-watermark { width: 520px; right: -30%; }
}
`;

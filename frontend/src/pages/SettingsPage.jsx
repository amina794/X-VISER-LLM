import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import api from '../services/api';

const G = '#2BE37C';
const MONO = "'Space Mono', Consolas, 'Courier New', monospace";
const card = { background: '#050A07', border: '1px solid #123A27', borderRadius: 10, padding: '18px 20px', marginBottom: 16, maxWidth: 640 };
const h2 = { fontSize: 14, fontWeight: 700, margin: '0 0 4px', color: '#fff' };
const sub = { fontSize: 12, color: '#8FA399', margin: '0 0 14px' };
const lab = { display: 'block', fontFamily: MONO, fontSize: 10.5, letterSpacing: '0.1em', textTransform: 'uppercase', color: '#8FA399', margin: '12px 0 6px' };
const inp = { width: '100%', boxSizing: 'border-box', background: '#020403', border: '1px solid #123A27', borderRadius: 6, color: '#fff', padding: '9px 11px', fontSize: 13, outline: 'none', fontFamily: 'inherit' };
const inpOff = { ...inp, color: '#8FA399', background: '#030705' };
const btnG = { marginTop: 16, background: 'transparent', color: G, border: `1px solid ${G}`, borderRadius: 6, padding: '8px 18px', fontSize: 12.5, fontWeight: 600, cursor: 'pointer', fontFamily: 'inherit' };
const btnR = { ...btnG, color: '#ff5d6c', border: '1px solid #ff5d6c' };
const msgOk = { marginTop: 12, fontSize: 12, color: G };
const msgErr = { marginTop: 12, fontSize: 12, color: '#ff5d6c' };

function Msg({ m }) {
  if (!m) return null;
  return <div style={m.ok ? msgOk : msgErr}>{m.text}</div>;
}

function SettingsBody({ user }) {
  const navigate = useNavigate();
  const { logout } = useAuth();

  const [profile, setProfile] = useState({ fullName: '', email: '', organization: '', role: '', createdAt: '' });
  const [pMsg, setPMsg] = useState(null);
  const [pBusy, setPBusy] = useState(false);

  const [pw, setPw] = useState({ current: '', next: '', again: '' });
  const [wMsg, setWMsg] = useState(null);
  const [wBusy, setWBusy] = useState(false);

  const [askDelete, setAskDelete] = useState(false);
  const [delPw, setDelPw] = useState('');
  const [dMsg, setDMsg] = useState(null);
  const [dBusy, setDBusy] = useState(false);

  useEffect(() => {
    api.getProfile()
      .then((d) => setProfile({
        fullName: d.fullName || '', email: d.email || '', organization: d.organization || '',
        role: d.role || '', createdAt: d.createdAt || '',
      }))
      .catch(() => setPMsg({ ok: false, text: 'Could not load your profile.' }));
  }, []);

  const since = profile.createdAt ? new Date(profile.createdAt).toLocaleDateString() : '';

  const saveProfile = async () => {
    setPMsg(null);
    const name = profile.fullName.trim();
    if (name.length < 3 || !name.replace(/ /g, '').match(/^[A-Za-z]+$/)) {
      setPMsg({ ok: false, text: 'Full name must be at least 3 letters (letters and spaces only).' });
      return;
    }
    setPBusy(true);
    try {
      await api.updateProfile(name, profile.organization);
      setPMsg({ ok: true, text: 'Profile saved. The page will refresh to show your new name.' });
      setTimeout(() => window.location.reload(), 1000);
    } catch (e) {
      setPMsg({ ok: false, text: e.message || 'Could not save the profile.' });
    } finally {
      setPBusy(false);
    }
  };

  const savePassword = async () => {
    setWMsg(null);
    if (!pw.current || !pw.next) { setWMsg({ ok: false, text: 'Enter your current and new password.' }); return; }
    if (pw.next.length < 8 || !/[A-Z]/.test(pw.next) || !/[a-z]/.test(pw.next) || !/[0-9]/.test(pw.next)) {
      setWMsg({ ok: false, text: 'New password needs at least 8 characters with an uppercase letter, a lowercase letter and a number.' });
      return;
    }
    if (pw.next !== pw.again) { setWMsg({ ok: false, text: 'The new passwords do not match.' }); return; }
    setWBusy(true);
    try {
      await api.changePassword(pw.current, pw.next);
      setPw({ current: '', next: '', again: '' });
      setWMsg({ ok: true, text: 'Password changed.' });
    } catch (e) {
      setWMsg({ ok: false, text: e.message || 'Could not change the password.' });
    } finally {
      setWBusy(false);
    }
  };

  const removeAccount = async () => {
    setDMsg(null);
    if (!delPw) { setDMsg({ ok: false, text: 'Enter your password to confirm.' }); return; }
    setDBusy(true);
    try {
      await api.deleteAccount(delPw);
      logout();
      navigate('/login');
    } catch (e) {
      setDMsg({ ok: false, text: e.message || 'Could not delete the account.' });
      setDBusy(false);
    }
  };

  return (
    <div>
      <div style={card}>
        <h2 style={h2}>Profile</h2>
        <p style={sub}>Your account details. The e-mail address is your sign-in name and cannot be changed.</p>
        <label style={lab}>Full name</label>
        <input style={inp} value={profile.fullName} placeholder="Enter your full name"
          onChange={(e) => setProfile({ ...profile, fullName: e.target.value })} />
        <label style={lab}>E-mail</label>
        <input style={inpOff} value={profile.email} disabled />
        <label style={lab}>Organization</label>
        <input style={inp} value={profile.organization} placeholder="Enter your organization"
          onChange={(e) => setProfile({ ...profile, organization: e.target.value })} />
        <label style={lab}>Role</label>
        <input style={inpOff} value={profile.role} disabled />
        {since && <div style={{ ...sub, marginTop: 12, marginBottom: 0 }}>Member since {since}</div>}
        <button type="button" style={btnG} onClick={saveProfile} disabled={pBusy}>{pBusy ? 'Saving...' : 'Save changes'}</button>
        <Msg m={pMsg} />
      </div>
      <div style={card}>
        <h2 style={h2}>Change password</h2>
        <p style={sub}>Use at least 8 characters with an uppercase letter, a lowercase letter and a number.</p>
        <label style={lab}>Current password</label>
        <input style={inp} type="password" value={pw.current} autoComplete="current-password"
          onChange={(e) => setPw({ ...pw, current: e.target.value })} />
        <label style={lab}>New password</label>
        <input style={inp} type="password" value={pw.next} autoComplete="new-password"
          onChange={(e) => setPw({ ...pw, next: e.target.value })} />
        <label style={lab}>Repeat new password</label>
        <input style={inp} type="password" value={pw.again} autoComplete="new-password"
          onChange={(e) => setPw({ ...pw, again: e.target.value })} />
        <button type="button" style={btnG} onClick={savePassword} disabled={wBusy}>{wBusy ? 'Saving...' : 'Update password'}</button>
        <Msg m={wMsg} />
      </div>

      <div style={{ ...card, borderColor: '#4a1d24' }}>
        <h2 style={h2}>Delete account</h2>
        <p style={sub}>This removes your account and you will be signed out. It cannot be undone.</p>
        {!askDelete ? (
          <button type="button" style={{ ...btnR, marginTop: 0 }} onClick={() => setAskDelete(true)}>Delete my account</button>
        ) : (
          <div>
            <label style={lab}>Enter your password to confirm</label>
            <input style={inp} type="password" value={delPw} autoComplete="current-password"
              onChange={(e) => setDelPw(e.target.value)} />
            <button type="button" style={btnR} onClick={removeAccount} disabled={dBusy}>{dBusy ? 'Deleting...' : 'Delete permanently'}</button>
            <button type="button" style={{ ...btnG, marginLeft: 10 }} onClick={() => { setAskDelete(false); setDelPw(''); setDMsg(null); }}>Cancel</button>
          </div>
        )}
        <Msg m={dMsg} />
      </div>
    </div>
  );
}

const XVS_CSS = `
.xvs-head { margin-bottom: 22px; }
.xvs-eyebrow { font-family: var(--mono, 'Space Mono', monospace); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g, #2BE37C); }
.xvs-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; color: #fff; }
.xvs-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g, #2BE37C); }
.xvs-rule { width: 120px; height: 2px; background: var(--g, #2BE37C); margin-top: 14px; }
.xvs-sub { color: var(--mute, #8FA399); font-size: 13.5px; margin-top: 12px !important; max-width: 860px; line-height: 1.55; }
.xvs div[style*="border-radius: 10px"] { transition: border-color .2s, box-shadow .2s, transform .2s; }
.xvs div[style*="border-radius: 10px"]:hover { border-color: #2BE37C !important; box-shadow: 0 0 0 1px rgba(43,227,124,.25), 0 8px 28px rgba(43,227,124,.12); transform: translateY(-2px); }
.xvs div[style*="border-radius: 10px"]:has(button[style*="255, 93, 108"]):hover { border-color: #ff5d6c !important; box-shadow: 0 0 0 1px rgba(255,93,108,.25), 0 8px 28px rgba(255,93,108,.12); }
.xvs input { transition: border-color .2s, box-shadow .2s; }
.xvs input:hover:not(:disabled):not([readonly]) { border-color: #1d6b46 !important; }
.xvs input:focus { border-color: #2BE37C !important; box-shadow: 0 0 0 3px rgba(43,227,124,.15); }
.xvs button { transition: background .2s, box-shadow .2s, transform .15s; }
.xvs button:hover:not(:disabled) { background: rgba(43,227,124,.14) !important; box-shadow: 0 0 14px rgba(43,227,124,.35); transform: translateY(-1px); }
.xvs button[style*="255, 93, 108"]:hover:not(:disabled) { background: rgba(255,93,108,.14) !important; box-shadow: 0 0 14px rgba(255,93,108,.35); }
`;

export default function SettingsPage(props) {
  return (
    <div className="xvs">
      <style>{XVS_CSS}</style>
      <div className="xvs-head">
        <div className="xvs-eyebrow">Account</div>
        <h1 className="xvs-title">Profile and <span>Settings</span></h1>
        <div className="xvs-rule" />
        <p className="xvs-sub">Manage your account details, change your password or remove your account</p>
      </div>
      <SettingsBody {...props} />
    </div>
  );
}
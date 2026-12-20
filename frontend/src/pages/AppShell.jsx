/* Har page ke liye line-icon (id ke hisaab se) */
const NAV_ICONS = {
  dashboard: <><rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" /><rect x="3" y="14" width="7" height="7" /><rect x="14" y="14" width="7" height="7" /></>,
  scan: <path d="M12 16V4M7 9l5-5 5 5M4 20h16" />,
  progress: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
  results: <><circle cx="6" cy="6" r="2.5" /><circle cx="18" cy="8" r="2.5" /><circle cx="12" cy="18" r="2.5" /><path d="M8 7l8 1M7 8l4 8M17 10l-4 6" /></>,
  validation: <><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" /><path d="M8.5 12l2.5 2.5 4.5-5" /></>,
  patch: <path d="M13 2L4 14h7l-1 8 9-12h-7z" />,
  ffipn: <><path d="M9 3h6M10 3v6L5 19a2 2 0 002 3h10a2 2 0 002-3l-5-10V3" /><path d="M8 15h8" /></>,
  reports: <><path d="M6 2h9l5 5v15H6z" /><path d="M14 2v6h6M9 13h6M9 17h6" /></>,
  evaluation: <path d="M4 20V10M10 20V4M16 20v-7M22 20H2" />,
  settings: <><circle cx="12" cy="12" r="3" /><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3h0a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5h0a1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8v0a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z" /></>,
};

export function NavIcon({ id, size = 16 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {NAV_ICONS[id] || NAV_ICONS.dashboard}
    </svg>
  );
}

function LogoMark({ size = 30 }) {
  return (
    <svg className="xvs-logo" width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path d="M16 1.5l12.6 7.25v14.5L16 30.5 3.4 23.25V8.75L16 1.5z" stroke="#2BE37C" strokeWidth="1.8" strokeLinejoin="round" fill="rgba(43,227,124,0.08)" />
      <path d="M10.6 10.6l4 4M17.4 17.4l4 4M21.4 10.6l-4 4M14.6 17.4l-4 4" stroke="#2BE37C" strokeWidth="2" strokeLinecap="round" />
      <circle cx="16" cy="16" r="2.6" fill="#2BE37C" />
    </svg>
  );
}

export default function AppShell({ navItems, active, title, collapsed, onToggle, onSelect, user, onLogout, children }) {
  const name = user?.fullName || 'User';
  return (
    <div className="xvs-root">
      <style>{CSS}</style>

      <aside id="app-sidebar" className={'xvs-side' + (collapsed ? ' xvs-collapsed' : '')}>
        <div className="xvs-brandrow">
          <LogoMark />
          {!collapsed && <span className="xvs-word">X-<b>VISER</b></span>}
          <button type="button" className="xvs-toggle" onClick={onToggle} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" style={{ transform: collapsed ? 'rotate(180deg)' : 'none' }}>
              <path d="M15 18l-6-6 6-6" />
            </svg>
          </button>
        </div>

        <nav className="xvs-nav">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              title={collapsed ? item.label : undefined}
              onClick={() => onSelect(item.id)}
              className={'xvs-navitem' + (active === item.id ? ' on' : '')}
            >
              <NavIcon id={item.id} />
              {!collapsed && <span>{item.label}</span>}
            </button>
          ))}
        </nav>

        <div className="xvs-userbox">
          <div className="xvs-userrow">
            <div className="xvs-avatar">{name[0].toUpperCase()}</div>
            {!collapsed && (
              <div className="xvs-usertext">
                <div className="xvs-username">{name}</div>
                <div className="xvs-userrole">Security Analyst</div>
              </div>
            )}
          </div>
          <button type="button" className="xvs-navitem xvs-signout" onClick={onLogout} title={collapsed ? 'Sign out' : undefined}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9" />
            </svg>
            {!collapsed && <span>Sign out</span>}
          </button>
        </div>
      </aside>

      <div className="xvs-col">
        <header id="app-header" className="xvs-header">
          <div className="xvs-crumb"><span>X-VISER</span><i>/</i><b>{title}</b></div>
          <div className="xvs-avatar xvs-avatar-sm" title={name}>{name[0].toUpperCase()}</div>
        </header>
        <main id="app-main" className="xvs-main">{children}</main>
      </div>
    </div>
  );
}

/* Fonts Google Fonts se aate hain (internet chahiye); warna Segoe UI / Consolas par fallback. */
const CSS = `

.xvs-root, .xvs-root * { box-sizing: border-box; }
.xvs-root {
  --g: #2BE37C; --g-dim: #123A27; --g-deep: #06281A; --ink: #020403; --panel: #050A07; --mute: #8FA399;
  --sans: 'Space Grotesk', 'Segoe UI', system-ui, sans-serif;
  --mono: 'Space Mono', Consolas, 'Courier New', monospace;
  display: flex; min-height: 100vh; background: var(--ink); color: #fff; font-family: var(--sans);
  -webkit-font-smoothing: antialiased;
}
.xvs-side { width: 224px; flex-shrink: 0; background: #030705; border-right: 1px solid var(--g-dim); display: flex; flex-direction: column; position: sticky; top: 0; height: 100vh; overflow: hidden; transition: width .2s; }
.xvs-side.xvs-collapsed { width: 68px; }
.xvs-brandrow { height: 56px; display: flex; align-items: center; gap: 10px; padding: 0 18px; border-bottom: 1px solid var(--g-dim); }
.xvs-collapsed .xvs-brandrow { padding: 0; justify-content: center; flex-direction: column; gap: 4px; height: 76px; }
.xvs-logo { flex: none; filter: drop-shadow(0 0 8px rgba(43,227,124,0.4)); }
.xvs-word { font-size: 19px; font-weight: 700; letter-spacing: -0.02em; display: inline-block; transform: skewX(-8deg); white-space: nowrap; }
.xvs-word b { color: var(--g); font-weight: 700; }
.xvs-toggle { margin-left: auto; background: none; border: none; color: var(--mute); cursor: pointer; padding: 6px; display: flex; }
.xvs-collapsed .xvs-toggle { margin-left: 0; }
.xvs-toggle:hover { color: var(--g); }
.xvs-nav { flex: 1; padding: 14px 0; overflow-y: auto; }
.xvs-navitem { width: 100%; display: flex; align-items: center; gap: 10px; padding: 9px 18px; background: transparent; border: none; border-left: 3px solid transparent; color: var(--mute); font-family: var(--sans); font-size: 13.5px; font-weight: 500; cursor: pointer; text-align: left; white-space: nowrap; transition: color .15s, background .15s; }
.xvs-collapsed .xvs-navitem { justify-content: center; padding: 12px 0; }
.xvs-navitem:hover { color: #fff; background: rgba(43,227,124,0.04); }
.xvs-navitem.on { color: #fff; background: rgba(43,227,124,0.08); border-left-color: var(--g); }
.xvs-navitem.on svg { color: var(--g); }
.xvs-navitem:focus-visible, .xvs-toggle:focus-visible { outline: 2px solid rgba(43,227,124,0.7); outline-offset: -2px; }
.xvs-userbox { border-top: 1px solid var(--g-dim); padding: 14px 0 10px; }
.xvs-userrow { display: flex; align-items: center; gap: 10px; padding: 0 20px 8px; }
.xvs-collapsed .xvs-userrow { justify-content: center; padding: 0 0 8px; }
.xvs-avatar { width: 34px; height: 34px; flex: none; border-radius: 50%; border: 1px solid rgba(43,227,124,0.5); background: rgba(43,227,124,0.1); color: var(--g); font-weight: 700; display: flex; align-items: center; justify-content: center; }
.xvs-avatar-sm { width: 32px; height: 32px; font-size: 13px; }
.xvs-usertext { min-width: 0; }
.xvs-username { font-size: 13px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.xvs-userrole { font-size: 11px; color: var(--mute); }
.xvs-signout { padding-top: 9px; padding-bottom: 9px; }

.xvs-col { flex: 1; min-width: 0; position: relative; }
.xvs-col::before { content: ''; position: absolute; inset: 0 0 auto 0; height: 460px; background: radial-gradient(800px 360px at 20% 0%, rgba(43,227,124,0.10), transparent 70%); pointer-events: none; }
.xvs-header { position: sticky; top: 0; z-index: 10; height: 48px; display: flex; align-items: center; justify-content: space-between; padding: 0 28px; border-bottom: 1px solid var(--g-dim); background: rgba(2,4,3,0.88); backdrop-filter: blur(6px); }
.xvs-crumb { font-family: var(--mono); font-size: 11px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--mute); display: flex; gap: 10px; align-items: center; }
.xvs-crumb i { font-style: normal; color: #3d5246; }
.xvs-crumb b { color: #fff; font-weight: 700; }
.xvs-main { position: relative; padding: 24px 28px 48px; max-width: 1240px; }
`;
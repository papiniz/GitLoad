import React, { useEffect, useState } from 'react';
import {
  KeyRound,
  LogOut,
  RefreshCw,
  Download,
  Globe,
  ShieldCheck,
  Terminal,
  CheckCircle2
} from 'lucide-react';
import { onEvent, rpc } from '../bridge/api';
import type { Lang } from '../i18n';

interface Props {
  lang: Lang;
  onLangChange: (l: Lang) => void;
  account: { connected: boolean; expired?: boolean; login?: string; scopes?: string[]; organizations?: string[] } | null;
  onAccountChanged: () => void;
  version: string;
}

interface UpdateInfo {
  ok: boolean;
  offline: boolean;
  update_available: boolean;
  installed_version: string;
  error: string;
  latest: {
    tag_name: string;
    version: string;
    published_at: string;
    body_notes: string;
    html_url: string;
    installer_size: number;
  };
}

export const SettingsView: React.FC<Props> = ({ lang, onLangChange, account, onAccountChanged, version }) => {
  const [tokenInput, setTokenInput] = useState('');
  const [clientId, setClientId] = useState('');
  const [ownerSetting, setOwnerSetting] = useState('');
  const [channel, setChannel] = useState('stable');
  const [certDefault, setCertDefault] = useState('manual_review');
  const [deviceInfo, setDeviceInfo] = useState<{ user_code: string; verification_uri: string } | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [logs, setLogs] = useState<Array<{ timestamp: string; level: string; category: string; message: string }>>([]);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  useEffect(() => {
    rpc<Record<string, string>>('settings.get').then((s) => {
      setClientId(s.oauth_client_id || '');
      setOwnerSetting(s.official_repo_owner || '');
      setChannel(s.update_channel || 'stable');
      setCertDefault(s.default_cert_mode || 'manual_review');
    }).catch(() => {});
    rpc<typeof logs>('diagnostics.logs').then(setLogs).catch(() => {});
    const off = onEvent('device_flow_complete', (d) => {
      const res = d as { ok: boolean; error?: string };
      setDeviceInfo(null);
      if (res.ok) { setMsg('Connected via GitHub OAuth Device Flow.'); onAccountChanged(); }
      else setErr(res.error || 'Device flow failed.');
    });
    return off;
  }, [onAccountChanged]);

  const connectGcm = async () => {
    setErr(''); setMsg('');
    try {
      await rpc('auth.connect_gcm');
      setMsg('Connected via local Git Credential Manager.');
      onAccountChanged();
    } catch (e) { setErr((e as Error).message); }
  };

  const connectToken = async () => {
    setErr(''); setMsg('');
    const tok = tokenInput;
    setTokenInput('');
    try {
      await rpc('auth.connect_token', { token: tok });
      setMsg('Token stored securely in Windows Credential Manager.');
      onAccountChanged();
    } catch (e) { setErr((e as Error).message); }
  };

  const startDeviceFlow = async () => {
    setErr(''); setMsg('');
    try {
      const res = await rpc<{ user_code: string; verification_uri: string }>('auth.device_start', { client_id: clientId });
      setDeviceInfo(res);
      rpc('shell.open_url', { url: res.verification_uri });
    } catch (e) { setErr((e as Error).message); }
  };

  const disconnect = async () => {
    await rpc('auth.disconnect');
    setMsg('Disconnected.');
    onAccountChanged();
  };

  const saveSettings = async (patch: Record<string, string>) => {
    await rpc('settings.update', patch);
    setMsg('Settings saved.');
  };

  const checkUpdates = async () => {
    setErr('');
    const res = await rpc<UpdateInfo>('updater.check', { include_prerelease: channel === 'prerelease' });
    setUpdateInfo(res);
  };

  const installUpdate = async () => {
    setErr('');
    try { await rpc('updater.install'); } catch (e) { setErr((e as Error).message); }
  };

  return (
    <div className="flex flex-col gap-4 max-w-[1160px]">
      <div>
        <h1 className="font-display text-[18px] font-semibold m-0">Settings</h1>
        <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 mb-0">
          GitHub authentication, preferences, signed updates, and diagnostics.
        </p>
      </div>

      {err && <div className="gl-alert gl-alert-danger">{err}</div>}
      {msg && <div className="gl-alert gl-alert-success"><CheckCircle2 size={14} />{msg}</div>}

      <section className="gl-surface p-4 flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <KeyRound size={15} className="text-[var(--accent)]" /> GitHub Authentication
          </div>
          <span className={`gl-badge ${account?.connected ? 'gl-badge-success' : ''}`}>
            {account?.connected ? `Connected: ${account.login}` : 'Not connected'}
          </span>
        </div>

        {account?.connected ? (
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div className="flex flex-col gap-1 text-[12px] text-[var(--text-secondary)]">
              <div>Scopes: <span className="font-mono-ui text-[var(--text-primary)]">{account.scopes?.join(', ') || 'standard'}</span></div>
              <div>Organizations: <span className="font-mono-ui text-[var(--text-primary)]">{account.organizations?.join(', ') || 'none'}</span></div>
            </div>
            <button className="gl-btn gl-btn-danger" onClick={disconnect}><LogOut size={13} /> Disconnect</button>
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            <div className="flex items-center gap-2 flex-wrap">
              <button className="gl-btn gl-btn-primary" onClick={connectGcm}>Connect via Git Credential Manager</button>
              <button className="gl-btn" onClick={startDeviceFlow}>OAuth Device Flow</button>
              <input className="gl-input font-mono-ui w-[220px]" placeholder="OAuth App Client ID" value={clientId} onChange={(e) => setClientId(e.target.value)} />
              <button className="gl-btn gl-btn-sm" onClick={() => saveSettings({ oauth_client_id: clientId })}>Save</button>
            </div>
            {deviceInfo && (
              <div className="gl-alert gl-alert-info">
                Enter code <strong className="font-mono-ui">{deviceInfo.user_code}</strong> at {deviceInfo.verification_uri}
              </div>
            )}
            <div className="flex items-center gap-2 flex-wrap">
              <input
                type="password"
                className="gl-input font-mono-ui flex-1 min-w-[260px]"
                placeholder="Personal Access Token (stored in Windows Credential Manager)"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
              />
              <button className="gl-btn" onClick={connectToken} disabled={!tokenInput.trim()}>Connect Token</button>
            </div>
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="gl-surface p-4 flex flex-col gap-3">
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <Globe size={15} className="text-[var(--accent)]" /> Preferences
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[12.5px] text-[var(--text-secondary)]">Language</span>
            <select className="gl-select" value={lang} onChange={(e) => { const l = e.target.value as Lang; onLangChange(l); saveSettings({ language: l }); }}>
              <option value="en">English</option>
              <option value="tr">Türkçe</option>
              <option value="de">Deutsch</option>
            </select>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[12.5px] text-[var(--text-secondary)]">Default Certificate Filter</span>
            <select className="gl-select" value={certDefault} onChange={(e) => { setCertDefault(e.target.value); saveSettings({ default_cert_mode: e.target.value }); }}>
              <option value="manual_review">Manual review</option>
              <option value="include_all">Include all</option>
              <option value="exclude_private_keys_only">Exclude private keys only</option>
              <option value="exclude_signing_certs">Exclude signing certs</option>
              <option value="exclude_cert_bundles">Exclude cert bundles</option>
              <option value="exclude_all">Exclude all</option>
            </select>
          </div>
        </section>

        <section className="gl-surface p-4 flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-[13px] font-semibold">
              <ShieldCheck size={15} className="text-[var(--accent)]" /> Releases &amp; Updates
            </div>
            <span className="font-mono-ui text-[12px] text-[var(--text-muted)]">v{version}</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[12.5px] text-[var(--text-secondary)]">Channel</span>
            <select className="gl-select" value={channel} onChange={(e) => { setChannel(e.target.value); saveSettings({ update_channel: e.target.value }); }}>
              <option value="stable">Stable</option>
              <option value="prerelease">Pre-release</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <input className="gl-input font-mono-ui flex-1" placeholder="Owner (e.g. papiniz)" value={ownerSetting} onChange={(e) => setOwnerSetting(e.target.value)} />
            <button className="gl-btn gl-btn-sm" onClick={() => saveSettings({ official_repo_owner: ownerSetting })}>Save</button>
            <button className="gl-btn gl-btn-primary" onClick={checkUpdates}><RefreshCw size={13} /> Check</button>
          </div>
          {updateInfo && (
            <div className={`gl-alert ${updateInfo.update_available ? 'gl-alert-info' : 'gl-alert-success'} justify-between`}>
              <span>
                {updateInfo.update_available
                  ? `Update available: ${updateInfo.latest.tag_name}`
                  : updateInfo.offline ? 'GitHub unreachable (offline).' : (updateInfo.error || 'Up to date.')}
              </span>
              {updateInfo.update_available && (
                <button className="gl-btn gl-btn-sm gl-btn-primary" onClick={installUpdate}><Download size={12} /> Install</button>
              )}
            </div>
          )}
        </section>
      </div>

      <section className="gl-surface overflow-hidden">
        <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between">
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <Terminal size={14} className="text-[var(--text-muted)]" /> Diagnostics Log (Secrets Redacted)
          </div>
          <button className="gl-btn gl-btn-sm" onClick={() => rpc<typeof logs>('diagnostics.logs').then(setLogs)}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
        <div className="gl-diff max-h-[200px] border-0 rounded-none selectable">
          {logs.map((l, i) => (
            <div key={i} className="gl-diff-line ctx">
              <span className="text-[var(--text-muted)] mr-2">{l.timestamp}</span>
              <span className="mr-2" style={{ color: l.level === 'ERROR' ? '#fca5a5' : l.level === 'WARN' ? '#fcd34d' : '#93c5fd' }}>
                [{l.level}]
              </span>
              <span>[{l.category}] {l.message}</span>
            </div>
          ))}
        </div>
      </section>

      <div className="text-[11.5px] text-[var(--text-muted)]">
        GitLoad v{version} — developed by papiniz
      </div>
    </div>
  );
};

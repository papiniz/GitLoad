import React, { useEffect, useState } from 'react';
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
      setMsg('Connected via local Git Credential Manager (stored in Windows Credential Manager).');
      onAccountChanged();
    } catch (e) { setErr((e as Error).message); }
  };

  const connectToken = async () => {
    setErr(''); setMsg('');
    const t = tokenInput;
    setTokenInput(''); // immediately clear from UI memory
    try {
      await rpc('auth.connect_token', { token: t });
      setMsg('Connected and stored securely in Windows Credential Manager.');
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
    try {
      await rpc('updater.install');
    } catch (e) { setErr((e as Error).message); }
  };

  return (
    <div className="col" style={{ gap: 12 }}>
      {err && <div className="alert alert-danger">{err}</div>}
      {msg && <div className="alert alert-success">{msg}</div>}

      <div className="panel">
        <div className="row-between" style={{ marginBottom: 8 }}>
          <div className="panel-title">GitHub Account Authentication</div>
          <span className={`badge ${account?.connected ? 'badge-success' : ''}`}>
            {account?.connected ? `Connected: ${account.login}` : 'Not connected'}
          </span>
        </div>

        {account?.connected ? (
          <div className="col">
            <div className="muted">Scopes: <span className="mono">{account.scopes?.join(', ') || 'standard'}</span></div>
            <div className="muted">Organizations: <span className="mono">{account.organizations?.join(', ') || 'none'}</span></div>
            <div><button className="btn btn-danger" onClick={disconnect}>Disconnect</button></div>
          </div>
        ) : (
          <div className="col" style={{ gap: 10 }}>
            <div className="row">
              <button className="btn btn-primary" onClick={connectGcm}>Connect via Local Git Credential Manager</button>
              <button className="btn" onClick={startDeviceFlow}>Start OAuth Device Flow</button>
              <input className="input mono" placeholder="OAuth Client ID (for Device Flow)" value={clientId} onChange={(e) => setClientId(e.target.value)} style={{ width: 240 }} />
              <button className="btn btn-sm" onClick={() => saveSettings({ oauth_client_id: clientId })}>Save Client ID</button>
            </div>
            {deviceInfo && (
              <div className="alert alert-info">
                Enter code <strong className="mono">{deviceInfo.user_code}</strong> at <span className="mono">{deviceInfo.verification_uri}</span>. Waiting for authorization...
              </div>
            )}
            <div className="row">
              <input
                type="password"
                className="input mono"
                placeholder="Or enter GitHub Personal Access Token (stored in Windows Credential Manager)"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                style={{ width: 420 }}
              />
              <button className="btn" onClick={connectToken} disabled={!tokenInput.trim()}>Connect Token</button>
            </div>
          </div>
        )}
      </div>

      <div className="grid-2">
        <div className="panel">
          <div className="panel-title" style={{ marginBottom: 8 }}>Preferences</div>
          <div className="col">
            <div className="row-between">
              <span>Language</span>
              <select className="select" value={lang} onChange={(e) => { const l = e.target.value as Lang; onLangChange(l); saveSettings({ language: l }); }}>
                <option value="en">English</option>
                <option value="tr">Türkçe</option>
                <option value="de">Deutsch</option>
              </select>
            </div>
            <div className="row-between">
              <span>Default Certificate Filter</span>
              <select className="select" value={certDefault} onChange={(e) => { setCertDefault(e.target.value); saveSettings({ default_cert_mode: e.target.value }); }}>
                <option value="manual_review">Manual review</option>
                <option value="include_all">Include all</option>
                <option value="exclude_private_keys_only">Exclude private keys only</option>
                <option value="exclude_signing_certs">Exclude signing certs</option>
                <option value="exclude_cert_bundles">Exclude cert bundles</option>
                <option value="exclude_all">Exclude all</option>
              </select>
            </div>
          </div>
        </div>

        <div className="panel">
          <div className="panel-title" style={{ marginBottom: 8 }}>GitHub Releases Auto-Updater</div>
          <div className="col">
            <div className="row-between">
              <span>Installed Version</span>
              <span className="mono">v{version}</span>
            </div>
            <div className="row-between">
              <span>Update Channel</span>
              <select className="select" value={channel} onChange={(e) => { setChannel(e.target.value); saveSettings({ update_channel: e.target.value }); }}>
                <option value="stable">Stable</option>
                <option value="prerelease">Pre-release</option>
              </select>
            </div>
            <div className="row">
              <input className="input mono" placeholder="Official repo owner (e.g. papiniz)" value={ownerSetting} onChange={(e) => setOwnerSetting(e.target.value)} style={{ flex: 1 }} />
              <button className="btn btn-sm" onClick={() => saveSettings({ official_repo_owner: ownerSetting })}>Save</button>
              <button className="btn btn-accent" onClick={checkUpdates}>Check Updates</button>
            </div>
            {updateInfo && (
              <div className={`alert ${updateInfo.update_available ? 'alert-info' : 'alert-success'}`} style={{ marginBottom: 0 }}>
                {updateInfo.update_available
                  ? `Update available: ${updateInfo.latest.tag_name}`
                  : updateInfo.offline ? 'GitHub unreachable (offline).' : (updateInfo.error || 'You are on the latest version.')}
                {updateInfo.update_available && (
                  <button className="btn btn-sm btn-primary" style={{ marginLeft: 10 }} onClick={installUpdate}>
                    Update Now
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="row-between" style={{ marginBottom: 8 }}>
          <div className="panel-title">Diagnostics Log (Secrets Redacted)</div>
          <button className="btn btn-sm" onClick={() => rpc<typeof logs>('diagnostics.logs').then(setLogs)}>Refresh</button>
        </div>
        <div className="diff-container" style={{ maxHeight: 200 }}>
          {logs.map((l, i) => (
            <div key={i} className="diff-line ctx">
              <span className="dim" style={{ marginRight: 8 }}>{l.timestamp}</span>
              <span style={{ marginRight: 8, color: l.level === 'ERROR' ? '#ff7b72' : l.level === 'WARN' ? '#e3b341' : '#79c0ff' }}>[{l.level}]</span>
              <span>[{l.category}] {l.message}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="panel">
        <div className="muted">GitLoad v{version} — Developer: papiniz — Attribution: <strong>papiniz also here</strong></div>
      </div>
    </div>
  );
};

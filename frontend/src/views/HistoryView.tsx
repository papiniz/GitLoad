import React, { useEffect, useState } from 'react';
import { formatBytes, rpc } from '../bridge/api';

interface HistoryItem {
  id: number;
  owner: string;
  repo: string;
  branch: string;
  commit_sha: string;
  commit_url: string;
  commit_message: string;
  upload_mode: string;
  timestamp: string;
  files_added: number;
  files_modified: number;
  files_removed: number;
  files_excluded: number;
  security_changes: number;
  final_size: number;
  status: string;
}

export const HistoryView: React.FC = () => {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [selected, setSelected] = useState<HistoryItem | null>(null);

  const load = async () => {
    try {
      const list = await rpc<HistoryItem[]>('history.list', { limit: 200 });
      setItems(list);
    } catch {}
  };

  useEffect(() => { load(); }, []);

  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="panel">
        <div className="row-between">
          <div className="panel-title">Publishing History ({items.length})</div>
          <button className="btn btn-sm" onClick={load}>Refresh</button>
        </div>
      </div>

      <div className="panel">
        {items.length === 0 ? (
          <div className="muted">No publishing operations recorded yet.</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Date</th>
                <th>Repository</th>
                <th>Branch</th>
                <th>Mode</th>
                <th>Commit</th>
                <th>Added / Mod / Rem / Excl</th>
                <th>Security</th>
                <th>Size</th>
                <th>Status</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {items.map((h) => (
                <tr key={h.id} onClick={() => setSelected(h)} style={{ cursor: 'pointer' }}>
                  <td className="muted">{h.timestamp.replace('T', ' ').replace('Z', '')}</td>
                  <td className="mono">{h.owner}/{h.repo}</td>
                  <td className="mono muted">{h.branch}</td>
                  <td className="muted">{h.upload_mode}</td>
                  <td className="mono">{h.commit_sha?.slice(0, 7)}</td>
                  <td className="muted">{h.files_added} / {h.files_modified} / {h.files_removed} / {h.files_excluded}</td>
                  <td><span className="badge badge-accent">{h.security_changes}</span></td>
                  <td className="muted">{formatBytes(h.final_size)}</td>
                  <td><span className={`badge ${h.status === 'success' ? 'badge-success' : 'badge-danger'}`}>{h.status}</span></td>
                  <td>
                    {h.commit_url && (
                      <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); rpc('shell.open_url', { url: h.commit_url }); }}>
                        GitHub
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="panel">
          <div className="panel-title">Operation Details</div>
          <div className="muted" style={{ marginTop: 6 }}>
            Message: <span style={{ color: '#e6edf3' }}>{selected.commit_message}</span>
          </div>
          <div className="mono muted" style={{ marginTop: 4 }}>SHA: {selected.commit_sha}</div>
        </div>
      )}
    </div>
  );
};

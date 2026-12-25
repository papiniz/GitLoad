import React, { useEffect, useState } from 'react';
import { RefreshCw, ExternalLink, History } from 'lucide-react';
import { formatBytes, rpc } from '../bridge/api';
import { EmptyState } from '../components/ui/EmptyState';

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
    <div className="flex flex-col gap-4 max-w-[1280px]">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-display text-[18px] font-semibold m-0">Upload History</h1>
          <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 mb-0">
            Local SQLite log of verified GitHub publishing operations.
          </p>
        </div>
        <button className="gl-btn" onClick={load}><RefreshCw size={13} /> Refresh</button>
      </div>

      <div className="gl-surface overflow-hidden">
        {items.length === 0 ? (
          <EmptyState
            icon={<History size={18} />}
            title="No publishing history"
            description="Completed uploads will appear here with commit metadata and security actions."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="gl-table">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Repository</th>
                  <th>Branch</th>
                  <th>Mode</th>
                  <th>Commit</th>
                  <th>+ / ~ / - / Excl</th>
                  <th>Sanitized</th>
                  <th>Size</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {items.map((h) => (
                  <tr
                    key={h.id}
                    data-selected={selected?.id === h.id ? 'true' : undefined}
                    onClick={() => setSelected(h)}
                    className="cursor-pointer"
                  >
                    <td className="text-[var(--text-muted)] text-[11.5px]">{h.timestamp.replace('T', ' ').slice(0, 16)}</td>
                    <td className="font-mono-ui">{h.owner}/{h.repo}</td>
                    <td className="font-mono-ui text-[var(--text-muted)]">{h.branch}</td>
                    <td className="text-[var(--text-secondary)] text-[11.5px]">{h.upload_mode.replace(/_/g, ' ')}</td>
                    <td className="font-mono-ui text-[var(--text-secondary)]">{h.commit_sha?.slice(0, 7)}</td>
                    <td className="font-mono-ui text-[11.5px] text-[var(--text-muted)]">{h.files_added} / {h.files_modified} / {h.files_removed} / {h.files_excluded}</td>
                    <td><span className="gl-badge gl-badge-accent">{h.security_changes}</span></td>
                    <td className="font-mono-ui text-[11.5px] text-[var(--text-muted)]">{formatBytes(h.final_size)}</td>
                    <td><span className={`gl-badge ${h.status === 'success' ? 'gl-badge-success' : 'gl-badge-danger'}`}>{h.status}</span></td>
                    <td>
                      {h.commit_url && (
                        <button className="gl-btn gl-btn-sm" onClick={(e) => { e.stopPropagation(); rpc('shell.open_url', { url: h.commit_url }); }}>
                          <ExternalLink size={12} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selected && (
        <div className="gl-surface p-4 flex flex-col gap-1">
          <div className="text-[12.5px] font-semibold">Selected Operation</div>
          <div className="text-[12.5px] text-[var(--text-primary)]">{selected.commit_message}</div>
          <div className="font-mono-ui text-[11.5px] text-[var(--text-muted)] selectable">SHA: {selected.commit_sha}</div>
        </div>
      )}
    </div>
  );
};

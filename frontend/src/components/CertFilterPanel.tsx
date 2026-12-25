import React from 'react';
import { ShieldAlert, KeyRound, Lock, FileKey } from 'lucide-react';
import { formatBytes } from '../bridge/api';

export interface CertFinding {
  id: string;
  repo_path: string;
  extension: string;
  size_bytes: number;
  category: string;
  contains_private_key: boolean;
  detected_by_content: boolean;
  detected_by_extension: boolean;
  detected_format?: string;
  encryption_status?: string;
  content_readable?: boolean;
  severity: string;
  reason: string;
  warning: string;
  decision: string;
}

export interface CertSummary {
  detected_certificate_files: number;
  detected_private_key_files: number;
  included_files: number;
  excluded_files: number;
  manually_approved_files: number;
  unknown_crypto_files: number;
  pending_review_files: number;
}

interface Props {
  mode: string;
  findings: CertFinding[];
  summary: CertSummary;
  onModeChange: (mode: string) => void;
  onDecisionChange: (repoPath: string, decision: string) => void;
}

const MODES = [
  { id: 'manual_review', label: 'Review each detected file manually' },
  { id: 'include_all', label: 'Include all detected certificate files' },
  { id: 'exclude_all', label: 'Exclude all detected certificate files' },
  { id: 'select_individual', label: 'Select individual files' },
  { id: 'exclude_private_keys_only', label: 'Exclude private keys only' },
  { id: 'exclude_signing_certs', label: 'Exclude signing certificates' },
  { id: 'exclude_cert_bundles', label: 'Exclude certificate bundles' }
];

export const CertFilterPanel: React.FC<Props> = ({ mode, findings, summary, onModeChange, onDecisionChange }) => {
  if (!findings || findings.length === 0) {
    return (
      <div className="gl-surface p-4 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <FileKey size={15} className="text-[var(--text-muted)]" />
          <span className="text-[13px] font-medium">Certificate &amp; Signing Files</span>
          <span className="text-[12px] text-[var(--text-muted)]">Optional filter</span>
        </div>
        <span className="gl-badge gl-badge-success">0 detected</span>
      </div>
    );
  }

  return (
    <div className="gl-surface overflow-hidden">
      <div className="p-3.5 border-b border-[var(--border-subtle)] flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-2">
          <KeyRound size={15} className="text-[var(--accent)]" />
          <span className="text-[13px] font-semibold">Certificate &amp; Signing Files</span>
          <span className="gl-badge">{summary.detected_certificate_files} detected</span>
          {summary.detected_private_key_files > 0 && (
            <span className="gl-badge gl-badge-critical">
              <ShieldAlert size={11} />
              {summary.detected_private_key_files} private key(s)
            </span>
          )}
          <span className="gl-badge gl-badge-success">{summary.included_files + summary.manually_approved_files} included</span>
          <span className="gl-badge gl-badge-warning">{summary.excluded_files} excluded</span>
        </div>
        <select className="gl-select" value={mode} onChange={(e) => onModeChange(e.target.value)}>
          {MODES.map((m) => (
            <option key={m.id} value={m.id}>{m.label}</option>
          ))}
        </select>
      </div>

      <div className="px-3.5 py-2 text-[11.5px] text-[var(--text-secondary)] bg-[rgba(59,130,246,0.05)] border-b border-[var(--border-subtle)] flex items-center gap-2">
        <Lock size={12} className="text-[var(--accent)] shrink-0" />
        Optional user-controlled filter. Originals remain untouched and private key contents are never shown.
      </div>

      <div className="overflow-x-auto">
        <table className="gl-table">
          <thead>
            <tr>
              <th>File</th>
              <th>Format</th>
              <th>Classification</th>
              <th>Encryption</th>
              <th>Readable</th>
              <th>Size</th>
              <th>Publishing Action</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((cf) => (
              <tr key={cf.id}>
                <td>
                  <div className="font-mono-ui text-[12px]">{cf.repo_path}</div>
                  <div className="text-[11px] text-[var(--text-muted)] mt-0.5">{cf.reason}</div>
                  {cf.contains_private_key && (
                    <div className="text-[11px] text-[#fca5a5] mt-0.5 font-medium">
                      High-severity: Private key material detected
                    </div>
                  )}
                </td>
                <td className="text-[var(--text-secondary)] text-[12px]">{cf.detected_format || cf.extension || 'Unknown'}</td>
                <td>
                  <span className={`gl-badge ${cf.contains_private_key ? 'gl-badge-critical' : cf.severity === 'medium' ? 'gl-badge-warning' : ''}`}>
                    {cf.category.replace(/_/g, ' ')}
                  </span>
                </td>
                <td className="text-[var(--text-secondary)] text-[12px]">{cf.encryption_status || 'Undetermined'}</td>
                <td className="text-[var(--text-secondary)] text-[12px]">{cf.content_readable ? 'Yes' : 'No'}</td>
                <td className="text-[var(--text-muted)] font-mono-ui text-[11.5px]">{formatBytes(cf.size_bytes)}</td>
                <td>
                  <select
                    className="gl-select !h-[26px] !text-[11.5px]"
                    value={cf.decision}
                    onChange={(e) => onDecisionChange(cf.repo_path, e.target.value)}
                  >
                    <option value="pending_review">Pending</option>
                    <option value="exclude">Exclude</option>
                    <option value="include">Include</option>
                    <option value="manual_approve">Approve Manually</option>
                  </select>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};

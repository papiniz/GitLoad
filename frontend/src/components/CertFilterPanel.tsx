import React from 'react';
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
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">Certificate &amp; Signing Files (Optional Filter)</div>
          <span className="badge badge-success">0 detected</span>
        </div>
        <div className="muted">No certificate, signing, or cryptographic key files were detected in this publishing scope.</div>
      </div>
    );
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">Certificate &amp; Signing Files (Optional Filter)</div>
        <div className="row">
          <span className="badge">{summary.detected_certificate_files} detected</span>
          {summary.detected_private_key_files > 0 && (
            <span className="badge badge-critical">{summary.detected_private_key_files} private key(s)</span>
          )}
          <span className="badge badge-success">{summary.included_files + summary.manually_approved_files} included</span>
          <span className="badge badge-warning">{summary.excluded_files} excluded</span>
        </div>
      </div>

      <div className="alert alert-info">
        Certificate filtering is optional and user-controlled. Original local files are never deleted or modified.
        Private key contents are never shown in logs or previews.
      </div>

      <div className="row" style={{ marginBottom: 10 }}>
        <label className="muted">Filter Policy:</label>
        <select className="select" value={mode} onChange={(e) => onModeChange(e.target.value)}>
          {MODES.map((m) => (
            <option key={m.id} value={m.id}>{m.label}</option>
          ))}
        </select>
      </div>

      <table className="table">
        <thead>
          <tr>
            <th>File</th>
            <th>Category</th>
            <th>Detection</th>
            <th>Size</th>
            <th>Explanation</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((cf) => (
            <tr key={cf.id}>
              <td className="mono">
                {cf.repo_path}
                {cf.contains_private_key && (
                  <div style={{ color: '#ff7b72', fontSize: 11, marginTop: 2 }}>
                    HIGH-SEVERITY: Private key material
                  </div>
                )}
              </td>
              <td>
                <span className={`badge ${cf.contains_private_key ? 'badge-critical' : cf.severity === 'medium' ? 'badge-warning' : ''}`}>
                  {cf.category.replace(/_/g, ' ')}
                </span>
              </td>
              <td className="muted">
                {cf.detected_by_content ? 'Content' : ''}{cf.detected_by_content && cf.detected_by_extension ? ' + ' : ''}{cf.detected_by_extension ? 'Ext' : ''}
              </td>
              <td className="muted">{formatBytes(cf.size_bytes)}</td>
              <td className="muted">{cf.reason}</td>
              <td>
                <select
                  className="select"
                  style={{ height: 26, fontSize: 11.5 }}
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
  );
};

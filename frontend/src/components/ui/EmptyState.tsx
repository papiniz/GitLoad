import React from 'react';

interface Props {
  icon: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
}

export const EmptyState: React.FC<Props> = ({ icon, title, description, action }) => (
  <div className="flex flex-col items-center justify-center text-center py-10 px-6 gap-2">
    <div className="w-10 h-10 rounded-lg border border-[var(--border-subtle)] bg-[rgba(255,255,255,0.03)] flex items-center justify-center text-[var(--text-muted)] mb-1">
      {icon}
    </div>
    <div className="text-[13px] font-medium text-[var(--text-primary)]">{title}</div>
    {description && <div className="text-[12px] text-[var(--text-muted)] max-w-[340px]">{description}</div>}
    {action && <div className="mt-2">{action}</div>}
  </div>
);

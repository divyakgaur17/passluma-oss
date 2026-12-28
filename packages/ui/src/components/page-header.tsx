import type { ReactNode } from "react";

export function PageHeader({
  title,
  headingId,
  children,
}: {
  title: string;
  headingId?: string;
  children?: ReactNode;
}) {
  return (
    <header className="pl-page-header">
      <h2 id={headingId} className="pl-page-title">
        {title}
      </h2>
      {children}
    </header>
  );
}

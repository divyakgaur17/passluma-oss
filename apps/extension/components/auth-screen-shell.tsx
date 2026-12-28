import type { ReactNode } from "react";
import { Card, PassLumaMark, cn } from "@passluma/ui";

export function AuthScreenShell({
  headerAction,
  belowCard,
  hideCard = false,
  className,
  children,
}: {
  headerAction?: ReactNode;
  belowCard?: ReactNode;
  hideCard?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  return (
    <div className="pl-auth pl-auth-page">
      <header className="pl-auth-header">
        <AuthBrand />
        {headerAction && (
          <div className="pl-auth-header-actions">{headerAction}</div>
        )}
      </header>
      <main className="pl-auth-main">
        <div className={cn("pl-auth-stack", className)}>
          {!hideCard && children && (
            <Card className="pl-auth-card">{children}</Card>
          )}
          {belowCard}
        </div>
      </main>
    </div>
  );
}

export function AuthBrand() {
  return (
    <div className="pl-auth-brand">
      <PassLumaMark size={38} />
      <span>PassLuma</span>
    </div>
  );
}

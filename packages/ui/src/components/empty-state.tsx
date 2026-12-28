import type { ComponentType, ReactNode, SVGProps } from "react";
import { VaultItemIcon } from "./vault-item-icon";

export function EmptyState({
  icon: Icon,
  title,
  description,
  children,
}: {
  icon: ComponentType<SVGProps<SVGSVGElement>>;
  title: string;
  description?: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center gap-3 px-4 py-14 text-center">
      <VaultItemIcon
        size="lg"
        icon={<Icon className="size-5" aria-hidden="true" />}
      />
      <div className="space-y-1">
        <h3 className="m-0 text-lg font-medium text-heading">{title}</h3>
        {description && (
          <p className="m-0 max-w-xs text-sm text-muted">{description}</p>
        )}
      </div>
      {children && (
        <div className="mt-2 flex flex-wrap justify-center gap-2">
          {children}
        </div>
      )}
    </div>
  );
}

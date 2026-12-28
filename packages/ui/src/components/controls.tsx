import { useId, type ComponentProps } from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "../lib/utils";

export function Checkbox({
  className,
  ...props
}: Omit<ComponentProps<"input">, "type">) {
  return (
    <input
      type="checkbox"
      className={cn("pl-checkbox shrink-0", className)}
      {...props}
    />
  );
}

export type SelectProps = ComponentProps<"select"> & {
  floatingLabel?: string | undefined;
  error?: string | undefined;
};

export function Select({
  className,
  floatingLabel,
  error,
  id,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: SelectProps) {
  const generatedId = useId();
  const fieldId = id ?? generatedId;
  const errorId = `${fieldId}-error`;
  const describedBy = [ariaDescribedBy, error ? errorId : undefined]
    .filter(Boolean)
    .join(" ") || undefined;

  if (floatingLabel) {
    return (
      <div className="min-w-0 w-full">
        <div className="pl-floating-field pl-floating-field--select" data-filled="true">
          <label htmlFor={fieldId}>{floatingLabel}</label>
          <div className="relative flex items-center">
            <select
              id={fieldId}
              aria-invalid={error ? true : ariaInvalid}
              aria-describedby={describedBy}
              className={cn("pl-field w-full cursor-pointer disabled:opacity-55", className)}
              {...props}
            />
            <ChevronDown
              className="pointer-events-none absolute right-3.5 size-4 text-icon-secondary"
              aria-hidden="true"
            />
          </div>
        </div>
        {error && (
          <p id={errorId} role="alert" className="mt-1 mb-0 text-xs text-danger-text">
            {error}
          </p>
        )}
      </div>
    );
  }

  return (
    <div className="relative inline-flex items-center">
      <select
        id={id}
        aria-invalid={error ? true : ariaInvalid}
        aria-describedby={describedBy}
        className={cn(
          "pl-field min-h-(--pl-control-height) appearance-none rounded-md border border-border bg-surface pl-3.5 pr-9 py-1.5 text-sm text-fg cursor-pointer disabled:opacity-55",
          className,
        )}
        {...props}
      />
      <ChevronDown
        className="pointer-events-none absolute right-2.5 size-4 text-icon-secondary"
        aria-hidden="true"
      />
    </div>
  );
}

export function FloatingLabelSelect({
  label,
  ...props
}: Omit<SelectProps, "floatingLabel"> & { label: string }) {
  return <Select floatingLabel={label} {...props} />;
}

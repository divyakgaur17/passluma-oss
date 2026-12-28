import { useId, useState, type ComponentProps, type ReactNode } from "react";
import { Eye, EyeOff } from "lucide-react";
import { cn } from "../lib/utils";

const fieldSurfaceClass =
  "pl-field w-full rounded-md border border-border bg-surface px-3.5 py-2 text-[14px] text-fg placeholder:text-muted/75 disabled:opacity-55 disabled:cursor-not-allowed";

export type InputProps = ComponentProps<"input"> & {
  floatingLabel?: string | undefined;
  error?: string | undefined;
  trailing?: ReactNode;
  trailingWide?: boolean | undefined;
  trailingTriple?: boolean | undefined;
  showPlaceholderOnFocus?: boolean | undefined;
};

export type TextareaProps = ComponentProps<"textarea"> & {
  floatingLabel?: string | undefined;
  error?: string | undefined;
};

function FloatingFieldWrapper({
  id,
  label,
  error,
  errorId,
  variant = "input",
  filled,
  showPlaceholderOnFocus = false,
  children,
}: {
  id: string;
  label?: string | undefined;
  error?: string | undefined;
  errorId?: string | undefined;
  variant?: "input" | "textarea" | "select";
  filled?: boolean | undefined;
  showPlaceholderOnFocus?: boolean | undefined;
  children: ReactNode;
}) {
  if (!label) {
    return (
      <>
        {children}
        {error && (
          <p id={errorId} role="alert" className="mt-1 mb-0 text-xs text-danger-text">
            {error}
          </p>
        )}
      </>
    );
  }
  return (
    <div className="min-w-0 w-full">
      <div
        className={cn(
          "pl-floating-field",
          variant === "textarea" && "pl-floating-field--textarea",
          variant === "select" && "pl-floating-field--select",
          showPlaceholderOnFocus && "pl-floating-field--placeholder-on-focus",
        )}
        data-filled={filled ? "true" : undefined}
      >
        <label htmlFor={id}>{label}</label>
        {children}
      </div>
      {error && (
        <p id={errorId} role="alert" className="mt-1 mb-0 text-xs text-danger-text">
          {error}
        </p>
      )}
    </div>
  );
}

export function Input({
  className,
  floatingLabel,
  error,
  trailing,
  trailingWide,
  trailingTriple,
  showPlaceholderOnFocus,
  id,
  placeholder,
  value,
  defaultValue,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: InputProps) {
  const generatedId = useId();
  const fieldId = id ?? generatedId;
  const errorId = `${fieldId}-error`;
  const hasValue =
    value !== undefined
      ? String(value).length > 0
      : defaultValue !== undefined
        ? String(defaultValue).length > 0
        : undefined;
  const describedBy = [ariaDescribedBy, error ? errorId : undefined]
    .filter(Boolean)
    .join(" ") || undefined;

  return (
    <FloatingFieldWrapper
      id={fieldId}
      label={floatingLabel}
      error={error}
      errorId={errorId}
      filled={hasValue}
      showPlaceholderOnFocus={showPlaceholderOnFocus}
    >
      {trailing ? (
        <div className="relative flex items-center">
          <input
            className={cn(
              fieldSurfaceClass,
              !floatingLabel && "min-h-(--pl-control-height)",
              className,
            )}
            id={id ?? (floatingLabel ? fieldId : undefined)}
            placeholder={floatingLabel ? (placeholder ?? " ") : placeholder}
            value={value}
            defaultValue={defaultValue}
            aria-invalid={error ? true : ariaInvalid}
            aria-describedby={describedBy}
            {...props}
          />
          <div
            className={cn(
              "pl-field-trailing",
              trailingWide && "pl-field-trailing-wide",
              trailingTriple && "pl-field-trailing-triple",
            )}
          >
            {trailing}
          </div>
        </div>
      ) : (
        <input
          className={cn(
            fieldSurfaceClass,
            !floatingLabel && "min-h-(--pl-control-height)",
            className,
          )}
          id={id ?? (floatingLabel ? fieldId : undefined)}
          placeholder={floatingLabel ? (placeholder ?? " ") : placeholder}
          value={value}
          defaultValue={defaultValue}
          aria-invalid={error ? true : ariaInvalid}
          aria-describedby={describedBy}
          {...props}
        />
      )}
    </FloatingFieldWrapper>
  );
}

export function FloatingLabelInput({
  label,
  ...props
}: Omit<InputProps, "floatingLabel"> & { label: string }) {
  return <Input floatingLabel={label} {...props} />;
}

export function Textarea({
  className,
  floatingLabel,
  error,
  id,
  placeholder,
  value,
  defaultValue,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: TextareaProps) {
  const generatedId = useId();
  const fieldId = id ?? generatedId;
  const errorId = `${fieldId}-error`;
  const hasValue =
    value !== undefined
      ? String(value).length > 0
      : defaultValue !== undefined
        ? String(defaultValue).length > 0
        : undefined;
  const describedBy = [ariaDescribedBy, error ? errorId : undefined]
    .filter(Boolean)
    .join(" ") || undefined;

  return (
    <FloatingFieldWrapper
      id={fieldId}
      label={floatingLabel}
      error={error}
      errorId={errorId}
      variant="textarea"
      filled={hasValue}
    >
      <textarea
        id={id ?? (floatingLabel ? fieldId : undefined)}
        placeholder={floatingLabel ? " " : placeholder}
        value={value}
        defaultValue={defaultValue}
        aria-invalid={error ? true : ariaInvalid}
        aria-describedby={describedBy}
        className={cn(
          fieldSurfaceClass,
          !floatingLabel && "min-h-20 resize-y",
          className,
        )}
        {...props}
      />
    </FloatingFieldWrapper>
  );
}

export function FloatingLabelTextarea({
  label,
  ...props
}: Omit<TextareaProps, "floatingLabel"> & { label: string }) {
  return <Textarea floatingLabel={label} {...props} />;
}

export type PasswordInputProps = InputProps & {
  toggleLabel?: string;
  labelVisibilityToggle?: boolean;
};

export function PasswordInput({
  className,
  toggleLabel = "password",
  labelVisibilityToggle = false,
  floatingLabel,
  error,
  trailing,
  trailingWide,
  trailingTriple,
  showPlaceholderOnFocus,
  id,
  placeholder,
  value,
  defaultValue,
  "aria-describedby": ariaDescribedBy,
  "aria-invalid": ariaInvalid,
  ...props
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);
  const warningId = useId();
  const fieldId = id ?? `${warningId}-field`;
  const errorId = `${fieldId}-error`;
  const hasValue =
    value !== undefined
      ? String(value).length > 0
      : defaultValue !== undefined
        ? String(defaultValue).length > 0
        : undefined;
  const describedBy = [ariaDescribedBy, error ? errorId : undefined]
    .filter(Boolean)
    .join(" ") || undefined;

  return (
    <FloatingFieldWrapper
      id={fieldId}
      label={floatingLabel}
      error={error}
      errorId={errorId}
      filled={hasValue}
      showPlaceholderOnFocus={showPlaceholderOnFocus}
    >
      <div className="relative flex items-center">
        <input
          {...props}
          id={id ?? (floatingLabel ? fieldId : undefined)}
          type={visible ? "text" : "password"}
          placeholder={floatingLabel ? (placeholder ?? " ") : placeholder}
          value={value}
          defaultValue={defaultValue}
          aria-invalid={error ? true : ariaInvalid}
          aria-describedby={describedBy}
          className={cn(
            fieldSurfaceClass,
            !floatingLabel && "min-h-(--pl-control-height) pr-10",
            className,
          )}
        />
        <div
          className={cn(
            "pl-field-trailing",
            (trailing || trailingWide) && "pl-field-trailing-wide",
            trailingTriple && "pl-field-trailing-triple",
          )}
        >
          {trailing}
          <button
            type="button"
            aria-pressed={visible}
            aria-label={
              labelVisibilityToggle
                ? `${visible ? "Hide" : "Reveal"} ${toggleLabel}`
                : visible
                  ? "Hide field text"
                  : "Show field text"
            }
            aria-describedby={warningId}
            disabled={floatingLabel ? props.disabled : undefined}
            onClick={() => setVisible((prev) => !prev)}
            className="pl-password-toggle inline-flex h-8 w-8 items-center justify-center rounded-sm text-icon-secondary hover:bg-hover hover:text-fg"
          >
            {visible ? (
              <EyeOff className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Eye className="h-4 w-4" aria-hidden="true" />
            )}
          </button>
        </div>
        <span id={warningId} className="visually-hidden">
          Toggles visibility of {toggleLabel} on screen.
        </span>
      </div>
    </FloatingFieldWrapper>
  );
}

export function SecureInput({
  label,
  ...props
}: Omit<PasswordInputProps, "floatingLabel"> & { label: string }) {
  return (
    <PasswordInput
      floatingLabel={label}
      toggleLabel={props.toggleLabel ?? label.toLowerCase()}
      labelVisibilityToggle={props.labelVisibilityToggle ?? true}
      {...props}
    />
  );
}

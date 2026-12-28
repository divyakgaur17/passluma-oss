import type { ButtonHTMLAttributes } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../lib/utils";

export const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 rounded-[var(--radius-button)] font-normal pl-control [&>svg]:shrink-0 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed select-none whitespace-nowrap",
  {
    variants: {
      variant: {
        primary:
          "pl-primary-action bg-primary text-primary-ink hover:bg-primary-hover active:bg-primary-active border border-transparent",
        accentSecondary:
          "bg-accent-soft text-accent-text hover:bg-secondary-hover active:bg-selected border border-transparent",
        secondary:
          "bg-secondary-bg text-fg border border-transparent hover:bg-secondary-hover active:bg-selected",
        neutral:
          "bg-secondary-bg text-fg border border-transparent hover:bg-secondary-hover active:bg-selected",
        outline:
          "bg-transparent text-accent-text border border-accent hover:bg-accent-soft active:bg-selected",
        ghost:
          "rounded-[var(--radius-sm)] bg-transparent text-icon-secondary hover:text-fg hover:bg-hover active:bg-selected border border-transparent",
        destructive:
          "bg-danger text-danger-ink hover:opacity-90 border border-transparent",
        dangerOutline:
          "bg-danger-soft text-danger-text border border-danger-text/30 hover:bg-danger/20",
      },
      size: {
        sm: "min-h-[34px] px-3.5 py-1.5 text-[13px] [&>svg]:size-4",
        md: "min-h-(--pl-control-height) px-5 py-2 text-[14px] [&>svg]:size-[17px]",
        lg: "min-h-11 px-[22px] py-[11px] text-[15px] [&>svg]:size-[18px]",
        icon: "size-9 rounded-[var(--radius-sm)] shrink-0 p-0 [&>svg]:size-[18px]",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "md",
    },
  },
);

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> &
  VariantProps<typeof buttonVariants>;

export function Button({
  className,
  variant,
  size,
  type = "button",
  title,
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      title={title ?? (size === "icon" ? props["aria-label"] : undefined)}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
}

export type IconButtonProps = Omit<ButtonProps, "size"> & {
  "aria-label": string;
};

export function IconButton({
  variant = "ghost",
  title,
  ...props
}: IconButtonProps) {
  return (
    <Button
      variant={variant}
      size="icon"
      title={title ?? props["aria-label"]}
      {...props}
    />
  );
}

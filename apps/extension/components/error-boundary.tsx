import { Component, type ReactNode } from "react";
import { Button, PassLumaMark } from "@passluma/ui";

type Props = {
  children: ReactNode;
  compact?: boolean;
};

type State = {
  hasError: boolean;
};

export class ExtensionErrorBoundary extends Component<Props, State> {
  override state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  override render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }
    return (
      <div
        role="alert"
        className={
          this.props.compact
            ? "flex min-h-[320px] flex-col items-center justify-center bg-bg p-6 text-center text-fg"
            : "flex min-h-screen flex-col items-center justify-center bg-bg p-8 text-center text-fg"
        }
      >
        <div className="w-full max-w-sm rounded-[18px] border border-border bg-surface p-6">
          <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-xl bg-accent-soft text-accent-text">
            <PassLumaMark className="h-6 w-6" />
          </div>
          <h1 className="text-[16px] font-semibold text-heading">
            Something went wrong
          </h1>
          <p className="mt-2 text-[13px] leading-relaxed text-muted">
            PassLuma ran into an unexpected display error. Your encrypted vault
            is safe.
          </p>
          <div className="mt-5 flex justify-center gap-2">
            <Button
              type="button"
              variant="primary"
              onClick={() => window.location.reload()}
            >
              Reload
            </Button>
          </div>
        </div>
      </div>
    );
  }
}

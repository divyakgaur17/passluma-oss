import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";

export type ToastType = "info" | "error" | "success" | "warning";

type ToastEntry = {
  id: string;
  message: string;
  type: ToastType;
};

type ShowActionToast = (message: string, type: ToastType) => void;

const MAX_VISIBLE_TOASTS = 3;

const ActionToastContext = createContext<{
  show: ShowActionToast;
  dismissAll: () => void;
} | null>(null);

export function ActionToastViewport({ children }: { children: ReactNode }) {
  const [host] = useState(() => {
    const element = document.createElement("section");
    element.className = "pl-action-toast-layer";
    element.popover = "manual";
    return element;
  });
  const [toasts, setToasts] = useState<ToastEntry[]>([]);
  const timers = useRef(new Map<string, ReturnType<typeof setTimeout>>());
  const [isInDialog, setIsInDialog] = useState(false);
  const [announcement, setAnnouncement] = useState<{
    message: string;
    type: ToastType;
  }>();

  useLayoutEffect(() => {
    const openDialogs = Array.from(document.querySelectorAll("dialog:modal"));
    // A native modal makes the rest of the document inert, including other popovers.
    function place(records: MutationRecord[] = []) {
      for (const { target, type } of records) {
        if (
          type === "attributes" &&
          target instanceof HTMLDialogElement &&
          target.matches(":modal")
        ) {
          const index = openDialogs.indexOf(target);
          if (index >= 0) openDialogs.splice(index, 1);
          openDialogs.push(target);
        }
      }
      while (openDialogs.length && !openDialogs.at(-1)?.matches(":modal")) {
        openDialogs.pop();
      }
      const parent = openDialogs.at(-1) ?? document.body;
      if (host.parentElement !== parent) {
        parent.append(host);
        try {
          host.showPopover();
        } catch {
          // Ignore if popover is already open or unsupported in test DOM.
        }
        setIsInDialog(parent instanceof HTMLDialogElement);
        setAnnouncement(undefined);
      }
    }

    const observer = new MutationObserver(place);
    observer.observe(document.body, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ["open"],
    });
    place();
    return () => {
      observer.disconnect();
      host.remove();
    };
  }, [host]);

  useEffect(() => {
    const activeTimers = timers.current;
    return () => {
      for (const timer of activeTimers.values()) clearTimeout(timer);
      activeTimers.clear();
    };
  }, []);

  const dismissOne = useCallback((id: string) => {
    const timer = timers.current.get(id);
    if (timer !== undefined) {
      clearTimeout(timer);
      timers.current.delete(id);
    }
    setToasts((current) => current.filter((item) => item.id !== id));
  }, []);

  const show: ShowActionToast = useCallback(
    (message, type) => {
      const id = `${type}:${message}`;
      const notice = { message, type };
      const existingTimer = timers.current.get(id);
      if (existingTimer !== undefined) {
        clearTimeout(existingTimer);
      }
      const duration = type === "error" ? 8000 : 5000;
      const timer = setTimeout(() => {
        timers.current.delete(id);
        setToasts((current) => current.filter((item) => item.id !== id));
        setAnnouncement((current) =>
          current === notice ? undefined : current,
        );
      }, duration);
      timers.current.set(id, timer);

      setToasts((current) => {
        const next = [...current.filter((item) => item.id !== id), { id, message, type }];
        if (next.length > MAX_VISIBLE_TOASTS) {
          const evicted = next.slice(0, next.length - MAX_VISIBLE_TOASTS);
          for (const item of evicted) {
            const oldTimer = timers.current.get(item.id);
            if (oldTimer !== undefined) {
              clearTimeout(oldTimer);
              timers.current.delete(item.id);
            }
          }
          return next.slice(-MAX_VISIBLE_TOASTS);
        }
        return next;
      });

      if (host.parentElement instanceof HTMLDialogElement) {
        setAnnouncement(notice);
      }
    },
    [host],
  );

  const dismissAll = useCallback(() => {
    for (const timer of timers.current.values()) clearTimeout(timer);
    timers.current.clear();
    setToasts([]);
    setAnnouncement(undefined);
  }, []);

  const controls = useMemo(() => ({ show, dismissAll }), [show, dismissAll]);

  return (
    <ActionToastContext value={controls}>
      {createPortal(
        <>
          <div className="pl-action-toast-viewport" aria-label="Notifications">
            {toasts.map((toast) => (
              <div
                key={toast.id}
                className="astryx-toast"
                data-type={toast.type}
                role={toast.type === "error" ? "alert" : "status"}
                aria-live={toast.type === "error" ? "assertive" : "polite"}
              >
                <span className="pl-action-toast-body">{toast.message}</span>
                <button
                  type="button"
                  className="astryx-toast-close"
                  aria-label="Dismiss notification"
                  onClick={() => dismissOne(toast.id)}
                >
                  <X className="size-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
          <section className="sr-only" aria-live="polite" hidden={!isInDialog}>
            {announcement?.type === "info" ? announcement.message : ""}
          </section>
          <section
            className="sr-only"
            aria-live="assertive"
            hidden={!isInDialog}
          >
            {announcement?.type === "error" ? announcement.message : ""}
          </section>
        </>,
        host,
      )}
      {children}
    </ActionToastContext>
  );
}

export function useActionToast(defaultType: ToastType = "info") {
  const show = useContext(ActionToastContext)?.show;
  return useCallback(
    (message: string, type: ToastType = defaultType) => {
      if (message) show?.(message, type);
    },
    [defaultType, show],
  );
}

export function useDismissActionToasts() {
  return useContext(ActionToastContext)?.dismissAll;
}

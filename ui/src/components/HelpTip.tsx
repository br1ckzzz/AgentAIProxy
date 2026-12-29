import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

interface HelpTipProps {
  label: string;
  text: string;
  align?: "left" | "right";
  placement?: "auto" | "top" | "bottom";
}

interface PopoverCoords {
  top: number;
  left: number;
  side: "top" | "bottom";
  ready: boolean;
}

const GAP = 6;
const EDGE_PAD = 12;

export function HelpTip({
  label,
  text,
  align = "left",
  placement = "auto",
}: HelpTipProps) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<PopoverCoords>({
    top: 0,
    left: 0,
    side: placement === "top" ? "top" : "bottom",
    ready: false,
  });
  const wrapRef = useRef<HTMLSpanElement | null>(null);
  const btnRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLSpanElement | null>(null);
  const popoverId = useId();

  useLayoutEffect(() => {
    if (!open) return;

    const updatePosition = () => {
      const trigger = btnRef.current;
      const popover = popoverRef.current;
      if (!trigger || !popover) return;

      const triggerRect = trigger.getBoundingClientRect();
      const popRect = popover.getBoundingClientRect();
      const vw = window.innerWidth || 800;
      const vh = window.innerHeight || 600;
      const popWidth = Math.min(popRect.width || 260, Math.max(120, vw - EDGE_PAD * 2));
      const popHeight = Math.min(popRect.height || 100, Math.max(60, vh - EDGE_PAD * 2));

      const spaceBelow = vh - triggerRect.bottom - EDGE_PAD;
      const spaceAbove = triggerRect.top - EDGE_PAD;

      let openTop = false;
      if (placement === "top") {
        openTop = spaceAbove >= popHeight + GAP || spaceAbove >= spaceBelow;
      } else if (placement === "bottom") {
        openTop = !(spaceBelow >= popHeight + GAP || spaceBelow >= spaceAbove);
      } else {
        openTop = spaceBelow < popHeight + GAP && spaceAbove > spaceBelow;
      }

      let top = openTop
        ? triggerRect.top - popHeight - GAP
        : triggerRect.bottom + GAP;
      top = Math.max(
        EDGE_PAD,
        Math.min(top, Math.max(EDGE_PAD, vh - popHeight - EDGE_PAD)),
      );

      let left =
        align === "right" ? triggerRect.right - popWidth : triggerRect.left;
      left = Math.max(
        EDGE_PAD,
        Math.min(left, Math.max(EDGE_PAD, vw - popWidth - EDGE_PAD)),
      );

      setCoords({
        top: Math.round(top),
        left: Math.round(left),
        side: openTop ? "top" : "bottom",
        ready: true,
      });
    };

    updatePosition();
    window.addEventListener("resize", updatePosition);
    window.addEventListener("scroll", updatePosition, true);
    return () => {
      window.removeEventListener("resize", updatePosition);
      window.removeEventListener("scroll", updatePosition, true);
    };
  }, [open, align, placement, text]);

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: PointerEvent) => {
      const target = event.target as Node;
      const insideTrigger = wrapRef.current?.contains(target) ?? false;
      const insidePopover = popoverRef.current?.contains(target) ?? false;
      if (!insideTrigger && !insidePopover) {
        setOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    document.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  const popover = open ? (
    <span
      ref={popoverRef}
      id={popoverId}
      role="tooltip"
      data-placement={coords.side}
      className="help-tip-popover"
      style={{
        top: `${coords.top}px`,
        left: `${coords.left}px`,
        visibility: coords.ready ? "visible" : "hidden",
      }}
    >
      {text}
    </span>
  ) : null;

  return (
    <span className="help-tip-wrap" ref={wrapRef}>
      <button
        ref={btnRef}
        type="button"
        className="help-tip-btn"
        aria-label={label}
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => {
            if (prev) {
              setCoords((c) => ({ ...c, ready: false }));
            }
            return !prev;
          });
        }}
      >
        ?
      </button>
      {popover &&
        (typeof document !== "undefined"
          ? createPortal(popover, document.body)
          : popover)}
    </span>
  );
}

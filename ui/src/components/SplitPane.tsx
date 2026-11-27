import React, { useCallback, useRef, useState } from "react";

interface SplitPaneProps {
  direction?: "horizontal" | "vertical";
  initialPercent?: number;
  minPercent?: number;
  maxPercent?: number;
  stackOnNarrow?: boolean;
  first: React.ReactNode;
  second: React.ReactNode;
  ariaLabel?: string;
}

export function SplitPane({
  direction = "horizontal",
  initialPercent = 48,
  minPercent = 25,
  maxPercent = 75,
  stackOnNarrow = true,
  first,
  second,
  ariaLabel = "Изменить размер панелей",
}: SplitPaneProps) {
  const [percent, setPercent] = useState(initialPercent);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const draggingRef = useRef(false);

  const clamp = useCallback(
    (v: number) => Math.min(maxPercent, Math.max(minPercent, v)),
    [minPercent, maxPercent],
  );

  const updateFromClient = useCallback(
    (clientX: number, clientY: number) => {
      const rect = containerRef.current?.getBoundingClientRect();
      if (!rect) return;
      if (direction === "horizontal" && rect.width > 0) {
        setPercent(clamp(((clientX - rect.left) / rect.width) * 100));
      } else if (direction === "vertical" && rect.height > 0) {
        setPercent(clamp(((clientY - rect.top) / rect.height) * 100));
      }
    },
    [clamp, direction],
  );

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    draggingRef.current = true;
    e.currentTarget.setPointerCapture(e.pointerId);
    updateFromClient(e.clientX, e.clientY);
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!draggingRef.current) return;
    updateFromClient(e.clientX, e.clientY);
  };

  const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    draggingRef.current = false;
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 8 : 3;
    if (direction === "horizontal") {
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        setPercent((p) => clamp(p - step));
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        setPercent((p) => clamp(p + step));
      }
    } else {
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setPercent((p) => clamp(p - step));
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setPercent((p) => clamp(p + step));
      }
    }
  };

  return (
    <div
      ref={containerRef}
      className={`split-pane ${direction}${stackOnNarrow ? " stack-narrow" : ""}`}
    >
      <div className="split-pane-first" style={{ flex: `0 0 ${percent}%` }}>
        {first}
      </div>
      <div
        role="separator"
        aria-orientation={direction === "horizontal" ? "vertical" : "horizontal"}
        aria-label={ariaLabel}
        aria-valuenow={Math.round(percent)}
        aria-valuemin={minPercent}
        aria-valuemax={maxPercent}
        tabIndex={0}
        className="split-pane-handle"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onKeyDown={onKeyDown}
      />
      <div className="split-pane-second" style={{ flex: "1 1 0%" }}>
        {second}
      </div>
    </div>
  );
}

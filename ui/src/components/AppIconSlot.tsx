import { useEffect, useState } from "react";

interface AppIconSlotProps {
  iconDataUrl?: string | null;
  monogram: string;
  className: string;
}

export function AppIconSlot({ iconDataUrl, monogram, className }: AppIconSlotProps) {
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [iconDataUrl]);

  const showImage = Boolean(iconDataUrl && iconDataUrl.trim()) && !failed;

  return (
    <div
      className={`${className}${showImage ? " has-real-icon" : ""}`}
      aria-hidden="true"
    >
      {showImage ? (
        <img
          src={iconDataUrl as string}
          alt=""
          className="app-real-icon"
          onError={() => setFailed(true)}
        />
      ) : (
        monogram
      )}
    </div>
  );
}

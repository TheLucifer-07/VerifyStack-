import { useState, useEffect } from "react";
import { Check, Copy } from "lucide-react";
import { short } from "../../lib/format";
import { Toast } from "../ui/Toast";
export function HashChip({ hash, label = "Copy hash" }) {
  const [message, set] = useState("");
  useEffect(() => {
    const id = setTimeout(() => set(""), 2000);
    return () => clearTimeout(id);
  }, [message]);
  return (
    <>
      <button
        title={hash}
        aria-label={label}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(hash);
            set("Copied");
          } catch {
            set("Copy unavailable");
          }
        }}
      >
        {label === "Copy hash" && <code>{short(hash)}</code>}
        {message === "Copied" ? (
          <Check className="copyDone" size={15} />
        ) : (
          <Copy size={15} />
        )}
        {label !== "Copy hash" && label}
      </button>
      <Toast message={message} />
    </>
  );
}

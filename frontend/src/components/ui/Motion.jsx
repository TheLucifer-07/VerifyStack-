import { animate, motion } from "framer-motion";
import { useLayoutEffect, useRef, useSyncExternalStore } from "react";

const ease = [0.22, 1, 0.36, 1];

const preference = matchMedia("(prefers-reduced-motion: reduce)");
function subscribe(callback) {
  preference.addEventListener("change", callback);
  return () => preference.removeEventListener("change", callback);
}
export function useMotionDisabled() {
  return useSyncExternalStore(subscribe, () => preference.matches);
}
export function ActiveBackground({ id = "workspace-highlight" }) {
  const reduced = useMotionDisabled();
  if (reduced) return <span className="navMotion" aria-hidden="true" />;
  return (
    <motion.span
      aria-hidden="true"
      className="navMotion"
      layoutId={id}
      transition={{ duration: 0.22, ease }}
    />
  );
}

// Keep the formatted value in the accessibility tree and reserve its final width.
export function MetricValue({ value }) {
  const ref = useRef(null);
  useLayoutEffect(() => {
    const node = ref.current;
    const match = String(value).match(/^(\d+(?:\.\d+)?)(%|s)?$/);
    if (!match) return;
    const media = matchMedia("(prefers-reduced-motion: reduce)");
    let animation;
    function finish() {
      animation?.stop();
      node.dataset.display = String(value);
    }
    if (!media.matches) {
      const [, number, suffix = ""] = match;
      const decimals = number.split(".")[1]?.length || 0;
      animation = animate(0, Number(number), {
        duration: 0.68,
        ease,
        onUpdate: (n) => {
          node.dataset.display = n.toFixed(decimals) + suffix;
        },
        onComplete: () => {
          node.dataset.display = String(value);
        },
      });
    }
    media.addEventListener("change", finish);
    return () => {
      animation?.stop();
      media.removeEventListener("change", finish);
    };
  }, [value]);
  return (
    <strong className="metricValue">
      <b>{value}</b>
      <b aria-hidden="true" ref={ref} data-display={value} />
    </strong>
  );
}

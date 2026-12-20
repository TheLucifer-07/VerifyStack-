import { useEffect, useRef } from "react";
export function Modal({ title, close, children }) {
  const ref = useRef(null);
  useEffect(() => {
    const node = ref.current;
    node.showModal();
    return () => node.close();
  }, []);
  function dismiss(event) {
    event.preventDefault();
    const node = ref.current;
    if (matchMedia("(prefers-reduced-motion: reduce)").matches || !node.animate)
      return close();
    if (node.dataset.leaving) return;
    node.dataset.leaving = "true";
    const exit = node.animate(
      [
        { opacity: 1, translate: "0 0" },
        { opacity: 0, translate: "0 5px" },
      ],
      { duration: 120, easing: "ease-in", fill: "forwards" },
    );
    exit.onfinish = () => {
      if (node.isConnected) close();
    };
  }
  return (
    <dialog aria-label={title} ref={ref} onCancel={dismiss}>
      <div className="row">
        <h2>{title}</h2>
        <button className="push" onClick={dismiss}>
          Close
        </button>
      </div>
      {children}
    </dialog>
  );
}

export function Button({
  variant = "primary",
  loading,
  disabled,
  children,
  ...props
}) {
  return (
    <button className={variant} disabled={disabled || loading} {...props}>
      {loading ? "Working…" : children}
    </button>
  );
}

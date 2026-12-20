import { motion } from "framer-motion";
import { useMotionDisabled } from "./Motion";
import { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { EmptyState } from "./EmptyState";
export function DataTable({ columns, rows, href, limit = 10 }) {
  const [[sort, dir], set] = useState([-1, 1]),
    [max, more] = useState(limit),
    go = useNavigate();
  const reduced = useMotionDisabled();
  if (!rows.length) return <EmptyState />;
  const data =
    sort < 0
      ? rows
      : [...rows].sort(
          (a, b) =>
            String(columns[sort][1](a)).localeCompare(
              String(columns[sort][1](b)),
              undefined,
              { numeric: true },
            ) * dir,
        );
  return (
    <>
      <div className="scroll" tabIndex={0}>
        <table>
          <thead>
            <tr>
              {columns.map(([name], i) => (
                <th
                  data-label={name}
                  key={name}
                  aria-sort={
                    sort === i
                      ? dir === 1
                        ? "ascending"
                        : "descending"
                      : "none"
                  }
                >
                  <button onClick={() => set([i, i === sort ? -dir : 1])}>
                    {name}
                    <span
                      key={sort + ":" + dir}
                      className="sortArrow"
                      aria-hidden="true"
                    >
                      {i === sort ? (dir === 1 ? "↑" : "↓") : "↕"}
                    </span>
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.slice(0, max).map((r, j) => (
              <motion.tr
                layout={href && !reduced ? "position" : false}
                transition={{
                  layout: { duration: 0.26, ease: [0.22, 1, 0.36, 1] },
                }}
                key={href ? href(r) : j}
                style={{ "--row": Math.min(j, 5) }}
                className={href ? "clickable" : ""}
                onClick={href ? () => go(href(r)) : undefined}
              >
                {columns.map(([name, get, render], i) => (
                  <td key={name} data-label={name}>
                    {i === 0 && href ? (
                      <Link onClick={(e) => e.stopPropagation()} to={href(r)}>
                        {get(r)}
                      </Link>
                    ) : render ? (
                      render(r)
                    ) : (
                      get(r)
                    )}
                  </td>
                ))}
              </motion.tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.length > max && (
        <button onClick={() => more(max + 10)}>Load more</button>
      )}
    </>
  );
}

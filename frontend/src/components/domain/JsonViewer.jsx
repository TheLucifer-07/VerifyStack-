import { HashChip } from "./HashChip";
import { Braces } from "lucide-react";
export function JsonViewer({ value, collapse }) {
  const json = JSON.stringify(value, null, 2);
  const content = (
    <div className="editor">
      <div className="row">
        <Braces size={16} /> JSON{" "}
        <div className="push">
          <HashChip hash={json} label="Copy JSON" />
        </div>
      </div>
      <pre tabIndex={0}>
        {json.split("\n").map((line, i) => (
          <span className="line" key={i}>
            {line.split(/("(?:[^"\\]|\\.)*")/g).map((s, j) =>
              j % 2 ? (
                <span
                  key={j}
                  className={
                    j === 1 && line.includes('":') ? "property" : "string"
                  }
                >
                  {s}
                </span>
              ) : (
                s
              ),
            )}
            {"\n"}
          </span>
        ))}
      </pre>
    </div>
  );
  return collapse ? (
    <details>
      <summary>{collapse}</summary>
      {content}
    </details>
  ) : (
    content
  );
}
